//! Same-session administrative management of Go-shaped upstream rows.
//! Admission and retirement stay with the owning runtime; requests only edit
//! the closed catalogue and return a typed post-commit effect.
use super::*;
use zeroize::Zeroize;

#[derive(Clone,Copy)]
pub(crate) enum UpstreamOperation<'a>{Create,Update(&'a str),Pause(&'a str,bool),Default(&'a str),Delete(&'a str)}
pub(crate) fn upstream_operation(r:&Request<Vec<u8>>)->Option<UpstreamOperation<'_>>{
    let path=r.uri().path();
    if r.method()==Method::POST&&path=="/api/admin/upstreams"{return Some(UpstreamOperation::Create);}
    let rest=path.strip_prefix("/api/admin/upstreams/")?;
    if let Some((id,op))=rest.split_once('/'){
        if r.method()!=Method::POST||id.contains('/')||id.is_empty(){return None;}
        return match op{"pause"=>Some(UpstreamOperation::Pause(id,true)),"resume"=>Some(UpstreamOperation::Pause(id,false)),
            "default"=>Some(UpstreamOperation::Default(id)),_=>None};
    }
    if rest.is_empty()||rest=="test"{return None;}
    match r.method(){&Method::PATCH=>Some(UpstreamOperation::Update(rest)),&Method::DELETE=>Some(UpstreamOperation::Delete(rest)),_=>None}
}
#[derive(Default,serde::Deserialize)]
#[serde(default,deny_unknown_fields,rename_all="camelCase")]
struct Input{user:String,name:String,email:String,imap:Option<Endpoint>,smtp:Option<Endpoint>,proxy:Option<Proxy>,sent_copy:String}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint{host:String,port:i64,tls:String,#[serde(default)]username:String,password:Option<String>}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Proxy{mode:String,#[serde(default)]url:String,password:Option<String>}
impl Drop for Endpoint{fn drop(&mut self){if let Some(v)=&mut self.password{v.zeroize();}}}
impl Drop for Proxy{fn drop(&mut self){if let Some(v)=&mut self.password{v.zeroize();}}}

#[derive(Default)]
pub(crate) struct UpstreamEffects{pub end_streams:Option<String>,pub retire:Option<String>}
fn unavailable(_:rusqlite::Error)->Response<Value>{failed()}
fn invalid(code:u32,msg:&str)->Response<Value>{err(StatusCode::BAD_REQUEST,code,msg)}
fn missing()->Response<Value>{err(StatusCode::NOT_FOUND,40430,"upstream_not_found")}
fn no_access()->Response<Value>{err(StatusCode::FORBIDDEN,40301,"forbidden")}
fn may_manage(actor:&User,owner:&User)->bool{
    actor.internal==owner.internal||actor.role=="owner"||actor.role=="admin"&&owner.role=="user"
}
fn endpoint(value:&mut Endpoint,allow_private:bool)->Result<(),Response<Value>>{
    value.host=value.host.trim().trim_end_matches('.').to_ascii_lowercase();
    if !crate::native_provider::valid_configured_mail_host(&value.host){return Err(invalid(40030,"invalid_host"));}
    if !matches!(value.port,1..=65535){return Err(invalid(40031,"invalid_port"));}
    // The candidate cannot send credentials in plaintext.
    if !matches!(value.tls.as_str(),"tls"|"starttls"){return Err(invalid(40032,"invalid_tls_mode"));}
    value.username=value.username.trim().to_owned();
    if value.username.len()>254||value.username.chars().any(char::is_control){return Err(invalid(40004,"invalid_name"));}
    if value.password.as_deref().is_some_and(|s|s.len()>1024||s.bytes().any(|b|matches!(b,0|b'\r'|b'\n'))){
        return Err(invalid(40002,"invalid_password"));
    }
    if !allow_private&&!crate::native_provider::allowed_configured_mail_ip(&value.host){
        return Err(invalid(40035,"private_network_not_allowed"));
    }
    Ok(())
}
fn password_part(value:Option<&String>)->Option<&str>{value.map(String::as_str).filter(|v|!v.is_empty())}
fn seal(settings:&OAuthSettings,account:&str,column:&str,purpose:crate::go_keyring::Purpose,
    plain:Option<&str>)->Result<Option<String>,Response<Value>>{
    plain.map(|raw|settings.keys.seal(purpose,&crate::legacy_rotation::AssociatedData{
        table:"upstreams",row:account,column,
    },raw.as_bytes()).map_err(|_|failed())).transpose()
}
fn normalized(raw:&str,fallback:&str)->Option<String>{
    let s=raw.trim();let s=if s.is_empty(){fallback}else{s};
    (!s.is_empty()&&s.chars().count()<=64&&!s.chars().any(char::is_control)).then(||s.to_owned())
}
struct Current{
    owner:i64,kind:String,address:String,paused:bool,primary:bool,
    imap:(String,i64,String,String),smtp:(String,i64,String,String),has_imap:bool,has_smtp:bool,proxy:String,
}
fn lookup(db:&Connection,id:&str)->Result<Option<Current>,Response<Value>>{
    db.query_row("SELECT user_id,kind,email,paused,is_default,
        coalesce(imap_host,''),coalesce(imap_port,0),coalesce(imap_tls,''),coalesce(imap_username,''),
        coalesce(smtp_host,''),coalesce(smtp_port,0),coalesce(smtp_tls,''),coalesce(smtp_username,''),
        coalesce(password_sealed,'')<>'',coalesce(smtp_password_sealed,'')<>'',coalesce(proxy_url,'')
        FROM upstreams WHERE public_id=?",[id],|r|Ok(Current{
            owner:r.get(0)?,kind:r.get(1)?,address:r.get(2)?,paused:r.get(3)?,primary:r.get(4)?,
            imap:(r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?),smtp:(r.get(9)?,r.get(10)?,r.get(11)?,r.get(12)?),
            has_imap:r.get(13)?,has_smtp:r.get(14)?,proxy:r.get(15)?,
        })).optional().map_err(unavailable)
}
fn changed(current:&(String,i64,String,String),endpoint:&Endpoint)->bool{
    current.0!=endpoint.host||current.1!=endpoint.port||current.2!=endpoint.tls||current.3!=endpoint.username
}

fn apply(db:&Connection,settings:&OAuthSettings,id:&str,current:&Current,input:Input,at:&str)
    ->Result<bool,Response<Value>>{
    use crate::go_keyring::Purpose;
    let mut input=input;
    let new_addr=if input.email.is_empty(){None}else{Some(email(&input.email).ok_or_else(||invalid(40001,"invalid_email"))?)};
    let label=if input.name.is_empty(){None}else{Some(normalized(&input.name,new_addr.as_deref().unwrap_or(""))
        .ok_or_else(||invalid(40004,"invalid_name"))?)};
    if !matches!(input.sent_copy.as_str(),""|"server"|"auto"|"gateway"){return Err(invalid(40036,"invalid_sent_copy"));}
    if current.kind!="imap"&&(input.imap.is_some()||input.smtp.is_some()){
        return Err(err(StatusCode::CONFLICT,40930,"upstream_kind_managed"));
    }
    let allow_private:Option<String>=db.query_row("SELECT value FROM settings WHERE key='security.allow_private_networks'",
        [],|r|r.get(0)).optional().map_err(unavailable)?;
    let enabled=allow_private.as_deref()==Some("true");
    db.execute("UPDATE upstreams SET email=coalesce(?,email),name=coalesce(?,name),sent_copy=coalesce(nullif(?,''),sent_copy),
        address_pending=CASE WHEN ? IS NOT NULL THEN 0 ELSE address_pending END,updated_at=? WHERE public_id=?",
        params![new_addr,label,input.sent_copy,new_addr,at,id]).map_err(unavailable)?;
    let mut reconnect=false;
    if let Some(mut ep)=input.imap.take(){
        endpoint(&mut ep,enabled)?;
        if ep.username.is_empty(){ep.username=new_addr.as_deref().unwrap_or(&current.address).to_owned();}
        let plain=password_part(ep.password.as_ref());
        if changed(&current.imap,&ep)&&current.has_imap&&plain.is_none(){return Err(invalid(40034,"missing_password"));}
        let cipher=seal(settings,id,"password_sealed",Purpose::UpstreamSecret,plain)?;
        db.execute("UPDATE upstreams SET imap_host=?,imap_port=?,imap_tls=?,imap_username=?,password_sealed=coalesce(?,password_sealed)
            WHERE public_id=?",params![ep.host,ep.port,ep.tls,ep.username,cipher,id]).map_err(unavailable)?;
        reconnect=true;
    }
    if let Some(mut ep)=input.smtp.take(){
        endpoint(&mut ep,enabled)?;
        let plain=password_part(ep.password.as_ref());
        if changed(&current.smtp,&ep)&&(current.has_imap||current.has_smtp)&&!current.smtp.0.is_empty()&&plain.is_none(){
            return Err(invalid(40034,"missing_password"));
        }
        let cipher=seal(settings,id,"smtp_password_sealed",Purpose::UpstreamSecret,plain)?;
        db.execute("UPDATE upstreams SET smtp_host=?,smtp_port=?,smtp_tls=?,smtp_username=?,smtp_password_sealed=coalesce(?,smtp_password_sealed)
            WHERE public_id=?",params![ep.host,ep.port,ep.tls,ep.username,cipher,id]).map_err(unavailable)?;
        reconnect=true;
    }
    if let Some(proxy)=input.proxy.take(){
        let url=proxy.url.trim();
        if !matches!(proxy.mode.as_str(),"none"|"custom"|"follow")||proxy.mode=="custom"&&!crate::native_provider::valid_saved_proxy_url(url)
            ||proxy.password.as_ref().is_some_and(|s|s.len()>255||s.as_bytes().contains(&0)){
            return Err(invalid(40033,"invalid_proxy"));
        }
        let (dest,clear)=if proxy.mode=="custom"{(url,url!=current.proxy)}else{("",true)};
        let secret=if proxy.mode=="custom"{password_part(proxy.password.as_ref())}else{None};
        let cipher=seal(settings,id,"proxy_password_sealed",Purpose::ProxySecret,secret)?;
        db.execute("UPDATE upstreams SET proxy_mode=?,proxy_url=?,proxy_password_sealed=coalesce(?,CASE WHEN ? THEN '' ELSE proxy_password_sealed END)
            WHERE public_id=?",params![proxy.mode,dest,cipher,clear,id]).map_err(unavailable)?;
        reconnect=true;
    }
    if reconnect&&!current.paused{
        db.execute("UPDATE upstreams SET status='syncing',status_code=0,status_since=?,last_error='' WHERE public_id=?",
            params![at,id]).map_err(unavailable)?;
    }
    Ok(reconnect)
}
impl AdminAccounts{
    pub(crate) fn route_upstream(&self,req:&Request<Vec<u8>>,action:UpstreamOperation<'_>,now:DateTime<Utc>)
        ->(Response<Value>,UpstreamEffects){
        match self.upstream_write(req,action,now){Ok(v)=>v,Err(e)=>(e,UpstreamEffects::default())}
    }
    fn upstream_write(&self,req:&Request<Vec<u8>>,action:UpstreamOperation<'_>,now:DateTime<Utc>)
        ->Result<(Response<Value>,UpstreamEffects),Response<Value>>{
        if req.body().len()>MAX_REQUEST{return Err(err(StatusCode::PAYLOAD_TOO_LARGE,41300,"request_too_large"));}
        let Some(peer)=req.extensions().get::<TrustedPeer>().map(|x|x.ip())else{return Err(rejected());};
        let settings=self.oauth_settings.as_ref().ok_or_else(failed)?;
        let mut state=self.shared.lock().map_err(|_|failed())?;
        let Some((_,actor))=principal(&state.db,req,&now).map_err(|_|failed())?else{return Err(rejected());};
        if !super::super::admin_tasks::csrf(req){return Err(err(StatusCode::FORBIDDEN,40300,"csrf_failed"));}
        let input:Input=if matches!(action,UpstreamOperation::Create|UpstreamOperation::Update(_)){
            if !req.headers().get(header::CONTENT_TYPE).and_then(|h|h.to_str().ok()).and_then(|v|v.split(';').next())
                .is_some_and(|v|v.trim().eq_ignore_ascii_case("application/json")){
                return Err(err(StatusCode::UNSUPPORTED_MEDIA_TYPE,41500,"unsupported_media_type"));
            }
            serde_json::from_slice(req.body()).map_err(|_|bad())?
        }else{Input::default()};
        let at=shape(&now);
        let tx=state.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(unavailable)?;
        let (id,owner,current)=match action{
            UpstreamOperation::Create=>{
                let target=if input.user.is_empty(){actor.public.as_str()}else{input.user.as_str()};
                let owner=tx.query_row(&format!("{USERS} WHERE public_id=?"),[target],user_row)
                    .optional().map_err(unavailable)?.ok_or_else(||err(StatusCode::NOT_FOUND,40401,"user_not_found"))?;
                if !may_manage(&actor,&owner)||owner.disabled{return Err(no_access());}
                let addr=email(&input.email).ok_or_else(||invalid(40001,"invalid_email"))?;
                let label=normalized(&input.name,&addr).ok_or_else(||invalid(40004,"invalid_name"))?;
                let ep=input.imap.as_ref().ok_or_else(||invalid(40030,"invalid_host"))?;
                if password_part(ep.password.as_ref()).is_none(){return Err(invalid(40034,"missing_password"));}
                let id=format!("a{}",app_base32(&random::<12>().map_err(|_|failed())?));
                let first:bool=tx.query_row("SELECT NOT EXISTS(SELECT 1 FROM upstreams WHERE user_id=?)",
                    [owner.internal],|r|r.get(0)).map_err(unavailable)?;
                tx.execute("INSERT INTO upstreams(public_id,user_id,kind,name,email,proxy_mode,paused,is_default,address_pending,status,
                    status_code,status_since,sent_copy,created_at,updated_at) VALUES(?,?,'imap',?,?,'follow',0,?,0,'syncing',0,?,'auto',?,?)",
                    params![id,owner.internal,label,addr,first,at,at,at]).map_err(unavailable)?;
                let current=lookup(&tx,&id)?.ok_or_else(failed)?;
                (id,owner,current)
            }
            UpstreamOperation::Update(raw)|UpstreamOperation::Pause(raw,_)|UpstreamOperation::Default(raw)|UpstreamOperation::Delete(raw)=>{
                let id=super::super::admin_directory::decode_public_id(raw).ok_or_else(missing)?;
                let current=lookup(&tx,&id)?.ok_or_else(missing)?;
                let owner=tx.query_row(&format!("{USERS} WHERE id=?"),[current.owner],user_row)
                    .optional().map_err(unavailable)?.ok_or_else(missing)?;
                if !may_manage(&actor,&owner){return Err(missing());}
                (id,owner,current)
            }
        };
        let retire=match action{
            UpstreamOperation::Create|UpstreamOperation::Update(_)=>{
                apply(&tx,settings,&id,&current,input,&at)?&&matches!(action,UpstreamOperation::Update(_))
            }
            UpstreamOperation::Pause(_,paused)=>{
                if current.paused!=paused{
                    tx.execute("UPDATE upstreams SET paused=?,status=?,status_code=?,status_since=?,updated_at=? WHERE public_id=?",
                        params![paused,if paused{"paused"}else{"syncing"},if paused{42310}else{0},at,at,id]).map_err(unavailable)?;
                }
                current.paused!=paused
            }
            UpstreamOperation::Default(_)=>{
                tx.execute("UPDATE upstreams SET is_default=(public_id=?),updated_at=? WHERE user_id=?",
                    params![id,at,owner.internal]).map_err(unavailable)?;
                false
            }
            UpstreamOperation::Delete(_)=>{
                for sql in ["DELETE FROM identities WHERE account_id=?","DELETE FROM email_submissions WHERE account_id=?",
                    "DELETE FROM object_changes WHERE account_id=?","DELETE FROM object_change_floors WHERE account_id=?",
                    "DELETE FROM upstreams WHERE public_id=?"]{tx.execute(sql,[&id]).map_err(unavailable)?;}
                if current.primary{
                    tx.execute("UPDATE upstreams SET is_default=1,updated_at=? WHERE id=(SELECT id FROM upstreams WHERE user_id=? ORDER BY id LIMIT 1)",
                        params![at,owner.internal]).map_err(unavailable)?;
                }
                true
            }
        };
        let reply=if matches!(action,UpstreamOperation::Delete(_)){ok(json!({}))}else{
            let card=super::super::admin_directory::written_upstream_card(&tx,&id).map_err(unavailable)?.ok_or_else(failed)?;
            ok(card)
        };
        devices_audit(&tx,&actor,req.method().as_str(),req.uri().path(),peer,&now).map_err(|_|failed())?;
        tx.commit().map_err(unavailable)?;
        Ok((reply,UpstreamEffects{end_streams:Some(owner.public),retire:retire.then_some(id)}))
    }
}
