//! Session-bound users lifecycle over the pre-existing Go catalogue.
use super::*;
use zeroize::Zeroize;

#[derive(Clone,Copy)]
pub(crate) enum UserOperation<'a>{Create,Update(&'a str),Delete(&'a str)}
pub(crate) fn user_operation(req:&Request<Vec<u8>>)->Option<UserOperation<'_>>{
    if req.method()==Method::POST&&req.uri().path()=="/api/admin/users"{return Some(UserOperation::Create);}
    let raw=req.uri().path().strip_prefix("/api/admin/users/")?;
    if raw.is_empty()||raw.contains('/'){return None;}
    match req.method(){
        &Method::PATCH=>Some(UserOperation::Update(raw)),
        &Method::DELETE=>Some(UserOperation::Delete(raw)),
        _=>None,
    }
}
#[derive(Default)]
pub(crate) struct UserEffects{pub end_streams:Option<String>,pub retire:Vec<String>}
#[derive(Default,serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Input{email:Option<String>,name:Option<String>,role:Option<String>,password:Option<String>,disabled:Option<bool>}
impl Drop for Input{fn drop(&mut self){if let Some(s)=&mut self.password{s.zeroize();}}}
fn storage(_:rusqlite::Error)->AccountsUnavailable{AccountsUnavailable}
fn blocked()->Response<Value>{err(StatusCode::FORBIDDEN,40301,"forbidden")}
fn locked()->Response<Value>{err(StatusCode::FORBIDDEN,40302,"cannot_modify_self")}
fn gone()->Response<Value>{err(StatusCode::NOT_FOUND,40401,"user_not_found")}
fn taken()->Response<Value>{err(StatusCode::CONFLICT,40900,"email_taken")}
fn invalid(code:u32,why:&str)->Response<Value>{err(StatusCode::BAD_REQUEST,code,why)}
fn assigned(actor:&User,role:&str)->bool{
    (actor.role=="owner"&&matches!(role,"admin"|"user"))||actor.role=="admin"&&role=="user"
}
fn allowed(actor:&User,target:&User)->bool{
    actor.role=="owner"||actor.role=="admin"&&(target.role=="user"||actor.internal==target.internal)
}
fn name(s:&str)->Option<String>{
    let s=s.trim();
    (!s.is_empty()&&s.chars().count()<=64&&!s.chars().any(char::is_control)).then(||s.to_owned())
}
fn duplicate(db:&Connection,value:&str,except:i64)->Result<bool,AccountsUnavailable>{
    db.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE email=? AND id<>?)",
        params![value,except],|r|r.get(0)).map_err(storage)
}
fn accounts(db:&Connection,user:i64)->Result<Vec<String>,AccountsUnavailable>{
    let mut q=db.prepare("SELECT public_id FROM upstreams WHERE user_id=? ORDER BY public_id LIMIT 10001").map_err(storage)?;
    let rows=q.query_map([user],|r|r.get::<_,String>(0)).map_err(storage)?
        .collect::<rusqlite::Result<Vec<_>>>().map_err(storage)?;
    if rows.len()>10000{return Err(AccountsUnavailable);}
    Ok(rows)
}
impl AdminAccounts{
    pub(crate) fn route_user(&self,req:&Request<Vec<u8>>,op:UserOperation<'_>,at:DateTime<Utc>)
        ->(Response<Value>,UserEffects){
        match self.write_user(req,op,at){
            Ok(v)=>v,
            Err(e)=>(e,UserEffects::default()),
        }
    }
    fn write_user(&self,req:&Request<Vec<u8>>,op:UserOperation<'_>,at:DateTime<Utc>)
        ->Result<(Response<Value>,UserEffects),Response<Value>>{
        if req.body().len()>MAX_REQUEST{return Err(err(StatusCode::PAYLOAD_TOO_LARGE,41300,"request_too_large"));}
        let Some(peer)=req.extensions().get::<TrustedPeer>().map(|x|x.ip())else{return Err(rejected());};
        let mut state=self.shared.lock().map_err(|_|failed())?;
        let Some((_,actor))=principal(&state.db,req,&at).map_err(|_|failed())?else{return Err(rejected());};
        if !super::super::admin_tasks::csrf(req){return Err(err(StatusCode::FORBIDDEN,40300,"csrf_failed"));}
        if !matches!(actor.role.as_str(),"admin"|"owner"){return Err(blocked());}
        let mut body:Input=match op{
            UserOperation::Delete(_)=>Input::default(),
            _=>{
                if !req.headers().get(header::CONTENT_TYPE).and_then(|x|x.to_str().ok())
                    .and_then(|x|x.split(';').next()).is_some_and(|s|s.trim().eq_ignore_ascii_case("application/json")){
                    return Err(err(StatusCode::UNSUPPORTED_MEDIA_TYPE,41500,"unsupported_media_type"));
                }
                serde_json::from_slice(req.body()).map_err(|_|bad())?
            }
        };
        if body.role.as_deref().is_some_and(|r|!r.is_empty()&&!matches!(r,"admin"|"user")){return Err(invalid(40003,"invalid_role"));}
        if body.role.as_deref()==Some("")&&!matches!(op,UserOperation::Create){return Err(invalid(40003,"invalid_role"));}
        let address=body.email.take().map(|s|email(&s).ok_or_else(||invalid(40001,"invalid_email"))).transpose()?;
        let mut label=body.name.take();
        if let Some(pass)=body.password.as_deref(){
            if !password(pass){return Err(invalid(40002,"invalid_password"));}
        }
        let timestamp=shape(&at);
        let tx=state.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_|failed())?;
        let (reply,effects)=match op{
            UserOperation::Create=>{
                if body.disabled.is_some(){return Err(bad());}
                let addr=address.ok_or_else(||invalid(40001,"invalid_email"))?;
                let role=body.role.as_deref().filter(|s|!s.is_empty()).unwrap_or("user");
                if !assigned(&actor,role){return Err(blocked());}
                let raw_name=label.take().unwrap_or_default();
                let visible=name(if raw_name.trim().is_empty(){addr.split_once('@').map(|v|v.0).unwrap_or("")}
                    else{&raw_name}).ok_or_else(||invalid(40004,"invalid_name"))?;
                let pass=body.password.as_deref().ok_or_else(||invalid(40002,"invalid_password"))?;
                if duplicate(&tx,&addr,0).map_err(|_|failed())?{return Err(taken());}
                let secret=Zeroizing::new(new_hash(&self.hashes,pass).map_err(|_|failed())?);
                let id=uuid(&at).map_err(|_|failed())?;
                tx.execute("INSERT INTO users(public_id,email,name,role,password_hash,disabled,created_at,updated_at)
                    VALUES(?,?,?,?,?,0,?,?)",params![id,addr,visible,role,secret.as_str(),timestamp,timestamp])
                    .map_err(|_|failed())?;
                let u=tx.query_row(&format!("{USERS} WHERE public_id=?"),[id],user_row).map_err(|_|failed())?;
                (ok(view(&u).map_err(|_|failed())?),UserEffects::default())
            }
            UserOperation::Update(raw)|UserOperation::Delete(raw)=>{
                let id=super::super::admin_directory::decode_public_id(raw).ok_or_else(gone)?;
                let target=tx.query_row(&format!("{USERS} WHERE public_id=?"),[&id],user_row)
                    .optional().map_err(|_|failed())?.ok_or_else(gone)?;
                if !allowed(&actor,&target){return Err(blocked());}
                let self_edit=actor.internal==target.internal;
                if matches!(op,UserOperation::Delete(_)){
                    if self_edit||target.role=="owner"{return Err(locked());}
                    let owned=accounts(&tx,target.internal).map_err(|_|failed())?;
                    // Old SQLite catalogue rows are removed atomically. The
                    // inactive index files remain for a supervised cleanup.
                    for account in &owned{
                        for sql in ["DELETE FROM identities WHERE account_id=?","DELETE FROM email_submissions WHERE account_id=?",
                            "DELETE FROM object_changes WHERE account_id=?","DELETE FROM object_change_floors WHERE account_id=?"]{
                            tx.execute(sql,[account]).map_err(|_|failed())?;
                        }
                    }
                    for sql in ["DELETE FROM app_passwords WHERE user_id=?","DELETE FROM upstreams WHERE user_id=?",
                        "DELETE FROM admin_sessions WHERE user_id=?","DELETE FROM users WHERE id=?"]{
                        tx.execute(sql,[target.internal]).map_err(|_|failed())?;
                    }
                    (ok(json!({})),UserEffects{end_streams:Some(target.public),retire:owned})
                }else{
                    let new_role=body.role.as_deref().filter(|s|*s!=target.role);
                    let disabled=body.disabled.filter(|v|*v!=target.disabled);
                    if (self_edit||target.role=="owner")&&(new_role.is_some()||disabled.is_some()||body.password.is_some()){
                        return Err(locked());
                    }
                    if new_role.is_some_and(|role|!assigned(&actor,role)){return Err(blocked());}
                    let new_addr=address.as_deref().filter(|s|*s!=target.email);
                    if let Some(addr)=new_addr{
                        if duplicate(&tx,addr,target.internal).map_err(|_|failed())?{return Err(taken());}
                    }
                    let new_name=label.as_deref().map(|v|name(v).ok_or_else(||invalid(40004,"invalid_name"))).transpose()?;
                    let pass=body.password.as_deref().map(|v|new_hash(&self.hashes,v).map(Zeroizing::new).map_err(|_|failed())).transpose()?;
                    if disabled==Some(true)||pass.is_some(){
                        tx.execute("DELETE FROM admin_sessions WHERE user_id=?",[target.internal]).map_err(|_|failed())?;
                    }
                    let retired=if disabled==Some(true){accounts(&tx,target.internal).map_err(|_|failed())?}else{Vec::new()};
                    if new_addr.is_some()||new_name.is_some()||new_role.is_some()||disabled.is_some()||pass.is_some(){
                        tx.execute("UPDATE users SET email=coalesce(?,email),name=coalesce(?,name),role=coalesce(?,role),
                            disabled=coalesce(?,disabled),password_hash=coalesce(?,password_hash),updated_at=? WHERE id=?",
                            params![new_addr,new_name,new_role,disabled,pass.as_ref().map(|p|p.as_str()),timestamp,target.internal])
                            .map_err(|_|failed())?;
                    }
                    let u=tx.query_row(&format!("{USERS} WHERE id=?"),[target.internal],user_row).map_err(|_|failed())?;
                    let end=(disabled==Some(true)||new_addr.is_some()).then_some(target.public);
                    (ok(view(&u).map_err(|_|failed())?),UserEffects{end_streams:end,retire:retired})
                }
            }
        };
        devices_audit(&tx,&actor,req.method().as_str(),req.uri().path(),peer,&at).map_err(|_|failed())?;
        tx.commit().map_err(|_|failed())?;
        Ok((reply,effects))
    }
}
