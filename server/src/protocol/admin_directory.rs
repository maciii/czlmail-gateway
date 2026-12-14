//! Legacy authenticated administrative directory reads, on a detached snapshot.
use super::{admin_reads::{envelope,failed,fmt_time,optional_time,rejected},
    registry::{Registry,Status}};
use http::{Request,Response,StatusCode};
use rusqlite::{Connection,OptionalExtension,Row,params};
use serde_json::{Value,json};

pub(super) enum Target {
    Users,
    User(Option<String>),
    Upstreams(String),
    Upstream(Option<String>),
    Identities(Option<String>),
}
fn decoded(s:&str, form:bool)->Option<String>{
    let raw=s.as_bytes();
    let mut out=Vec::with_capacity(raw.len());
    let mut i=0;
    let hex=|b:u8|(b as char).to_digit(16).map(|v|v as u8);
    while i<raw.len(){
        match raw[i]{
            b'%'=>{out.push(hex(*raw.get(i+1)?)?*16+hex(*raw.get(i+2)?)?);i+=3;}
            b'+' if form=>{out.push(b' ');i+=1;}
            b=>{out.push(b);i+=1;}
        }
    }
    String::from_utf8(out).ok()
}
pub(super) fn decode_public_id(raw:&str)->Option<String>{id(raw)}
fn id(raw:&str)->Option<String>{
    decoded(raw,false).filter(|v| !v.is_empty()&&v.len()<=64&&
        v.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'_'||c==b'-'))
}
pub(super) fn target(req:&Request<Vec<u8>>)->Option<Target>{
    if req.method()!=http::Method::GET{return None;}
    match req.uri().path(){
        "/api/admin/users"=>Some(Target::Users),
        "/api/admin/upstreams"=>{
            let selected=req.uri().query().unwrap_or_default().split('&')
                .filter_map(|pair|{
                    let (k,v)=pair.split_once('=').unwrap_or((pair,""));
                    (decoded(k,true)?.as_str()=="user").then(||decoded(v,true)).flatten()
                }).next().unwrap_or_default();
            Some(Target::Upstreams(selected))
        }
        path=>{
            if let Some(raw)=path.strip_prefix("/api/admin/users/").filter(|s|!s.contains('/')){
                return Some(Target::User(id(raw)));
            }
            let raw=path.strip_prefix("/api/admin/upstreams/")?;
            if let Some(account)=raw.strip_suffix("/identities").filter(|s|!s.contains('/')){
                return Some(Target::Identities(id(account)));
            }
            if !raw.contains('/'){return Some(Target::Upstream(id(raw)));}
            None
        }
    }
}
fn ok(data:Value)->Response<Value>{envelope(StatusCode::OK,200,"success",data)}
fn no_access()->Response<Value>{envelope(StatusCode::FORBIDDEN,40301,"forbidden",json!({}))}
fn missing_user()->Response<Value>{envelope(StatusCode::NOT_FOUND,40401,"user_not_found",json!({}))}
fn missing_upstream()->Response<Value>{
    envelope(StatusCode::NOT_FOUND,40430,"upstream_not_found",json!({}))
}
struct User {internal:i64,public:String,role:String}
fn user(db:&Connection,public:&str,active:bool)->rusqlite::Result<Option<User>> {
    db.query_row("SELECT id,public_id,role FROM users WHERE public_id=? AND (NOT ? OR disabled=0)",
        params![public,active],|r|Ok(User{internal:r.get(0)?,public:r.get(1)?,role:r.get(2)?})).optional()
}
fn admin(actor:&User)->bool{matches!(actor.role.as_str(),"admin"|"owner")}
fn manages(actor:&User,target:&User)->bool{
    actor.internal==target.internal||actor.role=="owner"||(actor.role=="admin"&&target.role=="user")
}
fn bad_time(_:())->rusqlite::Error{rusqlite::Error::InvalidQuery}
fn user_view(r:&Row<'_>)->rusqlite::Result<Value>{
    let created:Option<String>=r.get(6)?;
    Ok(json!({"id":r.get::<_,String>(0)?,"email":r.get::<_,String>(1)?,
        "name":r.get::<_,String>(2)?,"role":r.get::<_,String>(3)?,"disabled":r.get::<_,bool>(4)?,
        "lastLoginAt":optional_time(r.get(5)?).map_err(bad_time)?,
        "createdAt":fmt_time(created.as_deref()).map_err(bad_time)?}))
}
const USER_FIELDS:&str="SELECT public_id,email,name,role,disabled,last_login_at,created_at FROM users";
const UPSTREAM_FIELDS:&str="SELECT a.public_id,u.public_id,a.kind,a.name,a.email,
    a.imap_host,a.imap_port,a.imap_tls,a.imap_username,
    a.smtp_host,a.smtp_port,a.smtp_tls,a.smtp_username,
    coalesce(a.password_sealed,'')!='',(coalesce(a.password_sealed,'')!='' OR coalesce(a.smtp_password_sealed,'')!=''),
    a.proxy_mode,a.proxy_url,coalesce(a.proxy_password_sealed,'')!='',
    a.paused,a.is_default,a.sent_copy,a.address_pending,a.status,a.status_code,a.status_since,a.server_caps,a.created_at
    FROM upstreams a JOIN users u ON u.id=a.user_id";
fn string(r:&Row<'_>,index:usize)->rusqlite::Result<String>{Ok(r.get::<_,Option<String>>(index)?.unwrap_or_default())}
fn number(r:&Row<'_>,index:usize)->rusqlite::Result<i64>{Ok(r.get::<_,Option<i64>>(index)?.unwrap_or_default())}
fn caps(raw:&str)->Value{
    let Ok(Value::Object(known))=serde_json::from_str(raw) else{return json!({});};
    let mut out=serde_json::Map::new();
    for k in ["condstore","qresync","idle","notify","move","uidplus","objectid","xguid","specialUse","listStatus","sort"]{
        let field=known.iter().find(|(source,_)|source.eq_ignore_ascii_case(k)).map(|(_,v)|v);
        if let Some(v)=field && !(v.is_null()||v.is_boolean()){return json!({});}
        out.insert(k.into(),json!(field.and_then(Value::as_bool).unwrap_or(false)));
    }
    Value::Object(out)
}
/// Preserve the existing password-presence fields without selecting sealed
/// values. Never expose unstructured remote error strings in an offline view.
#[cfg(feature="provider-source")]
pub(super) fn written_upstream_card(db:&Connection,id:&str)->rusqlite::Result<Option<Value>>{
    db.query_row(&format!("{UPSTREAM_FIELDS} WHERE a.public_id=?"),[id],
        |r|upstream_view(r,&Registry::default())).optional()
}
fn upstream_view(r:&Row<'_>,registry:&Registry)->rusqlite::Result<Value>{
    let public=r.get::<_,String>(0)?;
    let paused=r.get::<_,bool>(18)?;
    let since:Option<String>=r.get(24)?;
    let saved=Status{state:string(r,22)?,code:number(r,23)?,since_utc:since.clone().unwrap_or_default(),progress:None};
    let (seen,_)=registry.project(&public,saved,paused);
    let code=if paused{42310}else{seen.code};
    let status_since=if seen.since_utc.is_empty(){None}
        else{optional_time(Some(seen.since_utc)).map_err(bad_time)?.filter(|s|s!="0001-01-01T00:00:00Z")};
    let address=string(r,16)?;
    // The Go schema specifies URLs without a password. Fail closed instead
    // of reflecting a tampered authority with a password or ambiguous escapes.
    let usable=address.split_once("://").is_some_and(|(scheme,rest)|{
        if !matches!(scheme,"socks5"|"socks5h"|"http"|"https") || rest.contains(['?','#']) {return false;}
        let authority=rest.split(['/', '?', '#']).next().unwrap_or_default();
        !authority.is_empty() && match authority.split_once('@'){
            Some((userinfo,host))=>!host.contains('@')&&!userinfo.contains(':')&&!userinfo.contains('%'),
            None=>!authority.contains('%'),
        }
    });
    Ok(json!({"id":public,"userId":r.get::<_,String>(1)?,"kind":string(r,2)?,"name":string(r,3)?,
        "email":string(r,4)?,"imap":{"host":string(r,5)?,"port":number(r,6)?,"tls":string(r,7)?,
        "username":string(r,8)?,"hasPassword":r.get::<_,bool>(13)?},
        "smtp":{"host":string(r,9)?,"port":number(r,10)?,"tls":string(r,11)?,
        "username":string(r,12)?,"hasPassword":r.get::<_,bool>(14)?},
        "proxy":{"mode":string(r,15)?,"url":if usable{address}else{String::new()},"hasPassword":r.get::<_,bool>(17)?},
        "paused":paused,"isDefault":r.get::<_,bool>(19)?,"sentCopy":string(r,20)?,
        "addressPending":r.get::<_,bool>(21)?,
        "status":{"state":seen.state,"code":(code!=0).then_some(code),"since":status_since,
            "detail":"","initialSync":seen.progress.map(|(done,total)|json!({"done":done,"total":total}))},
        "capabilities":caps(&string(r,25)?),"mailboxes":null,
        "createdAt":optional_time(r.get(26)?).map_err(bad_time)?}))
}
fn identities(db:&Connection,account:&str)->rusqlite::Result<Value>{
    let mut q=db.prepare("SELECT public_id,source,email,name,reply_to,bcc,text_signature,html_signature,updated_at
        FROM identities WHERE account_id=? ORDER BY CASE source WHEN 'primary' THEN 0 WHEN 'provider' THEN 1 ELSE 2 END,id")?;
    let rows=q.query_map([account],|r|{
        let list=|raw:String| -> Value {
            match serde_json::from_str(&raw){Ok(Value::Array(a))=>Value::Array(a),_=>json!([])}
        };
        let source=string(r,1)?;
        Ok(json!({"id":string(r,0)?,"source":source,"email":string(r,2)?,"name":string(r,3)?,
            "replyTo":list(string(r,4)?),"bcc":list(string(r,5)?),"textSignature":string(r,6)?,
            "htmlSignature":string(r,7)?,"mayDelete":source=="alias",
            "updatedAt":optional_time(r.get(8)?).map_err(bad_time)?}))
    })?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(json!(rows))
}
fn upstream_owner(db:&Connection,account:&str)->rusqlite::Result<Option<User>> {
    db.query_row("SELECT u.id,u.public_id,u.role FROM upstreams a JOIN users u ON u.id=a.user_id
        WHERE a.public_id=?",[account],|r|Ok(User{internal:r.get(0)?,public:r.get(1)?,role:r.get(2)?})).optional()
}
pub(super) fn read(db:&Connection,registry:&Registry,who:&str,thing:Target)->Response<Value>{
    let result:rusqlite::Result<Response<Value>>=(||{
        let tx=db.unchecked_transaction()?;
        let Some(actor)=user(&tx,who,true)? else{return Ok(rejected());};
        let data=match thing{
            Target::Users=>{
                if !admin(&actor){return Ok(no_access());}
                let mut s=tx.prepare(&format!("{USER_FIELDS} ORDER BY id"))?;
                let rows=s.query_map([],user_view)?.collect::<rusqlite::Result<Vec<_>>>()?;
                json!(rows)
            }
            Target::User(selected)=>{
                if !admin(&actor){return Ok(no_access());}
                let Some(selected)=selected else{return Ok(missing_user());};
                let v=tx.query_row(&format!("{USER_FIELDS} WHERE public_id=?"),[selected],user_view).optional()?;
                let Some(v)=v else{return Ok(missing_user());};
                v
            }
            Target::Upstreams(selected)=>{
                let owner=if selected.is_empty()||selected==actor.public{actor.internal}else{
                    let Some(owner)=user(&tx,&selected,false)? else{return Ok(missing_user());};
                    if !manages(&actor,&owner){return Ok(no_access());}
                    owner.internal
                };
                let mut s=tx.prepare(&format!("{UPSTREAM_FIELDS} WHERE a.user_id=? ORDER BY a.id"))?;
                let rows=s.query_map([owner],|r|upstream_view(r,registry))?.collect::<rusqlite::Result<Vec<_>>>()?;
                json!(rows)
            }
            Target::Upstream(selected)=>{
                let Some(selected)=selected else{return Ok(missing_upstream());};
                let Some(owner)=upstream_owner(&tx,&selected)? else{return Ok(missing_upstream());};
                if !manages(&actor,&owner){return Ok(missing_upstream());}
                let v=tx.query_row(&format!("{UPSTREAM_FIELDS} WHERE a.public_id=?"),[selected],
                    |r|upstream_view(r,registry)).optional()?;
                let Some(v)=v else{return Ok(missing_upstream());};
                v
            }
            Target::Identities(selected)=>{
                let Some(selected)=selected else{return Ok(missing_upstream());};
                let Some(owner)=upstream_owner(&tx,&selected)? else{return Ok(missing_upstream());};
                if !manages(&actor,&owner){return Ok(missing_upstream());}
                // Existing rows only: no live service's lazy identity bootstrap.
                identities(&tx,&selected)?
            }
        };
        tx.commit()?;
        Ok(ok(data))
    })();
    result.unwrap_or_else(|_|failed())
}

#[cfg(test)]
mod cases{
    use super::*;
    #[test]
    fn scoping_matches_legacy_roles_and_never_returns_password_fields(){
        let db=Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE users(id,public_id,role,disabled,email,name,last_login_at,created_at);
            INSERT INTO users VALUES(1,'root','owner',0,'root@example.invalid','root',NULL,'2026-01-01');
            INSERT INTO users VALUES(2,'helper','admin',0,'helper@example.invalid','helper',NULL,'2026-01-01');
            INSERT INTO users VALUES(3,'worker','user',0,'worker@example.invalid','worker',NULL,'2026-01-01');
            INSERT INTO users VALUES(4,'disabled','admin',1,'disabled@example.invalid','disabled',NULL,'2026-01-01');
            CREATE TABLE upstreams(public_id,user_id,kind,name,email,imap_host,imap_port,imap_tls,imap_username,
                smtp_host,smtp_port,smtp_tls,smtp_username,password_sealed,smtp_password_sealed,proxy_mode,
                proxy_url,proxy_password_sealed,paused,is_default,sent_copy,address_pending,status,status_code,
                status_since,server_caps,created_at);
            INSERT INTO upstreams(public_id,user_id,kind,name,email,password_sealed,proxy_url,
               proxy_password_sealed,paused,is_default,address_pending,status)
               VALUES('sample-box',3,'imap','example','worker@example.invalid','synthetic-redaction-marker',
                   'socks5://user:synthetic-redaction-marker@localhost:1080','synthetic-redaction-marker',
                   1,1,0,'paused');").unwrap();
        let registry=Registry::default();
        assert_eq!(read(&db,&registry,"worker",Target::Users).status(),StatusCode::FORBIDDEN);
        assert_eq!(read(&db,&registry,"disabled",Target::Users).status(),StatusCode::UNAUTHORIZED);
        assert_eq!(read(&db,&registry,"helper",Target::Upstreams("root".into())).status(),StatusCode::FORBIDDEN);
        let allowed=read(&db,&registry,"helper",Target::Upstream(Some("sample-box".into())));
        let v=&allowed.body()["data"];
        assert_eq!(v["smtp"]["hasPassword"],true);
        assert_eq!(v["proxy"]["hasPassword"],true);
        assert_eq!(v["proxy"]["url"],"");
        assert_eq!(v["status"]["code"],42310);
        assert!(!v.to_string().contains("synthetic-redaction-marker"));
        assert_eq!(read(&db,&registry,"root",Target::Users).body()["data"].as_array().unwrap().len(),4);
    }
}
