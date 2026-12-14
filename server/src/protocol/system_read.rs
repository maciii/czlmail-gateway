//! Read-only original admin system shape, projected from the owned app.
//! No read of key/check contents, real env variables, or caller-supplied paths.
use super::{AdminSession,AdminSessionPort,admin_reads::{envelope,failed,rejected},registry::canonical};
use chrono::{DateTime,Utc};
use http::{Request,Response,StatusCode};
use rusqlite::{Connection,OptionalExtension};
use serde_json::{Value,json};
use std::{fs,path::Path};

pub(crate) struct SystemSnapshot<'a>{
    pub root:&'a Path,
    pub env:&'a Value,
    pub version:&'a str,
    pub base:&'a str,
    pub since:&'a DateTime<Utc>,
    pub online:usize,
    pub web:bool,
}
fn ordinary(m:&fs::Metadata)->bool{
    if m.file_type().is_symlink(){return false;}
    #[cfg(windows)]{
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes()&0x400!=0{return false;}
    }
    true
}
fn bytes_where(root:&Path,acceptable:impl Fn(&str)->bool)->u64{
    let Ok(m)=fs::symlink_metadata(root)else{return 0;};
    if !ordinary(&m)||!m.is_dir(){return 0;}
    fs::read_dir(root).into_iter().flatten().take(8192)
        .filter_map(Result::ok).filter(|entry|entry.file_name().to_str().is_some_and(&acceptable))
        .filter_map(|entry|fs::symlink_metadata(entry.path()).ok()).filter(|m|m.is_file()&&ordinary(m))
        .fold(0u64,|total,m|total.saturating_add(m.len()))
}
fn meta(db:&Connection,key:&str)->rusqlite::Result<Option<String>>{
    db.query_row("SELECT value FROM meta WHERE key=?",[key],|r|r.get(0)).optional()
}
pub(super) fn serve(
    db:&Connection,port:&dyn AdminSessionPort,request:&Request<Vec<u8>>,data:SystemSnapshot<'_>,
)->Response<Value>{
    let user=match port.resolve(request){
        AdminSession::VerifiedUser(user) if !user.is_empty()=>user,
        AdminSession::StoreFailure=>return failed(),
        _=>return rejected(),
    };
    let result:rusqlite::Result<Response<Value>>=(||{
        let tx=db.unchecked_transaction()?;
        let role:Option<String>=tx.query_row("SELECT role FROM users WHERE public_id=? AND disabled=0",
            [user],|r|r.get(0)).optional()?;
        match role.as_deref(){
            Some("owner"|"admin")=>(),
            Some(_)=>return Ok(envelope(StatusCode::FORBIDDEN,40301,"forbidden",json!({}))),
            None=>return Ok(rejected()),
        }
        let present:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM meta WHERE key='master_key_check' AND value!='')",
            [],|r|r.get(0))?;
        let key_version=meta(&tx,"master_key_version")?.map(|s|s.parse::<u32>().ok()
            .filter(|v|*v!=0).ok_or(rusqlite::Error::InvalidQuery)).transpose()?;
        if present&&key_version.is_none(){return Err(rusqlite::Error::InvalidQuery);}
        let backed=meta(&tx,"master_key_backup_confirmed_at")?.as_deref().and_then(|s|canonical(Some(s)));
        let mut env=data.env.as_array().cloned().unwrap_or_default();
        for item in &mut env{
            if item["name"]=="GATEWAY_MASTER_KEY"{item["value"]=json!(if present{"set"}else{"unset"});}
        }
        let health=tx.query_row("SELECT 1",[],|r|r.get::<_,i32>(0)).is_ok();
        tx.commit()?;
        let mut database=json!({"ok":health,
            "mainBytes":bytes_where(data.root,|name|matches!(name,"gateway.sqlite"|"gateway.sqlite-wal"|"gateway.sqlite-shm"|"gateway.sqlite-journal")),
            "upstreamBytes":bytes_where(&data.root.join("upstreams"),|name|
                [".sqlite",".sqlite-wal",".sqlite-shm",".sqlite-journal"].into_iter()
                    .any(|suffix|name.strip_suffix(suffix).is_some_and(crate::mailindex::Index::valid_id)))});
        if !health{database["error"]=json!("unavailable");}
        Ok(envelope(StatusCode::OK,200,"success",json!({"version":data.version,"goVersion":"",
            "runtime":"rust","startedAt":data.since.to_rfc3339(),"baseUrl":data.base,
            "timeZone":"UTC (UTC+00:00)","database":database,
            "masterKey":{"version":key_version.unwrap_or_default(),"backupConfirmedAt":backed},
            "onlineClients":data.online,"adminWeb":data.web,"env":env})))
    })();
    result.unwrap_or_else(|_|failed())
}
