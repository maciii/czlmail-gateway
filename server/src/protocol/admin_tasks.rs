//! Explicit maintenance API for a host-owned detached catalogue only.
//! Never installs an admin writer on the ordinary application.
use super::{AdminSession,AdminSessionPort,admin_reads::{envelope,failed,rejected}};
use crate::maintenance::{DetachedMaintenance,MaintenanceError,Task};
use chrono::{DateTime,Utc};
use http::{Method,Request,Response,StatusCode,header};
use rusqlite::{Connection,OptionalExtension};
use serde_json::{Value,json};
use sha2::{Digest,Sha256};

const MAX_COOKIE_BYTES: usize=8192;
const MAX_BODY_BYTES:usize=16*1024;
const PREFIX:&str="/api/admin/system/tasks/";
fn response(status:StatusCode,code:u32,msg:&str)->Response<Value>{
    envelope(status,code,msg,json!({}))
}
pub(super) fn target(req:&Request<Vec<u8>>)->Option<&str>{
    if req.method()!=Method::POST{return None;}
    req.uri().path().strip_prefix(PREFIX)?.strip_suffix("/run").filter(|s|!s.is_empty()&&!s.contains('/'))
}
pub(super) fn csrf(req:&Request<Vec<u8>>)->bool{
    let mut headers=req.headers().get_all("x-csrf-token").iter();
    let Some(given)=headers.next().and_then(|h|h.to_str().ok()) else{return false;};
    if headers.next().is_some(){return false;}
    let mut cookie=None;
    let mut len=0;
    for raw in req.headers().get_all(header::COOKIE){
        len+=raw.as_bytes().len();
        if len>MAX_COOKIE_BYTES{return false;}
        let Ok(s)=raw.to_str() else{return false;};
        for pair in s.split(';'){
            let Some((name,value))=pair.trim().split_once('=') else{continue;};
            if name=="csrf_token" && cookie.replace(value).is_some(){return false;}
        }
    }
    let Some(cookie)=cookie else{return false;};
    let valid=|t:&str| (20..=128).contains(&t.len())&&t.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'));
    if !valid(cookie)||!valid(given){return false;}
    let supplied=Sha256::digest(given.as_bytes());
    let expected=Sha256::digest(cookie.as_bytes());
    supplied.iter().zip(expected.iter()).fold(0u8,|diff,(a,b)|diff|(a^b))==0
}
pub(super) fn run(
    db:&Connection,port:&dyn AdminSessionPort,tasks:&DetachedMaintenance,
    req:&Request<Vec<u8>>,task:&str,now:DateTime<Utc>,finish_clock:impl FnOnce()->DateTime<Utc>,
)->Response<Value>{
    if req.body().len()>MAX_BODY_BYTES{
        return response(StatusCode::PAYLOAD_TOO_LARGE,41300,"request_too_large");
    }
    if !req.body().is_empty()&&!req.headers().get(header::CONTENT_TYPE)
        .and_then(|h|h.to_str().ok()).and_then(|s|s.split(';').next())
        .is_some_and(|s|s.trim().eq_ignore_ascii_case("application/json")){
        return response(StatusCode::UNSUPPORTED_MEDIA_TYPE,41500,"unsupported_media_type");
    }
    let user=match port.resolve(req){
        AdminSession::VerifiedUser(user) if !user.is_empty()=>user,
        AdminSession::StoreFailure=>return failed(),
        _=>return rejected(),
    };
    if !csrf(req){return response(StatusCode::FORBIDDEN,40300,"csrf_failed");}
    let role=match db.query_row("SELECT role FROM users WHERE public_id=? AND disabled=0",
        [user],|r|r.get::<_,String>(0)).optional(){
        Ok(Some(role))=>role,
        Ok(None)=>return rejected(),
        Err(_)=>return failed(),
    };
    if !matches!(role.as_str(),"owner"|"admin"){
        return response(StatusCode::FORBIDDEN,40301,"forbidden");
    }
    let task=match Task::named(task){
        Some(task)=>task,
        None=>return response(StatusCode::NOT_FOUND,40403,"task_not_found"),
    };
    match tasks.run(task,true,now,finish_clock){
        Ok(Some(record))=>envelope(StatusCode::OK,200,"success",record),
        Err(MaintenanceError::Running)=>response(StatusCode::CONFLICT,40902,"task_running"),
        Err(MaintenanceError::Stopped)=>response(StatusCode::SERVICE_UNAVAILABLE,50300,"service_unavailable"),
        Ok(None)|Err(MaintenanceError::Storage)=>failed(),
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn cookie_subset_must_be_matched_once(){
        let sent="fictional-fixture-token-not-a-session";
        let mut request=Request::post("/api/admin/system/tasks/admin_sessions/run")
            .header(header::COOKIE,format!("csrf_token={sent}"))
            .header("x-csrf-token",sent).body(Vec::new()).unwrap();
        assert!(csrf(&request));
        request.headers_mut().append(header::COOKIE,"csrf_token=different-fixture-not-a-session".parse().unwrap());
        assert!(!csrf(&request));
    }
}
