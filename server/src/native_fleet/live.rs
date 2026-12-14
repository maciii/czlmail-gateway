//! Refresh the same-process account roster while the opted-in closed-copy
//! Rust Gateway owns it. The HTTP layer borrows routes for one request only.
//! No Go service, helper process, or unscoped provider factory is involved.
use super::*;
use crate::{gateway_host::{OwnedRequestRoutes,OwnedReply},protocol::blob_routes::{DetachedBlobs,UploadIdentitySource},
    server_transport::Kernel};
use http::Request;
use rusqlite::params;
use sha2::{Digest,Sha256};
use std::{collections::BTreeMap,net::SocketAddr,time::{Duration,Instant}};

const LIMIT:usize=64;
pub enum RosterPolicy{
    Selected(NativeSelection),
    Catalogue{send_existing:bool},
}
struct Desired{stamp:[u8;32],smtp:bool,gmail_send:bool}
struct Running{stamp:[u8;32],entry:Entry}
impl RosterPolicy{
    fn send(&self,account:&str,kind:&str,has_smtp:bool)->(bool,bool){
        match self{
            Self::Selected(p)=>(p.smtp.contains(account),p.gmail_send.contains(account)),
            Self::Catalogue{send_existing}=>( *send_existing&&kind!="gmail"&&has_smtp,*send_existing&&kind=="gmail"),
        }
    }
    fn accept(&self,account:&str)->bool{
        match self{Self::Selected(p)=>p.imap.contains(account),Self::Catalogue{..}=>true}
    }
    fn desired(&self,db:&rusqlite::Connection)->Result<BTreeMap<String,Desired>,FleetError>{
        let mut q=db.prepare("SELECT a.public_id,a.kind,coalesce(a.smtp_host,'')<>'' OR a.kind='microsoft',
            json_array(a.kind,a.user_id,a.email,a.imap_host,a.imap_port,a.imap_tls,a.imap_username,a.password_sealed,
                a.smtp_host,a.smtp_port,a.smtp_tls,a.smtp_username,a.smtp_password_sealed,a.proxy_mode,a.proxy_url,
                a.proxy_password_sealed,a.sent_copy,
                (SELECT value FROM settings WHERE key='security.allow_private_networks'),
                CASE WHEN a.proxy_mode='follow' THEN (SELECT value FROM settings WHERE key='proxy.default') END,
                CASE WHEN a.proxy_mode='follow' THEN (SELECT value FROM settings WHERE key='proxy.default_password') END)
            FROM upstreams a JOIN users u ON u.id=a.user_id
            WHERE a.kind IN ('imap','microsoft','gmail') AND a.paused=0 AND u.disabled=0 AND u.public_id<>''
            ORDER BY a.public_id LIMIT ?").map_err(|_|FleetError::Catalogue)?;
        let queries=q.query_map(params![(LIMIT+1) as i64],|row|{
            Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,row.get::<_,bool>(2)?,
                zeroize::Zeroizing::new(row.get::<_,String>(3)?)))
        }).map_err(|_|FleetError::Catalogue)?;
        let mut seen=0;let mut result=BTreeMap::new();
        for value in queries{
            seen+=1;
            if seen>LIMIT{return Err(FleetError::Selection);}
            let (id,kind,has_smtp,config)=value.map_err(|_|FleetError::Catalogue)?;
            if !crate::mailindex::Index::valid_id(&id){return Err(FleetError::Catalogue);}
            if !self.accept(&id){continue;}
            let (smtp,gmail_send)=self.send(&id,&kind,has_smtp);
            if smtp&&kind=="gmail"||gmail_send&&kind!="gmail"{return Err(FleetError::Selection);}
            result.insert(id,Desired{stamp:Sha256::digest(config.as_bytes()).into(),smtp,gmail_send});
        }
        Ok(result)
    }
}
struct LiveFleet{policy:RosterPolicy,entries:BTreeMap<String,Running>,waiting:BTreeMap<String,Instant>}
impl LiveFleet{
    fn launch(policy:RosterPolicy)->Self{
        Self{policy,entries:BTreeMap::new(),waiting:BTreeMap::new()}
    }
    fn repair(&mut self,runtime:&mut PreparedRuntime,now:DateTime<Utc>,retry:bool)->Result<(),FleetError>{
        let db=runtime.owner().open_main().map_err(|_|FleetError::Catalogue)?;
        let wanted=self.policy.desired(&db)?;
        drop(db);
        let retire=self.entries.iter().filter_map(|(id,one)|{
            let still=wanted.get(id);
            (still.is_none_or(|w|w.stamp!=one.stamp)||!one.entry.lease.live()).then(||id.clone())
        }).collect::<Vec<_>>();
        for id in retire{
            if runtime.host().retire(&id){self.entries.remove(&id);self.waiting.remove(&id);}
        }
        let tick=Instant::now();
        self.waiting.retain(|id,_|wanted.contains_key(id));
        for (account,source) in wanted{
            if self.entries.contains_key(&account)||self.waiting.get(&account).is_some_and(|at|*at>tick){continue;}
            let outcome=runtime.prepare_native_entry(&account,source.smtp,source.gmail_send,now).and_then(|entry|{
                entry.activate.start(entry.lease.clone(),entry.email.ports.clone())?;
                Ok(entry)
            });
            match outcome{
                Ok(entry)=>{
                    self.entries.insert(account.clone(),Running{stamp:source.stamp,entry});self.waiting.remove(&account);
                }
                Err(error)=>{
                    let _=runtime.host().retire(&account);
                    if !retry{return Err(error);}
                    self.waiting.insert(account,tick+Duration::from_secs(30));
                }
            }
        }
        Ok(())
    }
    fn routes<'a>(&'a self)->Result<DetachedRoutes<'a>,FleetError>{
        let mut out=DetachedRoutes::new();
        for running in self.entries.values().filter(|r|r.entry.lease.live()){
            let entry=&running.entry;
            entry.email.install(&mut out)?;
            out.identities(&entry.identity)?;
            if let Some(submit)=&entry.submit{out.submission(submit)?;}
        }
        Ok(out)
    }
}
pub struct NativeKernel<'a,S>{
    runtime:&'a mut PreparedRuntime,upload:&'a DetachedBlobs<S>,fleet:LiveFleet,
    next_roster:Instant,next_retention:Instant,
}
impl<'a,S:UploadIdentitySource> NativeKernel<'a,S>{
    pub fn bind_after_listener(
        runtime:&'a mut PreparedRuntime,upload:&'a DetachedBlobs<S>,policy:RosterPolicy,
        _listener:&crate::server_transport::GatewayListener,now:DateTime<Utc>,
    )->Result<Self,FleetError>{
        let tick=Instant::now();
        let lenient=matches!(&policy,RosterPolicy::Catalogue{..});
        let mut fleet=LiveFleet::launch(policy);
        if let Err(error)=fleet.repair(runtime,now,lenient){
            for id in fleet.entries.keys(){let _=runtime.host().retire(id);}
            return Err(error);
        }
        Ok(Self{runtime,upload,fleet,next_roster:tick+Duration::from_secs(2),next_retention:tick+Duration::from_secs(6*3600)})
    }
}
impl<S:UploadIdentitySource> Kernel for NativeKernel<'_,S>{
    fn handle(&mut self,req:Request<Vec<u8>>,peer:SocketAddr)->OwnedReply{
        let Ok(routes)=self.fleet.routes()else{return OwnedReply::Response(http::Response::builder()
            .status(503).body(b"{\"code\":50300,\"data\":{},\"msg\":\"service_unavailable\"}".to_vec())
            .expect("fixed response"));};
        let owned=OwnedRequestRoutes{jmap:&routes,blobs:Some(self.upload),retained_mail:true,event_streams:true,
            maintenance_run_now:true,system_status:true};
        self.runtime.host().dispatch_from_transport(req,peer,&owned,std::time::SystemTime::now().into(),
            ||std::time::SystemTime::now().into())
    }
    fn work_cycle(&mut self){
        self.runtime.host().project_worker_reports();
        let time=Instant::now();
        if time>=self.next_roster{
            let now=std::time::SystemTime::now().into();
            let _=self.fleet.repair(self.runtime,now,true);
            self.next_roster=time+Duration::from_secs(2);
        }
        if time>=self.next_retention{
            let now=std::time::SystemTime::now().into();
            let _=self.runtime.host().tick(now,||std::time::SystemTime::now().into());
            self.next_retention=time+Duration::from_secs(6*3600);
        }
    }
    fn drain_owned(&mut self)->bool{self.runtime.host().drain().unwrap_or(false)}
}
