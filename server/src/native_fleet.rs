//! Compose explicitly chosen native routes and workers over the existing Go
//! catalogue. Selecting runtime sources is a launcher decision, not an
//! HTTP route, stored-setting side effect, or new default.
use crate::{
    gateway_host::HostError,
    native_provider::{NativeEmailRoutes,NativePorts,ProviderError,native_worker::{self,Activate,Worker}},
    protocol::{DetachedIdentityMount,DetachedRoutes,DetachedSubmissionMount,RouteError,RunnerLease,
        identity_set::{AliasSource,LegacyIdentityCommands},submission_set::SubmissionWriter},
    runtime_boot::{PreparedRuntime,RuntimeError},
};
use chrono::{DateTime,Utc};
use rusqlite::OptionalExtension;
use std::collections::BTreeSet;

const MAX_NATIVE:usize=5;
#[derive(Debug,thiserror::Error)]
pub enum FleetError{
    #[error("explicit closed-copy native provider selection is invalid")]
    Selection,
    #[error("selected legacy account is not available")]
    Catalogue,
    #[error("native account provision failed")]
    Runtime(#[from] RuntimeError),
    #[error("native host ownership failed")]
    Host(#[from] HostError),
    #[error("native account adapter could not be prepared")]
    Provider(#[from] ProviderError),
    #[error("native routes already mounted or exceed their limit")]
    Route(#[from] RouteError),
}
pub struct NativeSelection{imap:BTreeSet<String>,smtp:BTreeSet<String>}
impl NativeSelection{
    pub fn parse(imap:&str,smtp:&str)->Result<Self,FleetError>{
        fn parse_set(raw:&str)->Result<BTreeSet<String>,FleetError>{
            if raw.is_empty(){return Ok(BTreeSet::new());}
            if raw.len()>512{return Err(FleetError::Selection);}
            let mut result=BTreeSet::new();
            for id in raw.split(','){
                if !crate::mailindex::Index::valid_id(id)||!result.insert(id.to_owned())||result.len()>MAX_NATIVE{
                    return Err(FleetError::Selection);
                }
            }
            Ok(result)
        }
        let imap=parse_set(imap)?;
        let smtp=parse_set(smtp)?;
        if !smtp.is_subset(&imap){return Err(FleetError::Selection);}
        Ok(Self{imap,smtp})
    }
    pub fn is_empty(&self)->bool{self.imap.is_empty()}
}
struct AliasIds;
impl AliasSource for AliasIds{
    fn time(&mut self)->DateTime<Utc>{std::time::SystemTime::now().into()}
    fn next_id(&mut self)->Option<String>{crate::native_provider::new_alias_id()}
}
struct Entry{
    account:String,lease:RunnerLease,activate:Activate,email:NativeEmailRoutes,
    identity:DetachedIdentityMount<LegacyIdentityCommands<AliasIds>>,
    submit:Option<DetachedSubmissionMount<NativePorts>>,
}
#[derive(Default)]
pub struct NativeFleet{entries:Vec<Entry>}
impl NativeFleet{
    pub fn install<'a>(&'a self,routes:&mut DetachedRoutes<'a>)->Result<(),FleetError>{
        for e in &self.entries{
            e.email.install(routes)?;
            routes.identities(&e.identity)?;
            if let Some(send)=&e.submit{routes.submission(send)?;}
        }
        Ok(())
    }
    // This is deliberately separate from preparation. A launcher calls it
    // only after admitting sources and safely binding the opted-in listener.
    #[cfg(feature="socket-host")]
    pub fn start_after_listener(&self,_bound:&crate::server_transport::GatewayListener)->Result<(),FleetError>{
        for entry in &self.entries{entry.activate.start(entry.lease.clone(),entry.email.ports.clone())?;}
        Ok(())
    }
}
impl PreparedRuntime{
    pub fn prepare_native_fleet(&mut self,selected:NativeSelection,now:DateTime<Utc>)->Result<NativeFleet,FleetError>{
        let mut fleet=NativeFleet::default();
        for account in &selected.imap{
            match self.prepare_native_entry(account,selected.smtp.contains(account),now){
                Ok(entry)=>fleet.entries.push(entry),
                Err(error)=>{
                    for e in &fleet.entries{self.host().retire(&e.account);}
                    return Err(error);
                }
            }
        }
        Ok(fleet)
    }
    fn prepare_native_entry(&mut self,account:&str,smtp:bool,now:DateTime<Utc>)->Result<Entry,FleetError>{
        let catalogue=self.owner().open_main().map_err(|_|FleetError::Catalogue)?;
        let user:String=catalogue.query_row(
            "SELECT u.public_id FROM upstreams a JOIN users u ON u.id=a.user_id
             WHERE a.public_id=? AND a.kind='imap' AND a.paused=0 AND u.disabled=0 AND u.public_id<>''",
            [account],|r|r.get(0)).optional().map_err(|_|FleetError::Catalogue)?.ok_or(FleetError::Catalogue)?;
        let (worker,activate)=Worker::dormant(now);
        let lease=self.host().admit(account,native_worker::initial_status(now),worker)?;
        let prepare=(||->Result<Entry,FleetError>{
            if !self.owner().account_index_exists(account).map_err(|_|FleetError::Catalogue)?{
                self.create_native_index(true,&user,account,&lease,now)?;
            }
            let email=self.own_native_email_routes(true,&user,account,&lease)?;
            self.host().bind_native_cache(&user,account,&lease,email.ports.clone())?;
            let submit=if smtp{
                if !email.ports.has_smtp()?{return Err(FleetError::Selection);}
                let submission_db=self.owner().open_main().map_err(|_|FleetError::Catalogue)?;
                submission_db.pragma_update(None,"synchronous","FULL").map_err(|_|FleetError::Catalogue)?;
                Some(DetachedSubmissionMount::new(user.clone(),account.into(),lease.clone(),
                    SubmissionWriter::new(account.into(),submission_db,email.ports.clone())))
            }else{None};
            let identity=DetachedIdentityMount::new(user,account.into(),lease.clone(),
                LegacyIdentityCommands::owned(catalogue,AliasIds));
            Ok(Entry{account:account.into(),lease,activate,email,identity,submit})
        })();
        if prepare.is_err(){self.host().retire(account);}
        prepare
    }
}
