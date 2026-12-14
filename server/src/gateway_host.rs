//! Explicit application owner for offline replay using the existing Go
//! layout. Composes actual Rust routes/clock/timer hooks in one graph. No
//! default listener, OS signal, provider, production key or environment use.
use chrono::{DateTime,Utc};
use http::{Request,Response,StatusCode};
use std::{collections::{BTreeMap,BTreeSet},sync::Arc,time::Duration};
use crate::protocol::blob_routes::{DetachedBlobs,UploadIdentitySource};
use crate::{admin_web::AdminWeb,legacy_boot::{BootError,DetachedSnapshot,ExistingGateway},
    maintenance::{DetachedMaintenance,MaintenanceError,Task},
    protocol::{Authenticator,DetachedRoutes,RunnerLease,Status,
        events::{DetachedEventHub,EventsUnavailable,ScopedEventEmitter,Subscription}}};


use crate::mailindex::folder_sync::{self,FolderBase,Need,Observation,Plan,ResetUid,Stamps,SyncError,SyncPoint};

pub struct FolderRevision{account:String,lease:RunnerLease,base:FolderBase}
impl FolderRevision{pub fn point(&self)->SyncPoint{self.base.point()}}
pub enum FolderResult{
    Applied{states:Stamps,posted:bool},
    NeedsProvider(Need),
}

pub const READ_HEADER_TIMEOUT:Duration=Duration::from_secs(10);
pub const CLIENT_IDLE_TIMEOUT:Duration=Duration::from_secs(120);
pub const SHUTDOWN_TIMEOUT:Duration=Duration::from_secs(15);
// No fixed HTTP write timeout: EventSource streams have their own host policy.
pub const WRITE_TIMEOUT:Option<Duration>=None;

use crate::maintenance::TASKS;

/// A stopped fixture worker has joined all pending file/database work when it
/// returns true. The host never releases custody of a pending worker's root.
pub trait FixtureWorker {
    fn stop_and_poll(&mut self)->bool;
    fn observed_status(&self)->Option<Status>{None}
    fn wake(&self){}
}
struct Worker{
    lease:RunnerLease,
    owner:Box<dyn FixtureWorker>,
    #[cfg(feature="provider-source")]
    native:Option<crate::native_provider::NativePorts>,
}

pub struct OwnedRequestRoutes<'a,S>{
    pub jmap:&'a DetachedRoutes<'a>,
    pub blobs:Option<&'a DetachedBlobs<S>>,
    pub retained_mail:bool,
    pub event_streams:bool,
    pub maintenance_run_now:bool,
    pub system_status:bool,
}
pub enum OwnedReply{
    Response(Response<Vec<u8>>),
    Events{head:Response<Vec<u8>>,stream:Subscription},
}

pub struct DetachedHost<A>{
    gateway:ExistingGateway<A>,
    events:DetachedEventHub,
    peers:crate::trusted_transport::TrustedPeerPolicy,
    #[cfg(feature="legacy-keyring")]
    admin_accounts:Option<crate::protocol::admin_accounts::AdminAccounts>,
    maintenance:Option<Arc<DetachedMaintenance>>,
    workers:BTreeMap<String,Worker>,
    pending_retire:BTreeSet<String>,
    quiescing:bool,
}
#[derive(Debug,thiserror::Error)]
pub enum HostError{
    #[error("gateway is draining")]
    Draining,
    #[error("worker already owns this account")]
    Duplicate,
    #[error("account worker could not be admitted")]
    Ownership,
    #[error("detached maintenance is unavailable")]
    Maintenance(#[from] MaintenanceError),
    #[error("event gateway is unavailable")]
    Events(#[from] EventsUnavailable),
}
/// Retains the complete graph on a failed drain, including the database and
/// any worker resources. Retry draining after the fixture worker is joined.
pub struct PendingClose<A>{pub host:DetachedHost<A>}

impl<A:Authenticator> DetachedHost<A>{
    pub fn open(
        snapshot:DetachedSnapshot, public:&BTreeMap<String,String>, version:&str, auth:A, assets:Option<AdminWeb>,
    )->Result<Self,BootError>{
        let gateway=ExistingGateway::open_copy(snapshot,public,version,auth)?;
        let mut host=Self::from_gateway(gateway,assets);
        host.configure_public_peers(public)?;
        Ok(host)
    }
    /// Use the authenticated legacy fixture graph if the host needs it;
    /// installing it is deliberate and never opens an actual account.
    pub fn from_gateway(mut gateway:ExistingGateway<A>,assets:Option<AdminWeb>)->Self{
        if let Some(assets)=assets{gateway.mount_legacy_admin_assets(assets);}
        gateway.application().enable_stored_submission_history();
        Self{gateway,events:DetachedEventHub::default(),peers:Default::default(),maintenance:None,
            #[cfg(feature="legacy-keyring")]
            admin_accounts:None,
            workers:BTreeMap::new(),pending_retire:BTreeSet::new(),quiescing:false}
    }

    /// Explicitly bind the Rust candidate; only an already-owned, closed copy
    /// is accepted by this host and the candidate listener remains loopback.
    #[cfg(feature="socket-host")]
    pub fn bind_rust_candidate(&self,rollout_enabled:bool)->Result<crate::server_transport::GatewayListener,crate::server_transport::ServeError>{
        use crate::server_transport::{GatewayListener,RolloutPermit,ServeError};
        if self.quiescing{return Err(ServeError::GateOff);}
        let permit=RolloutPermit::closed_copy(rollout_enabled,self.gateway.configured_listener())?;
        GatewayListener::bind(permit)
    }

    pub(crate) fn configure_public_peers(&mut self,public:&BTreeMap<String,String>)->Result<(),BootError>{
        self.peers=crate::trusted_transport::TrustedPeerPolicy::parse(
            public.get("GATEWAY_TRUSTED_PROXIES").map(String::as_str).unwrap_or_default())
            .map_err(|_|BootError::PublicConfig)?;
        Ok(())
    }

    pub fn mount_catalogue_retention(&mut self)->Result<(),BootError>{
        if self.quiescing||self.maintenance.is_some(){return Err(BootError::Application);}
        let tasks=self.gateway.own_detached_retention()?;
        self.gateway.application().mount_detached_maintenance(tasks.clone());
        self.maintenance=Some(tasks);
        Ok(())
    }
    #[cfg(feature="legacy-keyring")]
    pub(crate) fn bind_runtime_admin_accounts(&mut self,accounts:crate::protocol::admin_accounts::AdminAccounts)
        ->Result<(),HostError>{
        if self.quiescing||self.admin_accounts.is_some(){return Err(HostError::Draining);}
        self.gateway.application().install_detached_admin_reads(accounts.clone());
        self.admin_accounts=Some(accounts);
        Ok(())
    }

    #[cfg(feature="provider-source")]
    pub(crate) fn may_provision_provider_index(&self,user:&str,account:&str,lease:&RunnerLease)->bool{
        !self.quiescing&&self.gateway.application_ref().runner_matches_user(account,user,lease)
    }
    #[cfg(feature="provider-source")]
    pub(crate) fn owned_provider_context(&self,user:&str,account:&str,lease:&RunnerLease)
        ->Result<(rusqlite::Connection,ScopedEventEmitter),crate::native_provider::ProviderError>{
        use crate::native_provider::ProviderError;
        if self.quiescing||!self.gateway.application_ref().runner_matches_user(account,user,lease){
            return Err(ProviderError::Account);
        }
        let mut db=self.gateway.own_folder_sync_db(account,lease).map_err(|_|ProviderError::Account)?;
        db.busy_timeout(Duration::from_secs(5)).map_err(|_|ProviderError::Protocol)?;
        db.pragma_update(None,"synchronous","FULL").map_err(|_|ProviderError::Protocol)?;
        let events=self.gateway.application_ref().detached_emitter(account,lease,&self.events)
            .map_err(|_|ProviderError::Account)?;
        Ok((db,events))
    }

    pub fn install_admin_reads(&mut self,port:impl crate::protocol::AdminSessionPort+'static)->Result<(),HostError>{
        if self.quiescing{return Err(HostError::Draining);}
        self.gateway.application().install_detached_admin_reads(port);
        Ok(())
    }
    /// Only a trusted fixture factory can supply a worker. It remains dormant
    /// until the owner has its accepted lease; no HTTP request starts a worker.
    pub fn admit(&mut self,account:&str,status:Status,owner:impl FixtureWorker+'static)->Result<RunnerLease,HostError>{
        if self.quiescing{return Err(HostError::Draining);}
        if self.workers.contains_key(account){return Err(HostError::Duplicate);}
        let lease=self.gateway.application().admit_runner(account,status).map_err(|_|HostError::Ownership)?;
        self.workers.insert(account.into(),Worker{lease:lease.clone(),owner:Box::new(owner),
            #[cfg(feature="provider-source")]
            native:None});
        Ok(lease)
    }

    /// The in-process worker obtains an owned baseline before reading a
    /// detached observation. Untrusted HTTP data cannot mint this revision.
    /// Mount retained decoded Email/get values for one admitted detached
    /// account, never a network fallback or a contact to a live provider.
    #[cfg(feature="provider-source")]
    pub(crate) fn bind_native_cache(&mut self,user:&str,account:&str,lease:&RunnerLease,
        source:crate::native_provider::NativePorts)->Result<(),HostError>{
        if self.quiescing||!self.gateway.application_ref().runner_matches_user(account,user,lease){
            return Err(HostError::Ownership);
        }
        let worker=self.workers.get_mut(account).ok_or(HostError::Ownership)?;
        if worker.native.is_some(){return Err(HostError::Duplicate);}
        self.gateway.install_native_cached_values(account,lease,source.clone()).map_err(|_|HostError::Ownership)?;
        worker.native=Some(source);
        Ok(())
    }

    pub fn allow_cached_body_values(&mut self,account:&str)->Result<(),HostError>{
        if self.quiescing{return Err(HostError::Draining);}
        let worker=self.workers.get(account).ok_or(HostError::Ownership)?;
        self.gateway.install_detached_cached_values(account,&worker.lease).map_err(|_|HostError::Ownership)
    }
    
    pub fn folder_revision(&self,account:&str,mailbox:&str)->Result<FolderRevision,SyncError>{
        if self.quiescing{return Err(SyncError::Stale);}
        let worker=self.workers.get(account).ok_or(SyncError::Stale)?;
        let db=self.gateway.own_folder_sync_db(account,&worker.lease)?;
        let base=folder_sync::snapshot(&db,mailbox)?;
        Ok(FolderRevision{account:account.into(),lease:worker.lease.clone(),base})
    }
    pub fn commit_folder_observation(
        &self,state:FolderRevision,report:Observation,at:DateTime<Utc>,
    )->Result<FolderResult,SyncError>{
        if self.quiescing{return Err(SyncError::Stale);}
        let FolderRevision{account,lease,base}=state;
        let mut db=self.gateway.own_folder_sync_db(&account,&lease)?;
        let plan=match base.plan(report)?{
            Plan::Need(need)=>return Ok(FolderResult::NeedsProvider(need)),
            Plan::Flags(plan)=>plan,
        };
        let states=plan.commit(&mut db,at)?;
        let posted=states.is_empty()||self.publisher(&account).is_ok_and(|p|p.committed(&states).is_ok());
        // Post-commit notification failure is not permission to retry a write.
        Ok(FolderResult::Applied{states,posted})
    }
    pub fn commit_same_mailbox_reset(
        &self,state:FolderRevision,point:SyncPoint,rows:Vec<ResetUid>,at:DateTime<Utc>,
    )->Result<(),SyncError>{
        if self.quiescing{return Err(SyncError::Stale);}
        let FolderRevision{account,lease,base}=state;
        let mut db=self.gateway.own_folder_sync_db(&account,&lease)?;
        base.reset_same_messages(&mut db,point,rows,at)
    }

    pub fn retire(&mut self,account:&str)->bool{
        self.gateway.application().retire_runner(account);
        let Some(worker)=self.workers.get_mut(account) else{return true;};
        if !worker.owner.stop_and_poll(){return false;}
        let worker=self.workers.remove(account).expect("existing worker");
        self.gateway.application().finish_runner(&worker.lease);
        true
    }
    pub fn publisher(&self,account:&str)->Result<ScopedEventEmitter,HostError>{
        if self.quiescing{return Err(HostError::Draining);}
        let w=self.workers.get(account).ok_or(HostError::Ownership)?;
        Ok(self.gateway.application_ref().detached_emitter(account,&w.lease,&self.events)?)
    }
    /// An authorized invalidation arriving from the local fixture owner ends
    /// its subscribers. This is not a token/session deletion endpoint.
    pub fn invalidate(&self,user:&str)->Result<(),HostError>{Ok(self.events.end_user(user)?)}
    pub fn subscribe(&self,req:&Request<Vec<u8>>)->Result<Subscription,Response<Vec<u8>>>{
        if self.quiescing{return Err(draining());}
        self.gateway.application_ref().event_subscription(req,&self.events)
    }
    /// The caller supplies time and decides when to tick. Jobs remain
    /// independent; a skipped or failed job does not hide other outcomes.
    pub fn tick(&self,now:DateTime<Utc>,finish_clock:impl Fn()->DateTime<Utc>)
        ->Result<Vec<(Task,Result<Option<serde_json::Value>,MaintenanceError>)>,HostError>{
        if self.quiescing{return Err(HostError::Draining);}
        let tasks=self.maintenance.as_ref().ok_or(MaintenanceError::Stopped)?;
        Ok(TASKS.into_iter().map(|task|(task,tasks.run(task,false,now.clone(),&finish_clock))).collect())
    }

    /// Shared host entry for a typed request supplied by an existing detached
    /// transport. No socket, threads or network-client factory is used.
    /// Existing Go route names and the ordinary Rust read routes stay intact.
    pub fn dispatch_from_transport<S:UploadIdentitySource>(
        &mut self,mut req:Request<Vec<u8>>,peer:std::net::SocketAddr,routes:&OwnedRequestRoutes<'_,S>,
        now:DateTime<Utc>,finish:impl FnOnce()->DateTime<Utc>,
    )->OwnedReply{
        self.peers.stamp(&mut req,peer);
        self.dispatch(req,routes,now,finish)
    }

    pub fn dispatch<S:UploadIdentitySource>(
        &mut self,req:Request<Vec<u8>>,routes:&OwnedRequestRoutes<'_,S>,now:DateTime<Utc>,
        finish:impl FnOnce()->DateTime<Utc>,
    )->OwnedReply{
        if self.quiescing{return OwnedReply::Response(draining());}
        #[cfg(feature="legacy-keyring")]
        if let Some(accts)=&self.admin_accounts
            && let Some(action)=crate::protocol::admin_accounts::operation(&req){
            let parts=accts.route(action,&req,now.clone());
            return OwnedReply::Response(crate::protocol::owned_response(parts));
        }
        #[cfg(feature="legacy-keyring")]
        if let Some(accts)=&self.admin_accounts
            && let Some(action)=crate::protocol::admin_accounts::user_operation(&req){
            let (reply,effect)=accts.route_user(&req,action,now);
            if let Some(user)=effect.end_streams{let _=self.events.end_user(&user);}
            for id in effect.retire{
                if !self.retire(&id){self.pending_retire.insert(id);}
            }
            return OwnedReply::Response(crate::protocol::owned_response(reply));
        }
        #[cfg(feature="legacy-keyring")]
        if let Some(accts)=&self.admin_accounts
            && let Some(action)=crate::protocol::admin_accounts::device_operation(&req){
            let (reply,revoked)=accts.route_device(&req,action,now);
            if let Some((user,credential))=revoked{let _=self.events.end_credential(&user,&credential);}
            return OwnedReply::Response(crate::protocol::owned_response(reply));
        }
        #[cfg(feature="legacy-keyring")]
        if let Some(accts)=&self.admin_accounts
            && let Some(operation)=crate::protocol::admin_accounts::oauth_app_operation(&req){
            let response=accts.route_oauth_app(&req,operation,now);
            return OwnedReply::Response(crate::protocol::owned_response(response));
        }
        #[cfg(feature="provider-source")]
        if let Some(accts)=&self.admin_accounts
            && let Some(action)=crate::protocol::admin_accounts::upstream_operation(&req){
            let (reply,effect)=accts.route_upstream(&req,action,now);
            if let Some(user)=effect.end_streams{let _=self.events.end_user(&user);}
            if let Some(id)=effect.retire{
                if !self.retire(&id){self.pending_retire.insert(id);}
            }
            return OwnedReply::Response(crate::protocol::owned_response(reply));
        }
        #[cfg(feature="provider-source")]
        if let Some(accts)=&self.admin_accounts
            && let Some(route)=crate::protocol::admin_accounts::reauth_route(&req){
            let (reply,changed)=accts.route_reauth(&req,route,now);
            if let Some(account)=changed.as_deref()&&let Some(worker)=self.workers.get(account){
                if let Some(port)=worker.native.as_ref(){port.reauthorized();}
                worker.owner.wake();
            }
            return OwnedReply::Response(crate::protocol::owned_response(reply));
        }
        use crate::protocol::application::{DetachedRequestTarget as T,classify_detached_request};
        let result=match classify_detached_request(&req){
            T::Events if routes.event_streams=>{
                return match self.subscribe(&req){
                    Ok(stream)=>OwnedReply::Events{head:Subscription::response_headers(),stream},
                    Err(response)=>OwnedReply::Response(response),
                };
            }
            T::Task if routes.maintenance_run_now=>self.route_admin_task(&req,now,finish),
            T::System if routes.system_status=>self.gateway.detached_system_status(&req,self.events.online_count()),
            T::MailCache(account) if routes.retained_mail=>{
                if let Some(worker)=self.workers.get(&account){
                    #[cfg(feature="provider-source")]
                    if let Some(native)=&worker.native{
                        return OwnedReply::Response(self.gateway.route_detached_native_mail(req,&worker.lease,now,native)
                            .unwrap_or_else(not_found));
                    }
                    self.gateway.route_detached_cached_mail(req,&worker.lease,now)
                }else{
                    // Validate authentication and catalogue before distinguishing
                    // a missing account from one without an admitted worker.
                    Some(self.gateway.application_ref().detached_cache_unavailable(&req,&account))
                }
            }
            T::UploadOrDownload if routes.blobs.is_some()=>
                self.gateway.route_detached_blobs(req,routes.blobs.expect("matched binding")),
            T::JmapRequest=>self.route_bundle(req,routes.jmap),
            _=>self.route(req),
        };
        OwnedReply::Response(result.unwrap_or_else(not_found))
    }

    pub fn route(&self,req:Request<Vec<u8>>)->Option<Response<Vec<u8>>>{
        if self.quiescing{return Some(draining());}
        self.gateway.route(req)
    }

    /// POST run-now exists only on an explicitly enabled detached host.
    /// The default application and live Go route remain unchanged.
    pub fn route_admin_task(
        &self,req:&Request<Vec<u8>>,now:DateTime<Utc>,finish:impl FnOnce()->DateTime<Utc>,
    )->Option<Response<Vec<u8>>>{
        if self.quiescing{return Some(draining());}
        self.gateway.application_ref().route_in_detached_task_rehearsal(req,now,finish)
    }

    pub fn route_bundle(&self,req:Request<Vec<u8>>,ports:&DetachedRoutes<'_>)->Option<Response<Vec<u8>>>{
        if self.quiescing{return Some(draining());}
        self.gateway.route_detached_bundle(req,ports)
    }
    #[cfg(feature="socket-host")]
    pub(crate) fn project_worker_reports(&mut self){
        if self.quiescing{return;}
        for id in std::mem::take(&mut self.pending_retire){
            if !self.retire(&id){self.pending_retire.insert(id);}
        }
        let statuses=self.workers.values().filter_map(|worker|
            worker.owner.observed_status().map(|s|(worker.lease.clone(),s))).collect::<Vec<_>>();
        for (lease,status) in statuses{let _=self.gateway.application().update_runner(&lease,status);}
    }
    /// Stop new requests, finish owned subscriptions, and retire worker tokens.
    /// Requests are in-process and borrow this host, so exclusive borrow means
    /// there is no in-flight HTTP handling through this owner at this point.
    pub fn drain(&mut self)->Result<bool,HostError>{
        self.quiescing=true;
        let events=self.events.close();
        let maintenance=self.maintenance.as_ref().map(|t|t.stop()).transpose();
        let accounts=self.workers.keys().cloned().collect::<Vec<_>>();
        let mut workers=true;
        for id in accounts{workers=self.retire(&id)&&workers;}
        events?;
        Ok(maintenance?.unwrap_or(true)&&workers)
    }
    pub fn close(mut self)->Result<DetachedSnapshot,PendingClose<A>>{
        if !matches!(self.drain(),Ok(true)){return Err(PendingClose{host:self});}
        let Self{gateway,events,maintenance,workers,..}=self;
        drop(workers);
        drop(events);
        drop(maintenance);
        Ok(gateway.close())
    }
}


#[cfg(feature="socket-host")]
pub struct SocketKernel<'host,'ports,A,S>{
    host:&'host mut DetachedHost<A>,
    ports:&'ports OwnedRequestRoutes<'ports,S>,
    next_retention:Option<std::time::Instant>,
}
#[cfg(feature="socket-host")]
impl<'host,'ports,A:Authenticator,S:UploadIdentitySource> SocketKernel<'host,'ports,A,S>{
    pub fn from_owned_host(
        host:&'host mut DetachedHost<A>,ports:&'ports OwnedRequestRoutes<'ports,S>,retention:bool,
    )->Self{
        let next_retention=(retention&&host.maintenance.is_some())
            .then(||std::time::Instant::now()+Duration::from_secs(6*3600));
        Self{host,ports,next_retention}
    }
}
#[cfg(feature="socket-host")]
impl<A:Authenticator,S:UploadIdentitySource> crate::server_transport::Kernel for SocketKernel<'_,'_,A,S>{
    fn handle(&mut self,request:Request<Vec<u8>>,socket_peer:std::net::SocketAddr)->OwnedReply{
        let now:DateTime<Utc>=std::time::SystemTime::now().into();
        self.host.dispatch_from_transport(request,socket_peer,self.ports,now,||std::time::SystemTime::now().into())
    }
    fn work_cycle(&mut self){
        self.host.project_worker_reports();
        let tick=std::time::Instant::now();
        if self.next_retention.is_some_and(|deadline|tick>=deadline){
            let time=std::time::SystemTime::now().into();
            let _=self.host.tick(time,||std::time::SystemTime::now().into());
            self.next_retention=tick.checked_add(Duration::from_secs(6*3600));
        }
    }
    fn drain_owned(&mut self)->bool{self.host.drain().unwrap_or(false)}
}

fn not_found()->Response<Vec<u8>>{
    let mut r=Response::new(b"{\"code\":40400,\"data\":{},\"msg\":\"not_found\"}\n".to_vec());
    *r.status_mut()=StatusCode::NOT_FOUND;
    r.headers_mut().insert(http::header::CONTENT_TYPE,http::HeaderValue::from_static("application/json; charset=utf-8"));
    r
}

fn draining()->Response<Vec<u8>>{
    let mut r=Response::new(b"{\"type\":\"about:blank\",\"status\":503,\"title\":\"Gateway is draining.\"}\n".to_vec());
    *r.status_mut()=StatusCode::SERVICE_UNAVAILABLE;
    r.headers_mut().insert(http::header::CONTENT_TYPE,http::HeaderValue::from_static("application/problem+json"));
    r
}
