//! Single offline legacy-client read application. No listener, provider, write
//! endpoint, real authenticator or client/session state is installed here.
use super::{Authenticator, ReadGateway, RunnerLease, Status};
use crate::mailindex::Error;
use http::{Method, Request, Response, StatusCode, header};
use serde::Serialize;
use serde_json::{Value, json};
use std::path::Path;

pub(super) const GATEWAY_CAPABILITY: &str = "https://czl.net/jmap/gateway";
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GatewayInfo {
    pub version: String,
    pub protocol_version: u16,
    pub admin_url: String,
}


pub(crate) enum DetachedRequestTarget{
    Events,
    Task,
    System,
    MailCache(String),
    UploadOrDownload,
    JmapRequest,
    Ordinary,
}
pub(crate) fn classify_detached_request(req:&Request<Vec<u8>>)->DetachedRequestTarget{
    use super::blob_routes::{Target,target};
    if req.method()==Method::GET&&req.uri().path()=="/jmap/eventsource"{return DetachedRequestTarget::Events;}
    if super::admin_tasks::target(req).is_some(){return DetachedRequestTarget::Task;}
    if req.method()==Method::GET&&req.uri().path()=="/api/admin/system"{return DetachedRequestTarget::System;}
    if let Some(blob)=target(req){
        return match blob{
            Target::Download{account,id,..} if id.starts_with(['m','p'])=>
                DetachedRequestTarget::MailCache(account.into()),
            _=>DetachedRequestTarget::UploadOrDownload,
        };
    }
    if req.method()==Method::POST&&req.uri().path()=="/jmap/api"{return DetachedRequestTarget::JmapRequest;}
    DetachedRequestTarget::Ordinary
}

pub struct Application<A> {
    gateway: ReadGateway<A>,
}
impl<A: Authenticator> Application<A> {
    /// The URL and version come from app configuration, not client headers.
    /// Opening reads the existing store only and starts no background work.
    pub fn open(root: &Path, base: &str, version: &str, identity: A) -> Result<Self, Error> {
        let mut gateway = ReadGateway::open(root, base, identity)?;
        gateway.info = Some(GatewayInfo {
            version: version.into(),
            protocol_version: 1,
            admin_url: format!("{}/admin/", gateway.base),
        });
        Ok(Self { gateway })
    }
    /// Install bounded caller-owned synthetic text; does not open a provider or cache path.
    pub fn install_offline_plain_sections(&mut self, sections: super::PlainSections) {
        self.gateway.plain = Some(sections);
    }
    /// Explicit read-only admin adapter. The caller owns session resolution;
    /// this does not create or authenticate real sessions.
    pub(crate) fn mount_detached_cached_values(&mut self,account:String,source:super::cached_mail::OwnedRead){
        self.gateway.plain.get_or_insert_with(Default::default).mount_cache(account,source);
    }

    pub fn install_detached_admin_reads(&mut self, port: impl super::AdminSessionPort + 'static) {
        self.gateway.install_admin_reads(port);
    }
    /// Read persisted per-account submission history only. No send, provider
    /// identity provisioning or submission method registering mutations.
    pub fn enable_stored_submission_history(&mut self) {
        self.gateway.submission_reads = true;
    }

    /// Read status from an explicitly owned detached scheduler. It stays
    /// dormant until a host supplies a time and claims a task permit.
    pub fn mount_detached_maintenance(
        &mut self, tasks: std::sync::Arc<crate::maintenance::DetachedMaintenance>,
    ) {
        self.gateway.maintenance = Some(tasks);
    }

    pub fn admit_runner(&mut self, id: &str, status: Status) -> Result<RunnerLease, Error> {
        self.gateway.admit_runner(id, status)
    }

    // Use the normal authenticated account catalogue. These detached blob
    // routes are reachable only when the trusted caller passes the store.
    pub fn route_in_detached_blob_rehearsal<S: super::blob_routes::UploadIdentitySource>(
        &self, req: Request<Vec<u8>>, blobs: &super::blob_routes::DetachedBlobs<S>,
    ) -> Option<Response<Vec<u8>>> {
        let Some(target) = super::blob_routes::target(&req) else { return self.route(req); };
        let user = match self.gateway.authorize_detached_blob(&req, target.account()) {
            Ok(user) => user,
            Err(error) => return Some(super::blob_routes::to_wire(error)),
        };
        Some(blobs.serve(&req, target, &user))
    }



    pub(crate) fn detached_cache_unavailable(&self,req:&Request<Vec<u8>>,account:&str)->Response<Vec<u8>>{
        use super::blob_routes::to_wire;
        if let Err(error)=self.gateway.authorize_detached_blob(req,account){return to_wire(error);}
        to_wire(super::problem(StatusCode::SERVICE_UNAVAILABLE,"about:blank",50310,
            "upstream_unavailable","The mailbox is unavailable."))
    }

    pub(crate) fn route_in_detached_cache_rehearsal(
        &self,req:Request<Vec<u8>>,root:&Path,lease:&RunnerLease,now:chrono::DateTime<chrono::Utc>,
    )->Option<Response<Vec<u8>>>{
        self.route_account_cache(req,root,lease,now,None)
    }
    pub(crate) fn route_account_cache(&self,req:Request<Vec<u8>>,root:&Path,lease:&RunnerLease,
        now:chrono::DateTime<chrono::Utc>,source:Option<&dyn super::cached_mail::CacheFallback>,
    )->Option<Response<Vec<u8>>>{
        use super::blob_routes::{Target,target,to_wire};
        let Some(Target::Download{account,id,name})=target(&req)
            .filter(|t|matches!(t,Target::Download{id,..} if id.starts_with(['m','p'])))
            else {return self.route(req);};
        let user=match self.gateway.authorize_detached_blob(&req, account){
            Ok(user)=>user,
            Err(failure)=>return Some(to_wire(failure)),
        };
        if !self.gateway.event_owner(account,lease).is_ok_and(|owner|owner==user){
            return Some(to_wire(super::problem(StatusCode::SERVICE_UNAVAILABLE,"about:blank",50310,
                "upstream_unavailable","The mailbox is unavailable.")));
        }
        Some(super::cached_mail::serve_source(&req,root,account,id,&name,now,source))
    }


    pub(crate) fn route_in_detached_system_rehearsal(&self,req:&Request<Vec<u8>>,
        view:super::system_read::SystemSnapshot<'_>)->Option<Response<Vec<u8>>>{
        self.gateway.route_detached_system(req,view).map(super::blob_routes::to_wire)
    }

    pub(crate) fn route_in_detached_task_rehearsal(
        &self,req:&Request<Vec<u8>>,now:chrono::DateTime<chrono::Utc>,
        finish:impl FnOnce()->chrono::DateTime<chrono::Utc>,
    )->Option<Response<Vec<u8>>>{
        self.gateway.route_detached_task_run(req,now,finish).map(super::blob_routes::to_wire)
    }

    pub fn event_subscription(
        &self, req: &Request<Vec<u8>>, hub: &super::events::DetachedEventHub,
    ) -> Result<super::events::Subscription, Response<Vec<u8>>> {
        use super::{blob_routes::to_wire, problem};
        if req.method() != Method::GET || req.uri().path() != "/jmap/eventsource" {
            return Err(to_wire(problem(StatusCode::NOT_FOUND,"about:blank",40400,
                "not_found","Not found.")));
        }
        let (user, credential, accounts) = self.gateway.event_scope(req).map_err(to_wire)?;
        let options = super::events::options(req.uri().query()).map_err(to_wire)?;
        hub.subscribe_credential(user, credential, accounts, options)
            .map_err(|_| to_wire(super::catalog::internal()))
    }

    /// Bind post-commit events to an account actively owned by this runner.
    /// No public request can mint a publisher or submit a state notification.


    pub(crate) fn runner_matches_user(&self,account:&str,user:&str,lease:&RunnerLease)->bool{
        self.gateway.event_owner(account,lease).is_ok_and(|owner|owner==user)
    }

    pub(crate) fn account_runner(&self,account:&str,lease:&RunnerLease)->bool{
        self.gateway.event_owner(account,lease).is_ok()
    }

    pub fn detached_emitter(
        &self, account: &str, lease: &RunnerLease, hub: &super::events::DetachedEventHub,
    ) -> Result<super::events::ScopedEventEmitter, super::events::EventsUnavailable> {
        let user = self.gateway.event_owner(account, lease)?;
        Ok(hub.emitter(user, account.into(), lease.clone()))
    }

    pub fn route(&self, req: Request<Vec<u8>>) -> Option<Response<Vec<u8>>> {
        self.route_inner(req, super::owned_dispatch::Routing::None)
    }


    pub(crate) fn finish_runner(&mut self, lease:&RunnerLease)->bool{
        self.gateway.finish_runner(lease)
    }

    pub(crate) fn update_runner(&mut self,lease:&RunnerLease,status:Status)->Result<bool,Error>{
        self.gateway.update_runner(lease,status)
    }
    pub fn retire_runner(&mut self, id: &str) {
        self.gateway.retire_runner(id);
    }

    /// In-process rehearsal entry. The caller must supply the detached mount
    /// each time; the ordinary route never enables Email/set.
    pub fn route_in_detached_keyword_rehearsal<B: super::keyword_writer::KeywordRecoveryBackend>(
        &self, req: Request<Vec<u8>>, mount: &super::keyword_mount::DetachedKeywordMount<B>,
    ) -> Option<Response<Vec<u8>>> {
        self.route_inner(req, super::owned_dispatch::Routing::Single(mount))
    }

    pub fn route_in_detached_mailbox_rehearsal<B: super::mailbox_set::OwnedMailboxPort>(
        &self, req: Request<Vec<u8>>, mount: &super::mailbox_mount::DetachedMailboxMount<B>,
    ) -> Option<Response<Vec<u8>>> {
        self.route_inner(req, super::owned_dispatch::Routing::Single(mount))
    }

    /// Explicit synthetic sender mount; the ordinary route cannot send.
    pub fn route_in_detached_submission_rehearsal<D: super::submission_set::AccountDelivery>(
        &self, req: Request<Vec<u8>>, mount: &super::DetachedSubmissionMount<D>,
    ) -> Option<Response<Vec<u8>>> {
        self.route_inner(req, super::owned_dispatch::Routing::Single(mount))
    }

    pub fn route_in_detached_identity_rehearsal<B: super::identity_set::IdentityCommands>(
        &self, req: Request<Vec<u8>>, mount: &super::DetachedIdentityMount<B>,
    ) -> Option<Response<Vec<u8>>> {
        self.route_inner(req, super::owned_dispatch::Routing::Single(mount))
    }

    pub fn route_in_detached_batch_email_rehearsal<B: super::batch_email::OwnedEmailChanges>(
        &self, req: Request<Vec<u8>>, mount: &super::DetachedBatchEmailMount<B>,
    ) -> Option<Response<Vec<u8>>> {
        self.route_inner(req, super::owned_dispatch::Routing::Single(mount))
    }


    pub fn route_in_detached_mail_writes<A:super::email_import::AccountAppender,
        B:super::batch_email::OwnedEmailChanges>(
        &self,req:Request<Vec<u8>>,mount:&super::DetachedMailWriteMount<A,B>,
    )->Option<Response<Vec<u8>>>{
        self.route_inner(req,super::owned_dispatch::Routing::Single(mount))
    }

    pub fn route_in_detached_import_rehearsal<P: super::email_import::AccountAppender>(
        &self, req: Request<Vec<u8>>, mount:&super::DetachedImportMount<P>,
    )->Option<Response<Vec<u8>>>{
        self.route_inner(req, super::owned_dispatch::Routing::Single(mount))
    }


    pub fn route_in_detached_bundle_rehearsal(
        &self,req:Request<Vec<u8>>,routes:&super::DetachedRoutes<'_>,
    )->Option<Response<Vec<u8>>>{
        self.route_inner(req,super::owned_dispatch::Routing::Bundle(routes))
    }

    /// Owner-side operation; never reachable through HTTP.
    pub fn repair_detached_keywords<B: super::keyword_writer::KeywordRecoveryBackend>(
        &self, mount: &super::keyword_mount::DetachedKeywordMount<B>,
    ) -> Result<bool, super::keyword_update::KeywordWorkerError> {
        self.gateway.repair_detached_keywords(mount)
    }

    fn route_inner(
        &self, req: Request<Vec<u8>>, mount: super::owned_dispatch::Routing<'_>,
    ) -> Option<Response<Vec<u8>>> {
        let info = self.gateway.info.as_ref()?;
        if req.method() == Method::GET {
            match req.uri().path() {
                "/healthz" => {
                    let healthy = self
                        .gateway
                        .db
                        .query_row("SELECT 1", [], |row| row.get::<_, i32>(0))
                        .is_ok();
                    let (status, value) = if healthy {
                        (
                            StatusCode::OK,
                            json!({"code":200,"data":{"status":"ok","version":info.version},"msg":"success"}),
                        )
                    } else {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            json!({"code":50300,"data":{},"msg":"database_unavailable"}),
                        )
                    };
                    return Some(make_json(status, value, None, false));
                }
                "/.well-known/czlmail.json" => {
                    return Some(make_json(
                        StatusCode::OK,
                        json!({
                            "version":1,"gateway":{"name":"czlmail \u{7f51}\u{5173}","adminUrl":info.admin_url,
                                "protocolVersion":info.protocol_version,"version":info.version}
                        }),
                        Some("public, max-age=300"),
                        true,
                    ));
                }
                "/.well-known/jmap" => {
                    let url = format!("{}/jmap/session", self.gateway.base);
                    let escaped = url
                        .replace('&', "&amp;")
                        .replace('<', "&lt;")
                        .replace('>', "&gt;")
                        .replace('"', "&#34;")
                        .replace('\'', "&#39;");
                    let mut res =
                        Response::new(format!("<a href=\"{escaped}\">Found</a>.\n\n").into_bytes());
                    *res.status_mut() = StatusCode::FOUND;
                    res.headers_mut()
                        .insert(header::LOCATION, url.parse().ok()?);
                    res.headers_mut().insert(
                        header::CONTENT_TYPE,
                        header::HeaderValue::from_static("text/html; charset=utf-8"),
                    );
                    return Some(res);
                }
                _ => {}
            }
        }
        let (parts, value) = self.gateway.route_with_detached_keywords(req, mount)?.into_parts();
        let mut bytes = serde_json::to_vec(&value).expect("JSON value");
        bytes.push(b'\n');
        Some(Response::from_parts(parts, bytes))
    }
}
fn make_json(
    status: StatusCode,
    value: Value,
    cache: Option<&'static str>,
    newline: bool,
) -> Response<Vec<u8>> {
    let mut bytes = serde_json::to_vec(&value).expect("JSON value");
    if newline {
        bytes.push(b'\n')
    }
    let mut out = Response::new(bytes);
    *out.status_mut() = status;
    out.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json; charset=utf-8"),
    );
    if let Some(cache) = cache {
        out.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static(cache),
        );
    }
    out
}
