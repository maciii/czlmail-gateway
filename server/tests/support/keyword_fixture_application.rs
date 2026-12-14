//! Integration-only router. Included exclusively by keyword_set_wire.rs;
//! owns the read app over the same detached Go fixture used by the writer.
//! Intentionally supports one explicit Email/set call per request and never
//! installs a listener, credentials, provider, app feature, or public route.
use super::{ACCOUNT, Fixture};
use czlmail_gateway::protocol::{AppPasswords, Authenticator, DetachedKeywordMount, DetachedMailboxMount, Identity, RunnerLease, Status};
use czlmail_gateway::protocol::{keyword_update::KeywordWorkerError, keyword_writer::{KeywordRecoveryBackend, ScopedKeywordOwner}};
use czlmail_gateway::{admin_web::AdminWeb,legacy_boot::{DetachedSnapshot, ExistingGateway}};
use czlmail_gateway::protocol::{AdminSession, AdminSessionPort};
use std::collections::BTreeMap;
use czlmail_gateway::protocol::mailbox_set::OwnedMailboxPort;
use http::{Method, Request, Response, StatusCode, header};
use serde_json::{Value, json};

const OWNER: &str = "demo";
const CORE: &str = "urn:ietf:params:jmap:core";
const MAIL: &str = "urn:ietf:params:jmap:mail";
const MAX_FIXTURE_WRITE_REQUEST: usize = 16 * 1024;

struct FixtureIdentity;
impl Authenticator for FixtureIdentity {
    fn authenticate(&self, _: &Request<Vec<u8>>, _: AppPasswords<'_>) -> Identity {
        // The harness establishes this one synthetic identity, never HTTP.
        Identity::Verified(OWNER.into())
    }
}

struct FixtureAdmin;
impl AdminSessionPort for FixtureAdmin {
    fn resolve(&self, _: &Request<Vec<u8>>) -> AdminSession {
        AdminSession::VerifiedUser(OWNER.into())
    }
}

pub(super) struct FixtureApplication<'a, 'owner> {
    store: &'a Fixture<'owner>,
    views: ExistingGateway<FixtureIdentity>,
    lease: RunnerLease,
}
impl<'a, 'owner> FixtureApplication<'a, 'owner> {
    pub(super) fn new(store: &'a Fixture<'owner>) -> Self {
        assert!(store.scope(OWNER, ACCOUNT).expect("fixture scope"));
        let copy = DetachedSnapshot::claim_closed_copy(&store.root).expect("closed Go fixture");
        let public = BTreeMap::from([("GATEWAY_BASE_URL".into(), "https://local.invalid".into())]);
        let mut views = ExistingGateway::open_copy(copy, &public, "keyword-fixture", FixtureIdentity)
            .expect("owned fixture read application");
        views.application().install_detached_admin_reads(FixtureAdmin);
        views.mount_legacy_admin_assets(AdminWeb::from_audited_export(BTreeMap::from([
            ("index.html".into(), b"synthetic admin asset".to_vec()),
        ])).unwrap());
        let lease = views.application()
            .admit_runner(
                ACCOUNT,
                Status {
                    state: String::new(),
                    since_utc: "0001-01-01T00:00:00Z".into(),
                    code: 0,
                    progress: None,
                },
            )
            .expect("detached fixture runner observation");
        Self { store, views, lease }
    }

    pub(super) fn route(&self, request: Request<Vec<u8>>) -> Option<Response<Vec<u8>>> {
        if request.method() != Method::POST
            || request.uri().path() != "/jmap/api"
            || request.body().len() > MAX_FIXTURE_WRITE_REQUEST
        {
            return self.views.route(request);
        }
        let Ok(envelope) = serde_json::from_slice::<Value>(request.body()) else {
            return self.views.route(request);
        };
        let Some(calls) = envelope["methodCalls"].as_array() else {
            return self.views.route(request);
        };
        let [call] = calls.as_slice() else {
            // Mixed/multi-call writes cannot execute through the read app.
            return self.views.route(request);
        };
        let Some(([name, args, id], using)) = call
            .as_array()
            .and_then(|row| <&[Value; 3]>::try_from(row.as_slice()).ok())
            .zip(envelope["using"].as_array())
        else {
            return self.views.route(request);
        };
        if name != "Email/set"
            || !args.is_object()
            || !id.is_string()
            || !using.iter().any(|u| u == MAIL)
            || !using.iter().all(|u| u == MAIL || u == CORE)
            || !envelope["createdIds"].is_null()
        {
            return self.views.route(request);
        }
        let read_session = self.views.route(
            Request::get("/jmap/session")
                .body(Vec::new())
                .expect("fixed URI"),
        )?;
        if read_session.status() != StatusCode::OK {
            return Some(read_session);
        }
        let session: Value = serde_json::from_slice(read_session.body()).ok()?;
        let state = session["state"].as_str()?;
        let result = match args["accountId"].as_str() {
            Some(account)
                if session["accounts"]
                    .as_object()
                    .is_some_and(|accounts| accounts.contains_key(account)) =>
            {
                self.store.set(OWNER, args)
            }
            _ => Err(json!({"type":"accountNotFound"})),
        };
        let triple = match result {
            Ok(value) => json!(["Email/set", value, id]),
            Err(error) => json!(["error", error, id]),
        };
        let mut body =
            serde_json::to_vec(&json!({"methodResponses":[triple],"sessionState":state}))
                .expect("JSON value");
        body.push(b'\n');
        Some(
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
                .body(body)
                .expect("fixed headers"),
        )
    }

    pub(super) fn detached_mount<B: KeywordRecoveryBackend>(
        &self, owner: ScopedKeywordOwner<B>,
    ) -> DetachedKeywordMount<B> {
        DetachedKeywordMount::new(OWNER.into(), ACCOUNT.into(), self.lease.clone(), owner)
    }

    pub(super) fn real_dispatch_keyword<B: KeywordRecoveryBackend>(
        &self, args: Value, mount: &DetachedKeywordMount<B>, armed: bool,
    ) -> Value {
        let envelope = json!({"using":[CORE,MAIL],"methodCalls":[["Email/set",args,"owned"]]});
        let request = Request::post("/jmap/api")
            .body(serde_json::to_vec(&envelope).unwrap()).unwrap();
        let response = if armed {
            self.views.route_detached(request, mount)
        } else {
            self.views.route(request)
        }.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        serde_json::from_slice::<Value>(response.body()).unwrap()["methodResponses"][0].clone()
    }

    pub(super) fn real_dispatch_repair<B: KeywordRecoveryBackend>(
        &self, mount: &DetachedKeywordMount<B>,
    ) -> Result<bool, KeywordWorkerError> {
        self.views.repair_detached(mount)
    }

    pub(super) fn retire(&mut self) {
        self.views.application().retire_runner(ACCOUNT)
    }

    pub(super) fn detached_mailboxes<B: OwnedMailboxPort>(
        &self, backend: B,
    ) -> DetachedMailboxMount<B> {
        DetachedMailboxMount::new(OWNER.into(), ACCOUNT.into(), self.lease.clone(), backend)
    }

    pub(super) fn real_dispatch_mailboxes<B: OwnedMailboxPort>(
        &self, args: Value, mount: &DetachedMailboxMount<B>,
    ) -> Value {
        let envelope = json!({"using":[CORE,MAIL],"createdIds":{},
            "methodCalls":[["Mailbox/set",args,"folders"]]});
        let request = Request::post("/jmap/api").body(serde_json::to_vec(&envelope).unwrap()).unwrap();
        let response = self.views.route_detached_mailboxes(request, mount).unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        serde_json::from_slice(response.body()).unwrap()
    }

    pub(super) fn read_mailbox(&self, id: &str) -> Value {
        let envelope = json!({"using":[CORE,MAIL],
            "methodCalls":[["Mailbox/get",{"accountId":ACCOUNT,"ids":[id],
                "properties":["id","name","parentId"]},"view"]]});
        let request = Request::post("/jmap/api").body(serde_json::to_vec(&envelope).unwrap()).unwrap();
        let response = self.views.route(request).unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response: Value = serde_json::from_slice(response.body()).unwrap();
        assert_eq!(response["methodResponses"][0][0], "Mailbox/get");
        response["methodResponses"][0][1]["list"][0].clone()
    }

    pub(super) fn check_admin_startup(&self) {
        let get = |path| self.views.route(Request::get(path).body(Vec::new()).unwrap()).unwrap();
        let entry = get("/");
        assert_eq!(entry.status(), StatusCode::FOUND);
        assert_eq!(entry.headers()[header::LOCATION], "/admin/");
        assert_eq!(get("/admin/").body().as_slice(), b"synthetic admin asset");
        let setup: Value = serde_json::from_slice(get("/api/admin/setup").body()).unwrap();
        assert_eq!(setup["data"]["required"], false);
        assert_eq!(setup["data"]["registrationOpen"], false);
        let settings: Value = serde_json::from_slice(get("/api/admin/settings").body()).unwrap();
        assert_eq!(settings["data"].as_array().unwrap().len(), 4);
        assert_eq!(settings["data"][3], json!({"key":"proxy.default_password","kind":"secret",
            "value":"","default":""}));
    }

    pub(super) fn enable_submission_history(&mut self) {
        self.views.application().enable_stored_submission_history();
    }

    pub(super) fn read_submission(&self, method: &str, args: Value) -> Value {
        let envelope = json!({"using":[CORE,"urn:ietf:params:jmap:submission"],
            "methodCalls":[[method,args,"stored"]]});
        let r = Request::post("/jmap/api").body(serde_json::to_vec(&envelope).unwrap()).unwrap();
        let response = self.views.route(r).unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        serde_json::from_slice::<Value>(response.body()).unwrap()["methodResponses"][0].clone()
    }

    pub(super) fn detached_blob<S: czlmail_gateway::protocol::blob_routes::UploadIdentitySource>(
        &self, req: Request<Vec<u8>>, blob: &czlmail_gateway::protocol::blob_routes::DetachedBlobs<S>,
    ) -> Response<Vec<u8>> {
        self.views.route_detached_blobs(req, blob).unwrap()
    }

    pub(super) fn detached_events(
        &mut self, hub: &czlmail_gateway::protocol::events::DetachedEventHub,
    ) -> (czlmail_gateway::protocol::events::Subscription, czlmail_gateway::protocol::events::ScopedEventEmitter) {
        let app = self.views.application();
        let subscription = app.event_subscription(&Request::get("/jmap/eventsource?types=Email&ping=1&closeafter=state")
            .body(Vec::new()).unwrap(), hub).ok().unwrap();
        let emitter = app.detached_emitter(ACCOUNT, &self.lease, hub).unwrap();
        (subscription, emitter)
    }

    pub(super) fn exercise_legacy_cookie_resolution(&mut self, token: &str) {
        use czlmail_gateway::protocol::session_auth::{LegacyAdminSessions, SessionClock};
        struct FixtureClock;
        impl SessionClock for FixtureClock {
            fn now(&self) -> chrono::DateTime<chrono::Utc> {
                chrono::DateTime::parse_from_rfc3339("2026-12-14T01:00:00Z").unwrap()
                    .with_timezone(&chrono::Utc)
            }
        }
        let conn = rusqlite::Connection::open_with_flags(&self.store.catalog,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW).unwrap();
        self.views.application().install_detached_admin_reads(
            LegacyAdminSessions::from_owned_catalogue(conn, FixtureClock).unwrap());
        let request = |cookie: &str| Request::get("/api/admin/me")
            .header(header::COOKIE, cookie).body(Vec::new()).unwrap();
        let response = self.views.route(request(&format!("gw_session={token}"))).unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let me: Value = serde_json::from_slice(response.body()).unwrap();
        assert_eq!(me["data"]["id"], OWNER);
        let bad = self.views.route(request("gw_session=invalid")).unwrap();
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
    }

    pub(super) fn task_status(
        &mut self, tasks: std::sync::Arc<czlmail_gateway::maintenance::DetachedMaintenance>,
    ) -> Value {
        self.views.application().mount_detached_maintenance(tasks);
        let request = Request::get("/api/admin/system/tasks")
            .header(header::COOKIE, format!("gw_session={}", "a".repeat(43)))
            .body(Vec::new()).unwrap();
        let response = self.views.route(request).unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        serde_json::from_slice::<Value>(response.body()).unwrap()["data"].clone()
    }

    pub(super) fn detached_submission<D: czlmail_gateway::protocol::submission_set::AccountDelivery>(
        &self, writer:czlmail_gateway::protocol::submission_set::SubmissionWriter<D>,
    ) -> czlmail_gateway::protocol::DetachedSubmissionMount<D> {
        czlmail_gateway::protocol::DetachedSubmissionMount::new(OWNER.into(),ACCOUNT.into(),self.lease.clone(),writer)
    }

    pub(super) fn write_submission<D: czlmail_gateway::protocol::submission_set::AccountDelivery>(
        &self,args:Value,mount:&czlmail_gateway::protocol::DetachedSubmissionMount<D>,
    )->Value{
        let envelope=json!({"using":[CORE,"urn:ietf:params:jmap:submission"],"createdIds":{},
            "methodCalls":[["EmailSubmission/set",args,"submit"]]});
        let req=Request::post("/jmap/api").body(serde_json::to_vec(&envelope).unwrap()).unwrap();
        let response=self.views.route_detached_submission(req,mount).unwrap();
        assert_eq!(response.status(),StatusCode::OK);
        serde_json::from_slice(response.body()).unwrap()
    }

    pub(super) fn detached_identities<B: czlmail_gateway::protocol::identity_set::IdentityCommands>(
        &self, owned: B,
    ) -> czlmail_gateway::protocol::DetachedIdentityMount<B> {
        czlmail_gateway::protocol::DetachedIdentityMount::new(
            OWNER.into(), ACCOUNT.into(), self.lease.clone(), owned)
    }

    pub(super) fn mutate_identity<B: czlmail_gateway::protocol::identity_set::IdentityCommands>(
        &self, args: Value, mount: &czlmail_gateway::protocol::DetachedIdentityMount<B>,
    ) -> Value {
        let env=json!({"using":[CORE,"urn:ietf:params:jmap:submission"],"createdIds":{},
            "methodCalls":[["Identity/set",args,"set"]]});
        let req=Request::post("/jmap/api").body(serde_json::to_vec(&env).unwrap()).unwrap();
        let response=self.views.route_detached_identity(req,mount).unwrap();
        assert_eq!(response.status(),StatusCode::OK);
        serde_json::from_slice(response.body()).unwrap()
    }

    pub(super) fn download_cached(&self,req:Request<Vec<u8>>)->Response<Vec<u8>>{
        let now=chrono::DateTime::parse_from_rfc3339("2026-12-14T03:00:00Z").unwrap().to_utc();
        self.views.route_detached_cached_mail(req,&self.lease,now).unwrap()
    }


    pub(super) fn detached_full_mail<A:czlmail_gateway::protocol::email_import::AccountAppender,
            B:czlmail_gateway::protocol::batch_email::OwnedEmailChanges>(
        &self,a:czlmail_gateway::protocol::email_import::ImportService<A>,b:B,
    )->czlmail_gateway::protocol::DetachedMailWriteMount<A,B>{
        czlmail_gateway::protocol::DetachedMailWriteMount::new(self.lease.clone(),a,b)
    }

    pub(super) fn bundle(&self, calls: Value, routes:&czlmail_gateway::protocol::DetachedRoutes<'_>)->Value{
        let env=json!({"using":[CORE,MAIL],"methodCalls":calls});
        let req=Request::post("/jmap/api").body(serde_json::to_vec(&env).unwrap()).unwrap();
        let response=self.views.route_detached_bundle(req,routes).unwrap();
        assert_eq!(response.status(),StatusCode::OK);
        serde_json::from_slice(response.body()).unwrap()
    }

    pub(super) fn detached_batch_emails<B: czlmail_gateway::protocol::batch_email::OwnedEmailChanges>(
        &self, backend: B,
    ) -> czlmail_gateway::protocol::DetachedBatchEmailMount<B> {
        czlmail_gateway::protocol::DetachedBatchEmailMount::new(
            OWNER.into(), ACCOUNT.into(), self.lease.clone(), backend)
    }

    pub(super) fn batch_emails<B: czlmail_gateway::protocol::batch_email::OwnedEmailChanges>(
        &self, args: Value, mount: &czlmail_gateway::protocol::DetachedBatchEmailMount<B>,
    ) -> Value {
        let env=json!({"using":[CORE,MAIL],"createdIds":{},"methodCalls":[["Email/set",args,"set"]]});
        let req=Request::post("/jmap/api").body(serde_json::to_vec(&env).unwrap()).unwrap();
        let response=self.views.route_detached_batch_email(req,mount).unwrap();
        assert_eq!(response.status(),StatusCode::OK);
        serde_json::from_slice(response.body()).unwrap()
    }

    pub(super) fn detached_import<P: czlmail_gateway::protocol::email_import::AccountAppender>(
        &self, owner:czlmail_gateway::protocol::email_import::ImportService<P>,
    )->czlmail_gateway::protocol::DetachedImportMount<P>{
        czlmail_gateway::protocol::DetachedImportMount::new(self.lease.clone(),owner)
    }

    pub(super) fn import_uploaded<P: czlmail_gateway::protocol::email_import::AccountAppender>(
        &self,args:Value,mount:&czlmail_gateway::protocol::DetachedImportMount<P>,
    )->Value{
        let env=json!({"using":[CORE,MAIL],"createdIds":{},
            "methodCalls":[["Email/import",args,"import"]]});
        let req=Request::post("/jmap/api").body(serde_json::to_vec(&env).unwrap()).unwrap();
        let response=self.views.route_detached_import(req,mount).unwrap();
        assert_eq!(response.status(),StatusCode::OK);
        serde_json::from_slice(response.body()).unwrap()
    }

    pub(super) fn close(self) {
        let _ = self.views.close();
    }

    pub(super) fn email_view(&self) -> Value {
        let request = json!({"using":[CORE,MAIL],"methodCalls":[["Email/get",{
            "accountId":ACCOUNT,"ids":["e1"],"properties":["id","keywords"]
        },"read"]]});
        let response = self
            .route(
                Request::post("/jmap/api")
                    .body(serde_json::to_vec(&request).unwrap())
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(response.body()).unwrap();
        assert_eq!(body["methodResponses"][0][0], "Email/get");
        body["methodResponses"][0][1].clone()
    }
}
