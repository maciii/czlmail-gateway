//! Integration-only router. Included exclusively by keyword_set_wire.rs;
//! owns the read app over the same detached Go fixture used by the writer.
//! Intentionally supports one explicit Email/set call per request and never
//! installs a listener, credentials, provider, app feature, or public route.
use super::{ACCOUNT, Fixture};
use czlmail_gateway::protocol::{AppPasswords, Application, Authenticator, DetachedKeywordMount, Identity, RunnerLease, Status};
use czlmail_gateway::protocol::{keyword_update::KeywordWorkerError, keyword_writer::{KeywordRecoveryBackend, ScopedKeywordOwner}};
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

pub(super) struct FixtureApplication<'a, 'owner> {
    store: &'a Fixture<'owner>,
    views: Application<FixtureIdentity>,
    lease: RunnerLease,
}
impl<'a, 'owner> FixtureApplication<'a, 'owner> {
    pub(super) fn new(store: &'a Fixture<'owner>) -> Self {
        assert!(store.scope(OWNER, ACCOUNT).expect("fixture scope"));
        let mut views = Application::open(
            &store.root,
            "https://local.invalid",
            "keyword-fixture",
            FixtureIdentity,
        )
        .expect("owned fixture read application");
        let lease = views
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
            self.views.route_in_detached_keyword_rehearsal(request, mount)
        } else {
            self.views.route(request)
        }.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        serde_json::from_slice::<Value>(response.body()).unwrap()["methodResponses"][0].clone()
    }

    pub(super) fn real_dispatch_repair<B: KeywordRecoveryBackend>(
        &self, mount: &DetachedKeywordMount<B>,
    ) -> Result<bool, KeywordWorkerError> {
        self.views.repair_detached_keywords(mount)
    }

    pub(super) fn retire(&mut self) {
        self.views.retire_runner(ACCOUNT)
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
