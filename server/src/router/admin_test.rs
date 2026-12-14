use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use chrono::{DateTime, TimeDelta, Utc};
use futures_util::future::BoxFuture;
use http::header::{CONTENT_TYPE, COOKIE, LOCATION, RETRY_AFTER, SET_COOKIE};
use http::{HeaderMap, Request};
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tower::ServiceExt;

use super::admin_routes;
use crate::cron::{Scheduler, Task, TaskError};
use crate::database;
use crate::handler::admin::{Admin, UpstreamAccess};
use crate::middleware::{self, ClientIpFn};
use crate::model::{AdminSession, AuditLog, GoTime, Upstream, User};
use crate::pkg::jmapserver::{Authenticator, UpstreamError};
use crate::service::accounts::{Accounts, Clock};
use crate::service::audit::Audit;
use crate::service::basic_auth::BasicAuthenticator;
use crate::service::errors::Error as ServiceError;
use crate::service::invalidation::Invalidations;
use crate::service::mailindex::States;
use crate::service::masterkey::load_keyring;
use crate::service::oauth;
use crate::service::oauth_flow::{OAuth, UpstreamRunner, UpstreamWriter};
use crate::service::ratelimit::{LIMIT_LOGIN_USER, RateLimiter};
use crate::service::settings::Settings;
use crate::service::submission;
use crate::service::system::{System, SystemOptions};
use crate::service::upstream;
use crate::service::upstreams::ProxyInput;

const MASTER_KEY: [u8; 32] = [7; 32];
const OWNER_PW: &str = "correct horse battery";

/// The admin routes of a gateway on a temporary data directory.
struct Gateway {
    app: Router,
    db: SqlitePool,
    acc: Arc<Accounts>,
    basic: Arc<BasicAuthenticator>,
    _dir: tempfile::TempDir,
}

#[derive(Default)]
struct Opts {
    /// Copied in as gateway.sqlite.
    fixture: Option<&'static str>,
    clock: Option<Clock>,
    secure: bool,
}

fn client_ip() -> ClientIpFn {
    Arc::new(|_| "192.0.2.10".to_owned())
}

async fn gateway(o: Opts) -> Gateway {
    let dir = tempfile::tempdir().unwrap();
    if let Some(f) = o.fixture {
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(f),
            dir.path().join(database::MAIN_FILE),
        )
        .unwrap();
    }
    let db = database::open(dir.path()).await.unwrap();
    let ring = Arc::new(load_keyring(&db, &MASTER_KEY).await.unwrap());
    let sets = Arc::new(
        Settings::load(db.clone(), Some(Arc::clone(&ring)))
            .await
            .unwrap(),
    );
    let lim = Arc::new(RateLimiter::new());
    let inval = Arc::new(Invalidations::new());
    let acc = Arc::new(match o.clock {
        Some(c) => Accounts::with_clock(db.clone(), sets.clone(), lim.clone(), inval.clone(), c),
        None => Accounts::new(db.clone(), sets.clone(), lim.clone(), inval.clone()),
    });
    let basic = Arc::new(BasicAuthenticator::new(
        db.clone(),
        lim,
        &inval,
        client_ip(),
    ));
    let ups = Arc::new(DbUpstreams(db.clone()));
    let oauth = Arc::new(OAuth::new(
        db.clone(),
        ring,
        ups.clone(),
        Arc::new(NoRunner),
        "https://gw.example.com",
    ));
    let mut tasks = Scheduler::new();
    tasks.add(Task::new("demo", Duration::from_secs(3600), |_| async {
        Ok::<_, TaskError>("did it".to_owned())
    }));
    let h = Arc::new(Admin {
        accounts: acc.clone(),
        settings: sets,
        audit: Arc::new(Audit::new(db.clone())),
        system: Arc::new(System::new(
            db.clone(),
            SystemOptions {
                data_dir: dir.path().to_owned(),
                base_url: "https://gw.example.com".into(),
                version: "test".into(),
                ..Default::default()
            },
        )),
        tasks: Arc::new(tasks),
        upstreams: Some(ups),
        submission: Some(submission::Service::new(
            db.clone(),
            Arc::new(NoManager),
            submission::Options::default(),
        )),
        oauth: Some(oauth),
        client_ip: client_ip(),
        secure_cookies: o.secure,
    });
    let app = middleware::common(admin_routes(h, Router::new()), client_ip());
    Gateway {
        app,
        db,
        acc,
        basic,
        _dir: dir,
    }
}

impl Gateway {
    async fn audits(&self) -> Vec<AuditLog> {
        sqlx::query_as("SELECT * FROM audit_logs ORDER BY id")
            .fetch_all(&self.db)
            .await
            .unwrap()
    }

    fn client(&self) -> Client {
        Client {
            app: self.app.clone(),
            jar: BTreeMap::new(),
        }
    }

    /// A signed-in owner (setup through the API).
    async fn owner(&self) -> Client {
        let token = self.acc.issue_setup_token().await.unwrap();
        let mut c = self.client();
        let body = json!({"token": token, "email": "owner@example.com", "password": OWNER_PW});
        let r = c.call("POST", "/api/admin/setup", Some(body), false).await;
        assert_eq!(r.status, 200, "{}", r.raw);
        c
    }
}

/// Upstream access as `service::upstreams` decides it: the owner's rows, every row for
/// admins.
struct DbUpstreams(SqlitePool);

impl DbUpstreams {
    async fn find_row(&self, actor: &User, id: &str) -> Result<Upstream, ServiceError> {
        let row: Option<Upstream> = sqlx::query_as("SELECT * FROM upstreams WHERE public_id = ?")
            .bind(id)
            .fetch_optional(&self.0)
            .await?;
        row.filter(|r| actor.is_admin() || r.user_id == actor.id)
            .ok_or(ServiceError::UpstreamNotFound)
    }
}

impl UpstreamAccess for DbUpstreams {
    fn get<'a>(
        &'a self,
        actor: &'a User,
        public_id: &'a str,
    ) -> BoxFuture<'a, Result<Upstream, ServiceError>> {
        Box::pin(self.find_row(actor, public_id))
    }
}

impl UpstreamWriter for DbUpstreams {
    fn find<'a>(
        &'a self,
        actor: &'a User,
        public_id: &'a str,
    ) -> BoxFuture<'a, Result<Upstream, ServiceError>> {
        Box::pin(self.find_row(actor, public_id))
    }
    fn owner<'a>(
        &'a self,
        actor: &'a User,
        _: &'a str,
    ) -> BoxFuture<'a, Result<User, ServiceError>> {
        Box::pin(async move { Ok(actor.clone()) })
    }
    fn apply_proxy(&self, _: &mut Upstream, _: &ProxyInput) -> Result<(), ServiceError> {
        Ok(())
    }
    fn check_hosts<'a>(&'a self, _: &'a Upstream) -> BoxFuture<'a, Result<(), ServiceError>> {
        Box::pin(async { Ok(()) })
    }
    fn default_name<'a>(
        &'a self,
        _: i64,
        _: &'a str,
        _: &'a str,
        _: bool,
    ) -> BoxFuture<'a, Result<String, ServiceError>> {
        Box::pin(async { Ok(String::new()) })
    }
    fn insert<'a>(
        &'a self,
        _: &'a User,
        _: &'a mut Upstream,
    ) -> BoxFuture<'a, Result<(), ServiceError>> {
        Box::pin(async { Ok(()) })
    }
}

struct NoRunner;

impl UpstreamRunner for NoRunner {
    fn http_client(&self, _: &Upstream, _: Duration) -> Result<reqwest::Client, ServiceError> {
        Err(ServiceError::Internal("no network in this test".into()))
    }
    fn start<'a>(&'a self, _: &'a Upstream) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
    fn restart<'a>(&'a self, _: &'a Upstream) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
    fn restart_in_background(&self, _: Upstream) {}
}

/// No upstream is running.
struct NoManager;

#[async_trait::async_trait]
impl submission::Manager for NoManager {
    fn lookup(&self, _: &str) -> (Option<Arc<dyn upstream::Upstream>>, Option<UpstreamError>) {
        let err = UpstreamError {
            status: "stopped".into(),
            code: 50310,
        };
        (None, Some(err))
    }
    async fn publish(&self, _: &str, _: States) {}
    fn fail(&self, _: &str, _: upstream::Error) {}
}

/// A browser: keeps cookies and echoes the CSRF cookie when asked.
struct Client {
    app: Router,
    jar: BTreeMap<String, String>,
}

struct Resp {
    status: u16,
    headers: HeaderMap,
    body: Value,
    raw: String,
}

impl Resp {
    fn code(&self) -> i64 {
        self.body["code"].as_i64().unwrap_or_default()
    }

    fn msg(&self) -> &str {
        self.body["msg"].as_str().unwrap_or_default()
    }

    fn data(&self) -> &Value {
        &self.body["data"]
    }

    fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect()
    }

    #[track_caller]
    fn assert_err(&self, status: u16, code: i64, msg: &str) {
        assert_eq!(
            (self.status, self.code(), self.msg()),
            (status, code, msg),
            "{}",
            self.raw
        );
    }
}

impl Client {
    fn csrf(&self) -> String {
        self.jar.get("csrf_token").cloned().unwrap_or_default()
    }

    async fn send(&mut self, mut req: Request<Body>) -> Resp {
        if !self.jar.is_empty() && !req.headers().contains_key(COOKIE) {
            let c: Vec<String> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
            req.headers_mut()
                .insert(COOKIE, c.join("; ").parse().unwrap());
        }
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status().as_u16();
        let headers = res.headers().clone();
        for sc in headers.get_all(SET_COOKIE) {
            let sc = sc.to_str().unwrap();
            let (pair, attrs) = sc.split_once(';').unwrap_or((sc, ""));
            let (k, v) = pair.split_once('=').unwrap();
            if attrs.contains("Max-Age=0") {
                self.jar.remove(k);
            } else {
                self.jar.insert(k.to_owned(), v.to_owned());
            }
        }
        let bytes = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let raw = String::from_utf8(bytes.to_vec()).unwrap();
        let body = serde_json::from_str(&raw).unwrap_or(Value::Null);
        Resp {
            status,
            headers,
            body,
            raw,
        }
    }

    async fn call(&mut self, method: &str, path: &str, body: Option<Value>, csrf: bool) -> Resp {
        let mut b = Request::builder().method(method).uri(path);
        if body.is_some() {
            b = b.header(CONTENT_TYPE, "application/json");
        }
        if csrf {
            b = b.header("X-CSRF-Token", self.csrf());
        }
        let body = body.map_or(Body::empty(), |v| Body::from(v.to_string()));
        self.send(b.body(body).unwrap()).await
    }

    async fn get(&mut self, path: &str) -> Resp {
        self.call("GET", path, None, false).await
    }

    /// A signed-in write.
    async fn write(&mut self, method: &str, path: &str, body: Value) -> Resp {
        self.call(method, path, Some(body), true).await
    }

    async fn login(&mut self, email: &str, password: &str) -> Resp {
        let body = json!({"email": email, "password": password});
        self.call("POST", "/api/admin/login", Some(body), false)
            .await
    }
}

fn basic_req(user: &str, pass: &str) -> http::request::Parts {
    use base64::Engine;
    let creds = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    Request::get("/jmap/session")
        .header(http::header::AUTHORIZATION, format!("Basic {creds}"))
        .body(())
        .unwrap()
        .into_parts()
        .0
}

async fn insert_upstream(db: &SqlitePool, public_id: &str, kind: &str, user_id: i64) {
    sqlx::query(
        "INSERT INTO upstreams (public_id, user_id, kind, name, email, created_at, updated_at) \
         VALUES (?, ?, ?, 'Mailbox', 'mailbox@example.com', ?, ?)",
    )
    .bind(public_id)
    .bind(user_id)
    .bind(kind)
    .bind(GoTime::now())
    .bind(GoTime::now())
    .execute(db)
    .await
    .unwrap();
}

#[tokio::test]
async fn admin_flow() {
    let gw = gateway(Opts::default()).await;
    let mut c = gw.client();

    let r = c.get("/api/admin/setup").await;
    assert_eq!(r.data()["required"], true, "{}", r.raw);
    assert_eq!(r.data()["registrationOpen"], false, "{}", r.raw);
    c.get("/api/admin/me")
        .await
        .assert_err(401, 40100, "unauthenticated");
    let token = gw.acc.issue_setup_token().await.unwrap();
    let setup = json!({"token": token, "email": "Owner@Example.com", "password": OWNER_PW});
    let r = c
        .call("POST", "/api/admin/setup", Some(setup.clone()), false)
        .await;
    assert_eq!((r.status, r.code()), (200, 200), "{}", r.raw);
    assert_eq!(r.data()["email"], "owner@example.com");
    assert_eq!(r.data()["name"], "owner");
    assert_eq!(r.data()["role"], "owner");
    assert!(r.data()["lastLoginAt"].is_string());
    c.call("POST", "/api/admin/setup", Some(setup), false)
        .await
        .assert_err(409, 40901, "setup_completed");

    // Signed in by setup. Writes without the CSRF header are refused.
    let laptop = json!({"name": "Laptop"});
    c.call(
        "POST",
        "/api/admin/app-passwords",
        Some(laptop.clone()),
        false,
    )
    .await
    .assert_err(403, 40300, "csrf_failed");
    let r = c.write("POST", "/api/admin/app-passwords", laptop).await;
    assert_eq!(r.status, 200, "{}", r.raw);
    assert_eq!(r.headers["cache-control"], "no-store");
    let id = r.data()["id"].as_str().unwrap().to_owned();
    let prefix = r.data()["prefix"].as_str().unwrap().to_owned();
    let password = r.data()["password"].as_str().unwrap().to_owned();
    assert!(password.starts_with(&prefix), "{}", r.raw);
    let r = c.get("/api/admin/app-passwords").await;
    assert!(
        !r.raw.contains(&password) && r.raw.contains(&id),
        "{}",
        r.raw
    );
    assert_eq!(r.data()[0]["lastUsedAt"], Value::Null);

    gw.basic
        .authenticate(&basic_req("owner@example.com", &password))
        .await
        .expect("basic with new app password");

    // Form posts are refused outright.
    let form = Request::post("/api/admin/login")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("email=a"))
        .unwrap();
    c.send(form)
        .await
        .assert_err(415, 41500, "unsupported_media_type");

    // Sign out, then wrong passwords until 429.
    let r = c.write("POST", "/api/admin/logout", json!({})).await;
    assert_eq!(r.status, 200, "{}", r.raw);
    assert_eq!(c.get("/api/admin/me").await.status, 401);
    let mut r = c.login("owner@example.com", "wrong password").await;
    r.assert_err(401, 40101, "invalid_credentials");
    for _ in 0..LIMIT_LOGIN_USER.burst {
        r = c.login("owner@example.com", "wrong password").await;
    }
    r.assert_err(429, 42900, "too_many_requests");
    assert!(r.headers.get(RETRY_AFTER).is_some());

    // Every write was audited, with secrets masked.
    let rows = gw.audits().await;
    assert!(rows.len() >= 6, "audit rows: {}", rows.len());
    for a in &rows {
        let params = a.params.clone().unwrap_or_default();
        for secret in [OWNER_PW, "wrong password", &token, &password] {
            assert!(
                !params.contains(secret),
                "{} {} leaks: {params}",
                a.method,
                a.path
            );
        }
    }
    let first = &rows[0];
    let params = first.params.clone().unwrap();
    assert_eq!(first.path, "/api/admin/setup");
    assert_eq!(first.actor_email.as_deref(), Some("owner@example.com"));
    assert_eq!(first.code, 200);
    assert!(params.contains(r#""password":"***""#), "{params}");
    assert!(params.contains(r#""token":"***""#), "{params}");
    let last = rows.last().unwrap();
    assert_eq!((last.status, last.code), (429, 42900));
    assert_eq!(last.actor_id.as_deref(), Some(""));
}

#[tokio::test]
async fn cookies_and_csrf() {
    let gw = gateway(Opts {
        secure: true,
        ..Default::default()
    })
    .await;
    let token = gw.acc.issue_setup_token().await.unwrap();
    let mut c = gw.client();
    let body = json!({"token": token, "email": "owner@example.com", "name": "Owner", "password": OWNER_PW});
    let r = c.call("POST", "/api/admin/setup", Some(body), false).await;
    let cookies = r.set_cookies();
    assert_eq!(cookies.len(), 2, "{cookies:?}");
    let session = cookies
        .iter()
        .find(|c| c.starts_with("gw_session="))
        .unwrap();
    for attr in [
        "Path=/",
        "Max-Age=2592000",
        "HttpOnly",
        "Secure",
        "SameSite=Lax",
    ] {
        assert!(session.contains(attr), "{session}");
    }
    let csrf = cookies
        .iter()
        .find(|c| c.starts_with("csrf_token="))
        .unwrap();
    assert!(
        !csrf.contains("HttpOnly") && csrf.contains("Secure"),
        "{csrf}"
    );

    // A wrong token is refused like a missing one.
    let req = Request::post("/api/admin/app-passwords")
        .header(CONTENT_TYPE, "application/json")
        .header("X-CSRF-Token", "not-the-token")
        .body(Body::from(r#"{"name":"x"}"#))
        .unwrap();
    c.send(req).await.assert_err(403, 40300, "csrf_failed");

    // /me re-issues a lost CSRF cookie, and only then.
    assert!(c.get("/api/admin/me").await.set_cookies().is_empty());
    c.jar.remove("csrf_token");
    let r = c.get("/api/admin/me").await;
    assert_eq!(r.data()["name"], "Owner");
    let set = r.set_cookies();
    assert!(
        set.len() == 1 && set[0].starts_with("csrf_token="),
        "{set:?}"
    );
    let r = c
        .write("POST", "/api/admin/app-passwords", json!({"name": "x"}))
        .await;
    assert_eq!(r.status, 200, "{}", r.raw);

    // Sign-out clears both cookies.
    let r = c.write("POST", "/api/admin/logout", json!({})).await;
    let set = r.set_cookies();
    assert_eq!(set.len(), 2, "{set:?}");
    assert!(set.iter().all(|c| c.contains("Max-Age=0")), "{set:?}");
    assert!(
        set.iter()
            .any(|c| c == "csrf_token=; Path=/; Max-Age=0; Secure; SameSite=Lax"),
        "{set:?}"
    );
    assert!(c.jar.is_empty());
}

#[tokio::test]
async fn not_found_and_bad_bodies() {
    let gw = gateway(Opts::default()).await;
    let mut anon = gw.client();
    anon.get("/api/admin/nope")
        .await
        .assert_err(404, 40400, "not_found");
    anon.get("/api/admin/")
        .await
        .assert_err(404, 40400, "not_found");
    // A known path with another method is not found either, even without a session.
    anon.call("DELETE", "/api/admin/me", None, false)
        .await
        .assert_err(404, 40400, "not_found");
    anon.get("/api/admin/login")
        .await
        .assert_err(404, 40400, "not_found");

    let mut c = gw.owner().await;
    for body in [
        r#"{"name":"x","extra":1}"#,
        r#"{"name":"x"} x"#,
        "",
        "[]",
        r#"{"name":1}"#,
    ] {
        let req = Request::post("/api/admin/app-passwords")
            .header(CONTENT_TYPE, "application/json")
            .header("X-CSRF-Token", c.csrf())
            .body(Body::from(body))
            .unwrap();
        c.send(req).await.assert_err(400, 40000, "invalid_request");
    }
    c.write("POST", "/api/admin/app-passwords", json!({"name": " "}))
        .await
        .assert_err(400, 40004, "invalid_name");
    // Bodies over 64 KiB are a read error.
    let big = "x".repeat(70 << 10);
    c.write("POST", "/api/admin/app-passwords", json!({ "name": big }))
        .await
        .assert_err(400, 40000, "invalid_request");
    c.write("DELETE", "/api/admin/app-passwords/nope", json!({}))
        .await
        .assert_err(404, 40402, "app_password_not_found");
    let rows = gw.audits().await;
    assert!(
        rows.iter()
            .any(|a| a.path == "/api/admin/me" && a.method == "DELETE" && a.code == 40400)
    );
}

#[tokio::test]
async fn users_and_roles() {
    let gw = gateway(Opts::default()).await;
    let mut owner = gw.owner().await;
    let me = owner.get("/api/admin/me").await.data().clone();

    let admin =
        json!({"email": "admin@example.com", "name": "Ada", "password": OWNER_PW, "role": "admin"});
    let r = owner.write("POST", "/api/admin/users", admin).await;
    assert_eq!(r.status, 200, "{}", r.raw);
    let admin_id = r.data()["id"].as_str().unwrap().to_owned();
    let user = json!({"email": "user@example.com", "password": OWNER_PW});
    let r = owner.write("POST", "/api/admin/users", user).await;
    assert_eq!(r.data()["role"], "user", "{}", r.raw);
    assert_eq!(r.data()["name"], "user");
    assert_eq!(r.data()["lastLoginAt"], Value::Null);
    let user_id = r.data()["id"].as_str().unwrap().to_owned();

    let bad =
        |email: &str, pw: &str, role: &str| json!({"email": email, "password": pw, "role": role});
    for (body, status, code, msg) in [
        (
            bad("user@example.com", OWNER_PW, "user"),
            409,
            40900,
            "email_taken",
        ),
        (
            bad("not an email", OWNER_PW, "user"),
            400,
            40001,
            "invalid_email",
        ),
        (
            bad("x@example.com", "short", "user"),
            400,
            40002,
            "invalid_password",
        ),
        (
            bad("x@example.com", OWNER_PW, "owner"),
            400,
            40003,
            "invalid_role",
        ),
    ] {
        owner
            .write("POST", "/api/admin/users", body)
            .await
            .assert_err(status, code, msg);
    }

    let r = owner.get("/api/admin/users").await;
    assert_eq!(r.data().as_array().unwrap().len(), 3, "{}", r.raw);
    let r = owner.get(&format!("/api/admin/users/{admin_id}")).await;
    assert_eq!(r.data()["email"], "admin@example.com");
    owner
        .get("/api/admin/users/nope")
        .await
        .assert_err(404, 40401, "user_not_found");
    let me_path = format!("/api/admin/users/{}", me["id"].as_str().unwrap());
    owner
        .write("PATCH", &me_path, json!({"role": "user"}))
        .await
        .assert_err(403, 40302, "cannot_modify_self");
    let user_path = format!("/api/admin/users/{user_id}");
    let r = owner
        .write(
            "PATCH",
            &user_path,
            json!({"name": "Usher", "disabled": null}),
        )
        .await;
    assert_eq!(r.data()["name"], "Usher", "{}", r.raw);

    // A plain user cannot manage users, settings or the system.
    let mut user = gw.client();
    let r = user.login("User@Example.com", OWNER_PW).await;
    assert_eq!(r.status, 200, "{}", r.raw);
    assert_eq!(r.set_cookies().len(), 2);
    for path in [
        "/api/admin/users",
        "/api/admin/settings",
        "/api/admin/audit-logs",
        "/api/admin/system",
        "/api/admin/system/tasks",
        "/api/admin/oauth-apps",
    ] {
        user.get(path).await.assert_err(403, 40301, "forbidden");
    }
    user.write("POST", "/api/admin/system/tasks/demo/run", json!({}))
        .await
        .assert_err(403, 40301, "forbidden");

    // Disabling signs the user out at once.
    owner
        .write("PATCH", &user_path, json!({"disabled": true}))
        .await;
    user.get("/api/admin/me")
        .await
        .assert_err(401, 40100, "unauthenticated");
    gw.client()
        .login("user@example.com", OWNER_PW)
        .await
        .assert_err(401, 40102, "account_disabled");
    gw.client()
        .login("bad", OWNER_PW)
        .await
        .assert_err(400, 40000, "invalid_request");

    let r = owner.write("DELETE", &user_path, json!({})).await;
    assert_eq!(r.status, 200, "{}", r.raw);
    let r = owner.get("/api/admin/users").await;
    assert_eq!(r.data().as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn change_password_signs_out_other_sessions() {
    let gw = gateway(Opts::default()).await;
    let mut a = gw.owner().await;
    let mut b = gw.client();
    assert_eq!(b.login("owner@example.com", OWNER_PW).await.status, 200);

    let body = |cur: &str, new: &str| json!({"currentPassword": cur, "newPassword": new});
    a.write(
        "PUT",
        "/api/admin/me/password",
        body("wrong one!", "another long one"),
    )
    .await
    .assert_err(400, 40007, "wrong_password");
    a.write("PUT", "/api/admin/me/password", body(OWNER_PW, "short"))
        .await
        .assert_err(400, 40002, "invalid_password");
    let r = a
        .write(
            "PUT",
            "/api/admin/me/password",
            body(OWNER_PW, "another long one"),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.raw);
    assert_eq!(a.get("/api/admin/me").await.status, 200);
    assert_eq!(b.get("/api/admin/me").await.status, 401);
    let r = gw
        .client()
        .login("owner@example.com", "another long one")
        .await;
    assert_eq!(r.status, 200);
    let rows = gw.audits().await;
    assert!(rows.iter().all(|a| {
        !a.params
            .clone()
            .unwrap_or_default()
            .contains("another long one")
    }));
}

#[tokio::test]
async fn settings_and_registration() {
    let gw = gateway(Opts::default()).await;
    let mut owner = gw.owner().await;
    let r = owner.get("/api/admin/settings").await;
    let reg = r
        .data()
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["key"] == "site.registration_open")
        .unwrap()
        .clone();
    assert_eq!(
        (&reg["value"], &reg["default"]),
        (&json!(false), &json!(false))
    );

    let new_user = json!({"email": "new@example.com", "password": OWNER_PW});
    gw.client()
        .call("POST", "/api/admin/register", Some(new_user.clone()), false)
        .await
        .assert_err(403, 40303, "registration_closed");

    owner
        .write("PATCH", "/api/admin/settings", json!({"nope": true}))
        .await
        .assert_err(400, 40005, "unknown_setting");
    owner
        .write(
            "PATCH",
            "/api/admin/settings",
            json!({"site.registration_open": "yes"}),
        )
        .await
        .assert_err(400, 40006, "invalid_setting");
    let r = owner
        .write(
            "PATCH",
            "/api/admin/settings",
            json!({"site.registration_open": true}),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.raw);
    let reg = r
        .data()
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["key"] == "site.registration_open")
        .unwrap()
        .clone();
    assert_eq!(reg["value"], true, "{}", r.raw);
    // null changes nothing.
    let r = owner
        .write("PATCH", "/api/admin/settings", Value::Null)
        .await;
    assert_eq!(r.status, 200, "{}", r.raw);

    let mut anon = gw.client();
    assert_eq!(
        anon.get("/api/admin/setup").await.data()["registrationOpen"],
        true
    );
    let r = anon
        .call("POST", "/api/admin/register", Some(new_user.clone()), false)
        .await;
    assert_eq!(r.status, 200, "{}", r.raw);
    assert_eq!(r.data()["role"], "user");
    assert_eq!(
        anon.get("/api/admin/me").await.data()["email"],
        "new@example.com"
    );
    gw.client()
        .call("POST", "/api/admin/register", Some(new_user), false)
        .await
        .assert_err(409, 40900, "email_taken");
    let rows = gw.audits().await;
    let reg = rows
        .iter()
        .find(|a| a.path == "/api/admin/register" && a.code == 200)
        .unwrap();
    assert_eq!(reg.actor_email.as_deref(), Some("new@example.com"));
}

#[tokio::test]
async fn system_tasks_and_audit_log() {
    let gw = gateway(Opts::default()).await;
    let mut owner = gw.owner().await;

    let r = owner.get("/api/admin/system").await;
    assert_eq!(r.data()["version"], "test", "{}", r.raw);
    assert_eq!(r.data()["masterKey"]["backupConfirmedAt"], Value::Null);
    let r = owner
        .write("POST", "/api/admin/system/master-key-backup", json!({}))
        .await;
    let at = r.data()["backupConfirmedAt"].as_str().unwrap().to_owned();
    assert!(at.ends_with('Z'), "{}", r.raw);
    let r = owner.get("/api/admin/system").await;
    assert_eq!(r.data()["masterKey"]["backupConfirmedAt"], at.as_str());

    let r = owner.get("/api/admin/system/tasks").await;
    assert_eq!(r.data()[0]["name"], "demo", "{}", r.raw);
    assert_eq!(r.data()[0]["intervalSeconds"], 3600);
    // An empty body needs no content type.
    let r = owner
        .call("POST", "/api/admin/system/tasks/demo/run", None, true)
        .await;
    assert_eq!(r.status, 200, "{}", r.raw);
    assert_eq!(r.data()["result"], "did it");
    assert_eq!(r.data()["manual"], true);
    owner
        .write("POST", "/api/admin/system/tasks/nope/run", json!({}))
        .await
        .assert_err(404, 40403, "task_not_found");
    let r = owner.get("/api/admin/system/tasks").await;
    assert_eq!(r.data()[0]["lastRun"]["result"], "did it");

    // Audit log: newest first, paged by cursor.
    assert_eq!(gw.audits().await.len(), 4);
    let r = owner.get("/api/admin/audit-logs?limit=3").await;
    let items = r.data()["items"].as_array().unwrap();
    assert_eq!(items.len(), 3, "{}", r.raw);
    assert_eq!(items[0]["path"], "/api/admin/system/tasks/nope/run");
    assert_eq!(items[0]["method"], "POST");
    assert_eq!(items[0]["code"], 40403);
    assert_eq!(items[0]["status"], 404);
    assert_eq!(items[0]["msg"], "task_not_found");
    assert_eq!(items[0]["params"], json!({}));
    assert_eq!(items[0]["actorEmail"], "owner@example.com");
    assert_eq!(items[0]["ip"], "192.0.2.10");
    assert!(!items[0]["traceId"].as_str().unwrap().is_empty());
    let next = r.data()["nextCursor"].as_str().unwrap().to_owned();
    let r = owner
        .get(&format!("/api/admin/audit-logs?limit=3&cursor={next}"))
        .await;
    let items = r.data()["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{}", r.raw);
    assert_eq!(items[0]["path"], "/api/admin/setup");
    assert_eq!(items[0]["params"]["password"], "***");
    assert_eq!(r.data()["nextCursor"], "");
    for q in ["limit=0", "limit=201", "limit=x"] {
        owner
            .get(&format!("/api/admin/audit-logs?{q}"))
            .await
            .assert_err(400, 40000, "invalid_request");
    }
    owner
        .get("/api/admin/audit-logs?cursor=short")
        .await
        .assert_err(400, 40008, "invalid_cursor");
}

#[tokio::test]
async fn oauth_apps_start_and_callback() {
    let gw = gateway(Opts::default()).await;
    let mut owner = gw.owner().await;

    let r = owner.get("/api/admin/oauth-apps").await;
    let google = r
        .data()
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["provider"] == "google")
        .unwrap()
        .clone();
    assert_eq!(google["configured"], false, "{}", r.raw);
    assert_eq!(
        google["redirectUri"],
        "https://gw.example.com/oauth/google/callback"
    );

    let cases = [
        (
            "/api/admin/oauth-apps/google",
            json!({"clientId": "cid.apps.example.com", "clientSecret": "s", "secretExpiresAt": "2027-13-01"}),
            400,
            40040,
            "invalid_secret_expiry",
        ),
        (
            "/api/admin/oauth-apps/microsoft",
            json!({"clientId": "00000000-0000-0000-0000-000000000000", "clientSecret": "s", "tenant": "a/b"}),
            400,
            40000,
            "invalid_request",
        ),
        (
            "/api/admin/oauth-apps/nope",
            json!({"clientId": "x", "clientSecret": "s"}),
            404,
            40432,
            "oauth_provider_not_found",
        ),
        (
            "/api/admin/oauth-apps/google",
            json!({"clientId": "cid.apps.example.com"}),
            400,
            40038,
            "missing_client_secret",
        ),
    ];
    for (path, body, status, code, msg) in cases {
        owner
            .write("PUT", path, body)
            .await
            .assert_err(status, code, msg);
    }
    let start = "/api/admin/upstreams/oauth/google/start";
    owner
        .write("POST", start, json!({}))
        .await
        .assert_err(409, 40934, "oauth_app_not_configured");
    let app = json!({"clientId": "cid.apps.example.com", "clientSecret": "google-secret", "secretExpiresAt": "2027-01-31"});
    let r = owner
        .write("PUT", "/api/admin/oauth-apps/google", app)
        .await;
    assert_eq!(r.status, 200, "{}", r.raw);
    assert_eq!(r.data()["hasSecret"], true);
    assert_eq!(r.data()["secretExpiresAt"], "2027-01-31T00:00:00Z");
    let rows = gw.audits().await;
    let last = rows.last().unwrap();
    assert!(
        !last.params.clone().unwrap().contains("google-secret"),
        "{last:?}"
    );

    // Start: the provider's page, with the login hint.
    owner
        .write("POST", start, json!({"email": "nope"}))
        .await
        .assert_err(400, 40001, "invalid_email");
    owner
        .write(
            "POST",
            start,
            json!({"proxy": {"mode": "custom", "url": ""}}),
        )
        .await
        .assert_err(400, 40033, "invalid_proxy");
    let r = owner.call("POST", start, None, true).await;
    let url = r.data()["url"].as_str().unwrap_or_default();
    assert!(url.starts_with("https://accounts.google.com/"), "{}", r.raw);
    let r = owner
        .write(
            "POST",
            start,
            json!({"email": "user@example.com", "name": "Work"}),
        )
        .await;
    let url = r.data()["url"].as_str().unwrap().to_owned();
    assert!(url.contains("login_hint=user%40example.com"), "{url}");

    // The callback with a state this session never started.
    let r = owner
        .get("/oauth/google/callback?state=forged&code=c")
        .await;
    assert_eq!(r.status, 302);
    assert_eq!(
        r.headers[LOCATION],
        "/admin/mailboxes/?code=40039&oauthError=invalid_oauth_state"
    );
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(r.headers[CONTENT_TYPE], "text/html; charset=utf-8");
    assert_eq!(
        r.raw,
        "<a href=\"/admin/mailboxes/?code=40039&amp;oauthError=invalid_oauth_state\">Found</a>.\n\n"
    );
    let rows = gw.audits().await;
    let cb = rows.last().unwrap();
    assert_eq!(cb.path, "/oauth/google/callback");
    assert_eq!(
        (cb.method.as_str(), cb.status, cb.code),
        ("GET", 302, 40039)
    );
    assert_eq!(cb.msg.as_deref(), Some("invalid_oauth_state"));
    assert_eq!(cb.actor_email.as_deref(), Some("owner@example.com"));

    // The provider says the user declined.
    let state = url::Url::parse(&url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let r = owner
        .get(&format!(
            "/oauth/google/callback?state={state}&error=access_denied"
        ))
        .await;
    assert_eq!(
        r.headers[LOCATION],
        "/admin/mailboxes/?code=40330&oauthError=oauth_denied"
    );

    // A tenant admin's consent needs no session and stores nothing.
    let n = gw.audits().await.len();
    let consent = |q: &str| {
        format!(
            "/oauth/microsoft/callback?state={}&{q}",
            oauth::ADMIN_CONSENT_STATE
        )
    };
    let r = gw.client().get(&consent("admin_consent=True")).await;
    assert_eq!(
        r.headers[LOCATION],
        "/admin/mailboxes/?adminConsent=granted"
    );
    let r = gw.client().get(&consent("error=access_denied")).await;
    assert_eq!(
        r.headers[LOCATION],
        "/admin/mailboxes/?code=40330&oauthError=oauth_denied"
    );
    assert_eq!(gw.audits().await.len(), n);
    gw.client()
        .call("POST", "/oauth/google/callback", None, false)
        .await
        .assert_err(404, 40400, "not_found");

    // Re-authorisation: OAuth upstreams only, and only those the actor manages.
    insert_upstream(&gw.db, "aimapfixture00000000", "imap", 1).await;
    insert_upstream(&gw.db, "agmailfixture0000000", "gmail", 1).await;
    owner
        .write("POST", "/api/admin/upstreams/nope/reauth", json!({}))
        .await
        .assert_err(404, 40430, "upstream_not_found");
    owner
        .write(
            "POST",
            "/api/admin/upstreams/aimapfixture00000000/reauth",
            json!({}),
        )
        .await
        .assert_err(409, 40930, "upstream_kind_managed");
    let r = owner
        .write(
            "POST",
            "/api/admin/upstreams/agmailfixture0000000/reauth",
            json!({}),
        )
        .await;
    let url = r.data()["url"].as_str().unwrap_or_default();
    assert!(
        url.contains("login_hint=mailbox%40example.com"),
        "{}",
        r.raw
    );

    let r = owner
        .write("DELETE", "/api/admin/oauth-apps/google", json!({}))
        .await;
    assert_eq!(r.status, 200, "{}", r.raw);
}

#[tokio::test]
async fn identities() {
    let gw = gateway(Opts::default()).await;
    let mut owner = gw.owner().await;
    insert_upstream(&gw.db, "aimapfixture00000000", "imap", 1).await;
    let base = "/api/admin/upstreams/aimapfixture00000000";

    let r = owner.get(&format!("{base}/identities")).await;
    let list = r.data().as_array().unwrap();
    assert_eq!(list.len(), 1, "{}", r.raw);
    assert_eq!(list[0]["source"], "primary");
    assert_eq!(list[0]["email"], "mailbox@example.com");
    assert_eq!(list[0]["replyTo"], json!([]));
    assert_eq!(list[0]["mayDelete"], false);
    assert!(list[0]["updatedAt"].is_string());
    let primary = list[0]["id"].as_str().unwrap().to_owned();

    owner
        .write(
            "POST",
            &format!("{base}/identities"),
            json!({"email": "not an address"}),
        )
        .await
        .assert_err(400, 40037, "invalid_identity");
    let alias = json!({"email": "*@example.org", "name": "Team", "replyTo": [{"name": null, "email": "team@example.org"}]});
    let r = owner
        .write("POST", &format!("{base}/identities"), alias)
        .await;
    assert_eq!(r.status, 200, "{}", r.raw);
    assert_eq!(r.data()["source"], "alias");
    assert_eq!(r.data()["mayDelete"], true);
    assert_eq!(r.data()["replyTo"][0]["email"], "team@example.org");
    let alias = r.data()["id"].as_str().unwrap().to_owned();
    let r = owner
        .write(
            "PATCH",
            &format!("{base}/identities/{alias}"),
            json!({"textSignature": "-- \nTeam"}),
        )
        .await;
    assert_eq!(r.data()["textSignature"], "-- \nTeam", "{}", r.raw);
    owner
        .write("DELETE", &format!("{base}/identities/{primary}"), json!({}))
        .await
        .assert_err(409, 40931, "identity_managed");
    owner
        .write("DELETE", &format!("{base}/identities/nope"), json!({}))
        .await
        .assert_err(404, 40431, "identity_not_found");
    let r = owner
        .write("DELETE", &format!("{base}/identities/{alias}"), json!({}))
        .await;
    assert_eq!(r.status, 200, "{}", r.raw);
    owner
        .write("POST", &format!("{base}/send-test"), json!({}))
        .await
        .assert_err(409, 40932, "upstream_not_running");

    // Another user's upstream does not exist for a plain user.
    let user = json!({"email": "user@example.com", "password": OWNER_PW});
    owner.write("POST", "/api/admin/users", user).await;
    let mut user = gw.client();
    user.login("user@example.com", OWNER_PW).await;
    user.get(&format!("{base}/identities"))
        .await
        .assert_err(404, 40430, "upstream_not_found");
}

fn fixed(t: DateTime<Utc>) -> Clock {
    Arc::new(move || t)
}

/// A data directory written by the Go gateway: its session cookie still works and its
/// owner signs in through the API.
#[tokio::test]
async fn go_fixture_sign_in() {
    const FIXTURE: &str = "tests/testdata/go_accounts.sqlite";
    const SESSION: &str = "2nJE1F6vF8pLB6yh79k7JBobjiN5xWTVKCc7FlhJlMM";
    const APP_PASSWORD_ID: &str = "01a275a8-7ecb-72eb-ade3-dc26d11e2ea9";
    const OWNER: &str = "01a275a8-7df5-7f22-9273-03f0fd00c7af";
    let probe = gateway(Opts {
        fixture: Some(FIXTURE),
        ..Default::default()
    })
    .await;
    let session: AdminSession = sqlx::query_as("SELECT * FROM admin_sessions LIMIT 1")
        .fetch_one(&probe.db)
        .await
        .unwrap();
    let gw = gateway(Opts {
        fixture: Some(FIXTURE),
        clock: Some(fixed(session.last_seen_at.0 + TimeDelta::hours(1))),
        ..Default::default()
    })
    .await;

    // The session cookie stored in the fixture.
    let mut old = gw.client();
    old.jar.insert("gw_session".into(), SESSION.into());
    let r = old.get("/api/admin/me").await;
    assert_eq!(r.data()["id"], OWNER, "{}", r.raw);
    assert!(r.set_cookies()[0].starts_with("csrf_token="));

    let mut c = gw.client();
    c.login("owner@example.com", "wrong password")
        .await
        .assert_err(401, 40101, "invalid_credentials");
    let r = c.login("Owner@Example.com", OWNER_PW).await;
    assert_eq!(r.status, 200, "{}", r.raw);
    assert_eq!(r.data()["id"], OWNER);
    assert_eq!(r.data()["role"], "owner");
    let r = c.get("/api/admin/app-passwords").await;
    let list = r.data().as_array().unwrap();
    assert_eq!(list.len(), 1, "{}", r.raw);
    assert_eq!(list[0]["id"], APP_PASSWORD_ID);
    assert!(list[0]["lastUsedAt"].is_string());
    assert!(list[0]["prefix"].as_str().unwrap().starts_with("czl_"));
    let r = c.get("/api/admin/oauth-apps").await;
    let google = r
        .data()
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["provider"] == "google")
        .unwrap()
        .clone();
    assert_eq!(google["clientId"], "cid.apps.example.com", "{}", r.raw);
    assert_eq!(google["hasSecret"], true);
    let path = format!("/api/admin/app-passwords/{APP_PASSWORD_ID}");
    let r = c.write("DELETE", &path, json!({})).await;
    assert_eq!(r.status, 200, "{}", r.raw);
}

/// End to end through the admin API: setup, an app password for czlmail,
/// and Basic stops accepting it once revoked.
#[tokio::test]
async fn end_to_end_setup_app_password_session() {
    let gw = gateway(Opts::default()).await;
    let token = gw.acc.issue_setup_token().await.unwrap();
    assert!(!token.is_empty());
    let mut adm = gw.client();
    let body = json!({"token": token, "email": "owner@example.com", "name": "Owner", "password": OWNER_PW});
    let r = adm
        .call("POST", "/api/admin/setup", Some(body), false)
        .await;
    assert_eq!(r.code(), 200, "{}", r.raw);
    let r = adm
        .write(
            "POST",
            "/api/admin/app-passwords",
            json!({"name": "Laptop"}),
        )
        .await;
    let id = r.data()["id"].as_str().unwrap().to_owned();
    let pw = r.data()["password"].as_str().unwrap().to_owned();
    let who = gw
        .basic
        .authenticate(&basic_req("owner@example.com", &pw))
        .await
        .unwrap();
    assert_eq!(who.credential_id, id);
    // The admin password is never accepted for JMAP.
    let admin_pw = gw
        .basic
        .authenticate(&basic_req("owner@example.com", OWNER_PW))
        .await;
    assert!(admin_pw.is_err());
    let path = format!("/api/admin/app-passwords/{id}");
    let r = adm.call("DELETE", &path, None, true).await;
    assert_eq!(r.code(), 200, "{}", r.raw);
    let revoked = gw
        .basic
        .authenticate(&basic_req("owner@example.com", &pw))
        .await;
    assert!(revoked.is_err());
}
