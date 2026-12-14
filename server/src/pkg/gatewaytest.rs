//! Runs the whole gateway in-process on a loopback port and hands tests a small
//! JMAP client over HTTP, speaking to the gateway as czlmail does. Test code only.
//!
//! A protocol test reads:
//!
//! ```ignore
//! let gw = gatewaytest::start().await;
//! let cred = gw.new_user().await;                                   // user + app password
//! let acct = gw.add_imap_upstream(&cred, &dovecot.new_user()).await;
//! let c = gw.client(&cred).await;                                  // authenticated JMAP client
//! ```
//!
//! The gateway is built with [`initapp::new_app_with`], as `serve` builds it, and users
//! go through the real admin API: owner setup token, user creation, app password.
//! Upstream registration goes through the admin API too (Gmail: the full OAuth flow,
//! see [`Gateway::use_fake_google`]).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod jmap;
mod oauth;
mod upstreams;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use jmap::{Changed, Client, Events, Invocation, USING_MAIL, USING_SUBMISSION};
pub use oauth::{TEST_CLIENT_ID, TEST_CLIENT_SECRET};
pub use upstreams::{InitialSync, Upstream, UpstreamStatus, imap_upstream_body, split_addr};

use crate::config::{self, Config};
use crate::database;
use crate::initapp::{self, App, Options};

/// Owner credentials of every test gateway (admin login, not JMAP).
pub const OWNER_EMAIL: &str = "owner@gatewaytest.invalid";
pub const OWNER_PASSWORD: &str = "correct horse battery staple";

/// Problem types the gateway uses.
pub const PROBLEM_NO_UPSTREAM: &str = "https://czl.net/jmap/gateway/no-upstream";

/// One running gateway with its own data directory. Call [`Gateway::close`] at the
/// end of the test; dropping it only stops serving.
pub struct Gateway {
    /// http://127.0.0.1:port, also the gateway's base URL.
    pub url: String,
    pub app: Arc<App>,
    pub data_dir: PathBuf,
    pub db: SqlitePool,

    /// Signed in on first use, see [`Gateway::owner`].
    owner: tokio::sync::Mutex<Option<Admin>>,
    /// By email, see [`Gateway::user_admin`].
    users: Mutex<HashMap<String, Admin>>,
    stop: CancellationToken,
    server: Option<JoinHandle<Result<(), initapp::Error>>>,
    dir: Option<tempfile::TempDir>,
}

/// Starts a gateway on a fresh data directory.
pub async fn start() -> Gateway {
    start_with(Options::default()).await
}

/// [`start`] with app options (shorter waits for sending tests).
pub async fn start_with(opts: Options) -> Gateway {
    initapp::logger::init_test();
    let dir = tempfile::tempdir().expect("gatewaytest: temp dir");
    let data_dir = dir.path().to_owned();
    let db = database::open(&data_dir)
        .await
        .expect("gatewaytest: open database");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("gatewaytest: listen");
    let url = format!("http://{}", listener.local_addr().unwrap());

    let mut key = [0u8; config::MASTER_KEY_SIZE];
    getrandom::fill(&mut key).expect("gatewaytest: random key");
    let key = STANDARD.encode(key);
    let (base, dd) = (url.clone(), data_dir.to_string_lossy().into_owned());
    let cfg = Config::load_from(move |k| match k {
        config::ENV_MASTER_KEY => Some(key.clone()),
        config::ENV_BASE_URL => Some(base.clone()),
        config::ENV_DATA_DIR => Some(dd.clone()),
        config::ENV_WEB_DIR => Some(String::new()),
        _ => None,
    })
    .expect("gatewaytest: config");
    let app = Arc::new(
        initapp::new_app_with(&cfg, db.clone(), "test", opts)
            .await
            .expect("gatewaytest: new app"),
    );
    let stop = CancellationToken::new();
    let (a, s) = (Arc::clone(&app), stop.clone());
    let server = tokio::spawn(async move { a.serve(listener, s).await });
    Gateway {
        url,
        app,
        data_dir,
        db,
        owner: tokio::sync::Mutex::new(None),
        users: Mutex::new(HashMap::new()),
        stop,
        server: Some(server),
        dir: Some(dir),
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// Credentials sign a JMAP client in: the gateway user and one of its app passwords.
#[derive(Clone, Debug, Default)]
pub struct Credentials {
    pub email: String,
    /// The admin password, for [`Gateway::login`].
    pub password: String,
    pub app_password: String,
}

/// An RFC 7807 problem document as the gateway returns it.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Problem {
    #[serde(rename = "type")]
    pub typ: String,
    pub status: i64,
    pub code: i64,
    pub detail: String,
}

impl Gateway {
    /// Stops serving (streams end first, requests in flight finish), then the app's
    /// background work, then the database; the data directory goes last.
    pub async fn close(mut self) {
        self.stop.cancel();
        if let Some(server) = self.server.take() {
            server
                .await
                .expect("gatewaytest: server task")
                .expect("gatewaytest: serve");
        }
        self.app.close().await;
        self.db.close().await;
        if let Some(dir) = self.dir.take() {
            // Windows may still hold a file a moment; a leftover temp dir is harmless.
            let _ = dir.close();
        }
    }

    /// The JMAP session endpoint czlmail would be given.
    pub fn session_url(&self) -> String {
        format!("{}/.well-known/jmap", self.url)
    }

    /// Creates a gateway user through the admin API and gives it an app password.
    /// The first call also sets up the owner from a setup token.
    pub async fn new_user(&self) -> Credentials {
        let owner = self.owner().await;
        let email = format!("u{}@gatewaytest.invalid", rand_hex(6));
        let password = format!("pw-{}", rand_hex(12));
        owner
            .must(
                "POST",
                "/api/admin/users",
                json!({"email": email, "name": "Test User", "password": password}),
            )
            .await;
        let user = self.login(&email, &password).await;
        let ap = user
            .must(
                "POST",
                "/api/admin/app-passwords",
                json!({"name": "gatewaytest"}),
            )
            .await;
        let app_password = ap["password"].as_str().unwrap_or_default().to_owned();
        Credentials {
            email,
            password,
            app_password,
        }
    }

    /// The owner's admin client, running owner setup on first use.
    pub async fn owner(&self) -> Admin {
        let mut owner = self.owner.lock().await;
        if let Some(a) = owner.as_ref() {
            return a.clone();
        }
        let token = self
            .app
            .auth
            .accounts
            .issue_setup_token()
            .await
            .unwrap_or_else(|e| panic!("gatewaytest: setup token: {e}"));
        let a = self.new_admin();
        a.must(
            "POST",
            "/api/admin/setup",
            json!({"token": token, "email": OWNER_EMAIL, "name": "Owner", "password": OWNER_PASSWORD}),
        )
        .await;
        *owner = Some(a.clone());
        a
    }

    /// Signs in to the admin API with an email and admin password.
    pub async fn login(&self, email: &str, password: &str) -> Admin {
        let a = self.new_admin();
        a.must(
            "POST",
            "/api/admin/login",
            json!({"email": email, "password": password}),
        )
        .await;
        a
    }

    /// An admin API client signed in as cred's user (cached).
    pub async fn user_admin(&self, cred: &Credentials) -> Admin {
        if let Some(a) = lock(&self.users).get(&cred.email) {
            return a.clone();
        }
        let a = self.login(&cred.email, &cred.password).await;
        lock(&self.users)
            .entry(cred.email.clone())
            .or_insert(a)
            .clone()
    }

    fn new_admin(&self) -> Admin {
        Admin {
            base: self.url.clone(),
            http: http_client(Some(Duration::from_secs(60)), false),
            jar: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// A JMAP client signed in as cred with the Session fetched; fails the test when
    /// the Session cannot be fetched.
    pub async fn client(&self, cred: &Credentials) -> Client {
        match Client::authenticate(&self.session_url(), &cred.email, &cred.app_password).await {
            Ok(c) => c,
            Err(e) => {
                let (st, p) = self.session_problem(cred).await;
                panic!("gatewaytest: JMAP session: {e} (HTTP {st}, {p:?})");
            }
        }
    }

    /// Fetches the Session with cred and returns the HTTP status and the problem
    /// document, if any (default Problem on 200).
    pub async fn session_problem(&self, cred: &Credentials) -> (u16, Problem) {
        let res = http_client(Some(Duration::from_secs(30)), true)
            .get(self.session_url())
            .basic_auth(&cred.email, Some(&cred.app_password))
            .send()
            .await
            .unwrap_or_else(|e| panic!("gatewaytest: GET session: {e}"));
        let status = res.status().as_u16();
        let raw = res.text().await.unwrap_or_default();
        let p = if status == 200 {
            Problem::default()
        } else {
            serde_json::from_str(&raw).unwrap_or_default()
        };
        (status, p)
    }

    /// The Session document as JSON from /jmap/session (Null unless HTTP 200).
    pub async fn session(&self, cred: &Credentials) -> Value {
        let res = http_client(Some(Duration::from_secs(30)), true)
            .get(format!("{}/jmap/session", self.url))
            .basic_auth(&cred.email, Some(&cred.app_password))
            .send()
            .await
            .unwrap_or_else(|e| panic!("gatewaytest: GET session: {e}"));
        if res.status() != 200 {
            return Value::Null;
        }
        serde_json::from_str(&res.text().await.unwrap()).expect("gatewaytest: session JSON")
    }

    /// Streams the user's StateChange events
    /// (/jmap/eventsource?types=*&closeafter=no&ping=0).
    pub async fn event_source(&self, cred: &Credentials) -> Events {
        Events::open(
            &format!("{}/jmap/eventsource?types=*&closeafter=no&ping=0", self.url),
            &cred.email,
            &cred.app_password,
        )
        .await
    }
}

/// A signed-in admin API client (cookie session + CSRF header). Clones share the
/// cookies.
#[derive(Clone)]
pub struct Admin {
    base: String,
    http: reqwest::Client,
    jar: Arc<Mutex<BTreeMap<String, String>>>,
}

impl Admin {
    /// Calls the admin API, fails the test unless it answers code 200, and returns
    /// its data. A Null body sends none.
    pub async fn must(&self, method: &str, path: &str, body: Value) -> Value {
        let (code, res) = self.call(method, path, body).await;
        assert!(code == 200, "gatewaytest: {method} {path}: {res}");
        res["data"].clone()
    }

    /// [`Admin::must`] that returns the response code and the whole response
    /// (`code`, `data`, `msg`) instead of failing on errors.
    pub async fn call(&self, method: &str, path: &str, body: Value) -> (i64, Value) {
        let mut req = self.http.request(
            reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
            format!("{}{path}", self.base),
        );
        if !body.is_null() {
            req = req
                .header("Content-Type", "application/json")
                .body(body.to_string());
        }
        if let Some(csrf) = lock(&self.jar).get("csrf_token") {
            req = req.header("X-CSRF-Token", csrf);
        }
        let res = self
            .send(req)
            .await
            .unwrap_or_else(|e| panic!("gatewaytest: {method} {path}: {e}"));
        let status = res.status().as_u16();
        let raw = res.text().await.unwrap_or_default();
        let v: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|_| panic!("gatewaytest: {method} {path}: {status} {raw}"));
        (v["code"].as_i64().unwrap_or_default(), v)
    }

    /// Sends req with the cookies and keeps the ones it sets.
    async fn send(&self, mut req: reqwest::RequestBuilder) -> reqwest::Result<reqwest::Response> {
        let cookies = {
            let jar = lock(&self.jar);
            jar.iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ")
        };
        if !cookies.is_empty() {
            req = req.header("Cookie", cookies);
        }
        let res = req.send().await?;
        let mut jar = lock(&self.jar);
        for sc in res.headers().get_all("set-cookie") {
            let Ok(sc) = sc.to_str() else { continue };
            let (pair, attrs) = sc.split_once(';').unwrap_or((sc, ""));
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            let attrs = attrs.to_ascii_lowercase();
            if v.is_empty() || attrs.contains("max-age=0") || attrs.contains("max-age=-") {
                jar.remove(k.trim());
            } else {
                jar.insert(k.trim().to_owned(), v.to_owned());
            }
        }
        Ok(res)
    }

    /// Opens u with the admin's cookies, follows redirects and returns the query of
    /// the first redirect to the gateway's /admin/ pages.
    pub async fn browse(&self, u: &str) -> HashMap<String, String> {
        let admin = format!("{}/admin/", self.base);
        let mut at = url::Url::parse(u).unwrap_or_else(|e| panic!("gatewaytest: {u}: {e}"));
        for _ in 0..10 {
            let res = self
                .send(self.http.get(at.as_str()))
                .await
                .unwrap_or_else(|e| panic!("gatewaytest: browse {u}: {e}"));
            let status = res.status();
            if !status.is_redirection() {
                panic!("gatewaytest: browse {u} ended at {at} (HTTP {status}), not the admin");
            }
            let loc = res
                .headers()
                .get("location")
                .and_then(|l| l.to_str().ok())
                .unwrap_or_default();
            at = at
                .join(loc)
                .unwrap_or_else(|e| panic!("gatewaytest: redirect {loc}: {e}"));
            if at.as_str().starts_with(&admin) {
                return query_of(&at);
            }
        }
        panic!("gatewaytest: browse {u}: too many redirects");
    }

    /// The admin's cookies as one Cookie header value.
    pub fn cookie_header(&self) -> String {
        lock(&self.jar)
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// GET u with the admin's cookies, without following redirects; keeps the
    /// cookies it sets.
    pub async fn get_no_redirect(&self, u: &str) -> reqwest::Response {
        self.send(self.http.get(u))
            .await
            .unwrap_or_else(|e| panic!("gatewaytest: GET {u}: {e}"))
    }
}

/// The query parameters of u (the first value of each).
pub fn query_of(u: &url::Url) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (k, v) in u.query_pairs() {
        out.entry(k.into_owned()).or_insert_with(|| v.into_owned());
    }
    out
}

/// An HTTP client; `timeout` None for streams. Following redirects keeps Basic
/// credentials on the same host, as Go's client does.
pub(crate) fn http_client(timeout: Option<Duration>, follow: bool) -> reqwest::Client {
    initapp::install_crypto_provider();
    let policy = if follow {
        reqwest::redirect::Policy::limited(10)
    } else {
        reqwest::redirect::Policy::none()
    };
    let mut b = reqwest::Client::builder()
        .redirect(policy)
        .connect_timeout(Duration::from_secs(10));
    if let Some(t) = timeout {
        b = b.timeout(t);
    }
    b.build().expect("gatewaytest: HTTP client")
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn rand_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("gatewaytest: random");
    hex::encode(b)
}
