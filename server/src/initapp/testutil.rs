//! The fully assembled gateway on a random loopback port, and HTTP clients for its
//! admin API and JMAP endpoints.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::{App, Error, Options, install_crypto_provider, new_app_with};
use crate::config::{self, Config};
use crate::database;

pub(super) const VERSION: &str = "2026.12.0";
pub(super) const OWNER_EMAIL: &str = "owner@example.com";
pub(super) const OWNER_PW: &str = "correct horse battery";

/// A gateway serving on 127.0.0.1, as `serve` runs it.
pub(super) struct Gateway {
    pub(super) app: Arc<App>,
    pub(super) base: String,
    db: SqlitePool,
    stop: CancellationToken,
    server: JoinHandle<Result<(), Error>>,
    _dir: tempfile::TempDir,
}

pub(super) fn test_config(base_url: &str, data_dir: &str) -> Config {
    let key = STANDARD.encode([7u8; config::MASTER_KEY_SIZE]);
    let (base_url, data_dir) = (base_url.to_owned(), data_dir.to_owned());
    Config::load_from(move |k| match k {
        config::ENV_MASTER_KEY => Some(key.clone()),
        config::ENV_BASE_URL => Some(base_url.clone()),
        config::ENV_DATA_DIR => Some(data_dir.clone()),
        config::ENV_WEB_DIR => Some(String::new()),
        _ => None,
    })
    .unwrap()
}

impl Gateway {
    pub(super) async fn start() -> Self {
        Self::start_with(Options::default()).await
    }

    pub(super) async fn start_with(opts: Options) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = database::open(dir.path()).await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let cfg = test_config(&base, dir.path().to_str().unwrap());
        let app = Arc::new(new_app_with(&cfg, db.clone(), VERSION, opts).await.unwrap());
        let stop = CancellationToken::new();
        let (a, s) = (Arc::clone(&app), stop.clone());
        let server = tokio::spawn(async move { a.serve(listener, s).await });
        Self {
            app,
            base,
            db,
            stop,
            server,
            _dir: dir,
        }
    }

    /// Stops serving (streams end first), then the app, then the database.
    pub(super) async fn close(self) {
        self.stop.cancel();
        self.server.await.unwrap().unwrap();
        self.app.close().await;
        self.db.close().await;
    }

    /// A signed-out admin API client.
    pub(super) fn admin(&self) -> AdminClient {
        AdminClient {
            base: self.base.clone(),
            http: http_client(),
            jar: BTreeMap::new(),
        }
    }

    /// The owner, created through the setup API and signed in.
    pub(super) async fn owner(&self) -> (AdminClient, Value) {
        let token = self.app.auth.accounts.issue_setup_token().await.unwrap();
        assert!(!token.is_empty());
        let mut adm = self.admin();
        let me = adm
            .call(
                "POST",
                "/api/admin/setup",
                Some(json!({"token": token, "email": OWNER_EMAIL, "name": "Owner", "password": OWNER_PW})),
            )
            .await;
        (adm, me)
    }
}

pub(super) fn http_client() -> reqwest::Client {
    install_crypto_provider();
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// A browser on the admin API: keeps cookies and sends the CSRF token.
pub(super) struct AdminClient {
    base: String,
    http: reqwest::Client,
    jar: BTreeMap<String, String>,
}

impl AdminClient {
    async fn send(&mut self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let mut req = self.http.request(method, format!("{}{path}", self.base));
        if let Some(b) = body {
            req = req
                .header("Content-Type", "application/json")
                .body(b.to_string());
        }
        if let Some(csrf) = self.jar.get("csrf_token") {
            req = req.header("X-CSRF-Token", csrf);
        }
        if !self.jar.is_empty() {
            let c: Vec<String> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
            req = req.header("Cookie", c.join("; "));
        }
        let res = req.send().await.unwrap();
        let status = res.status().as_u16();
        for sc in res.headers().get_all("set-cookie") {
            let sc = sc.to_str().unwrap();
            let (pair, attrs) = sc.split_once(';').unwrap_or((sc, ""));
            let (k, v) = pair.split_once('=').unwrap();
            if attrs.contains("Max-Age=0") {
                self.jar.remove(k);
            } else {
                self.jar.insert(k.to_owned(), v.to_owned());
            }
        }
        let raw = res.text().await.unwrap();
        (
            status,
            serde_json::from_str(&raw).unwrap_or(Value::String(raw)),
        )
    }

    /// The `data` of a successful call; anything else fails the test.
    pub(super) async fn call(&mut self, method: &str, path: &str, body: Option<Value>) -> Value {
        let (status, v) = self.send(method, path, body).await;
        assert!(
            status == 200 && v["code"] == 200,
            "{method} {path}: {status} {v}"
        );
        v["data"].clone()
    }

    /// Only the HTTP status (no body).
    pub(super) async fn status(&mut self, method: &str, path: &str) -> u16 {
        self.send(method, path, None).await.0
    }
}

/// A JMAP client signing in with Basic.
pub(super) struct JmapClient {
    pub(super) base: String,
    pub(super) user: String,
    pub(super) password: String,
    pub(super) http: reqwest::Client,
}

impl JmapClient {
    pub(super) fn new(base: &str, user: &str, password: &str) -> Self {
        Self {
            base: base.to_owned(),
            user: user.to_owned(),
            password: password.to_owned(),
            http: http_client(),
        }
    }

    pub(super) fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.http
            .get(format!("{}{path}", self.base))
            .basic_auth(&self.user, Some(&self.password))
    }

    /// One method call with `using` core; returns its arguments.
    pub(super) async fn call(&self, method: &str, args: Value) -> Value {
        let body = json!({
            "using": ["urn:ietf:params:jmap:core"],
            "methodCalls": [[method, args, "c0"]],
        });
        let res = self
            .http
            .post(format!("{}/jmap/api", self.base))
            .basic_auth(&self.user, Some(&self.password))
            .header("Content-Type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let status = res.status().as_u16();
        let raw = res.text().await.unwrap();
        let v: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
        let resps = v["methodResponses"].as_array();
        assert!(
            status == 200 && resps.is_some_and(|r| r.len() == 1),
            "{method}: {status} {raw}"
        );
        v["methodResponses"][0][1].clone()
    }
}

/// Reads an EventSource response to its end on another task; the receiver fires
/// when the stream ended.
pub(super) fn watch_end(mut res: reqwest::Response) -> tokio::sync::oneshot::Receiver<()> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        while let Ok(Some(_)) = res.chunk().await {}
        let _ = tx.send(());
    });
    rx
}
