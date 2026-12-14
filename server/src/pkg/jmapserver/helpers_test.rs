#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use base64::Engine;
use chrono::{TimeZone, Utc};
use http::{Request, header};
use http_body_util::BodyExt;
use serde_json::Value;
use serde_json::value::RawValue;
use tower::ServiceExt;

use super::*;

pub(super) const TEST_CAP: &str = "urn:test";
pub(super) const BASE: &str = "http://gw.example.com";

/// Accepts name:pw<name> and returns "usr_<name>".
pub(super) struct BasicAuth;

pub(super) fn basic_user(parts: &http::request::Parts) -> Option<(String, String)> {
    let v = parts.headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let b = v.strip_prefix("Basic ")?;
    let raw = base64::engine::general_purpose::STANDARD.decode(b).ok()?;
    let s = String::from_utf8(raw).ok()?;
    let (u, p) = s.split_once(':')?;
    Some((u.to_string(), p.to_string()))
}

impl Authenticator for BasicAuth {
    fn authenticate<'a>(
        &'a self,
        req: &'a http::request::Parts,
    ) -> BoxFuture<'a, Result<Authenticated, AuthError>> {
        Box::pin(async move {
            match basic_user(req) {
                Some((u, p)) if p == format!("pw{u}") => Ok(Authenticated {
                    user_id: format!("usr_{u}"),
                    credential_id: String::new(),
                }),
                _ => Err(AuthError::Unauthenticated),
            }
        })
    }
}

/// A mutable AccountSource.
#[derive(Default)]
pub(super) struct Accounts {
    users: Mutex<HashMap<String, UserSession>>,
}

impl AccountSource for Accounts {
    fn user_session<'a>(
        &'a self,
        user_id: &'a str,
    ) -> BoxFuture<'a, Result<UserSession, BoxError>> {
        Box::pin(async move {
            let users = self.users.lock().unwrap();
            Ok(users.get(user_id).cloned().unwrap_or_else(|| UserSession {
                username: user_id.to_string(),
                ..UserSession::default()
            }))
        })
    }
}

impl Accounts {
    pub(super) fn set(&self, user_id: &str, us: UserSession) {
        self.users.lock().unwrap().insert(user_id.to_string(), us);
    }
}

pub(super) fn raw(v: &impl serde::Serialize) -> Box<RawValue> {
    serde_json::value::to_raw_value(v).unwrap()
}

pub(super) fn upstream(status: &str) -> BTreeMap<String, Box<RawValue>> {
    let mut m = BTreeMap::new();
    m.insert(
        UPSTREAM_CAPABILITY.to_string(),
        raw(&UpstreamInfo {
            kind: "imap".to_string(),
            status: status.to_string(),
            status_since: Utc.with_ymd_and_hms(2026, 11, 26, 8, 0, 0).unwrap(),
            code: None,
            reauth_url: None,
            initial_sync: None,
        }),
    );
    m.insert(TEST_CAP.to_string(), raw(&serde_json::json!({})));
    m
}

pub(super) fn alice_session(status: &str) -> UserSession {
    let mut accounts = BTreeMap::new();
    accounts.insert(
        "a1".to_string(),
        Account {
            name: "alice@example.com".to_string(),
            is_personal: true,
            is_read_only: false,
            account_capabilities: upstream(status),
        },
    );
    accounts.insert(
        "a2".to_string(),
        Account {
            name: "alice@gmail.com".to_string(),
            is_personal: true,
            is_read_only: false,
            account_capabilities: upstream(UPSTREAM_OK),
        },
    );
    UserSession {
        username: "alice@example.com".to_string(),
        accounts,
        primary_accounts: [(TEST_CAP.to_string(), "a1".to_string())].into(),
        state: String::new(),
    }
}

pub(super) struct Env {
    pub(super) srv: Arc<Server>,
    pub(super) router: Router,
    pub(super) accounts: Arc<Accounts>,
    pub(super) data_dir: tempfile::TempDir,
}

/// A Server mounted the way the gateway router mounts it, with user alice (two
/// accounts) and user bob (none). Tests register their own methods.
pub(super) fn new_env(debounce: Duration) -> Env {
    let accounts = Arc::new(Accounts::default());
    accounts.set("usr_alice", alice_session(UPSTREAM_OK));
    let data_dir = tempfile::tempdir().unwrap();
    let srv = Server::new(Options {
        base_url: BASE.to_string(),
        data_dir: data_dir.path().to_path_buf(),
        auth: Arc::new(BasicAuth),
        accounts: Arc::clone(&accounts) as Arc<dyn AccountSource>,
        trace_id: None,
        push_debounce: debounce,
    })
    .unwrap();
    srv.register_capability(TEST_CAP, &serde_json::json!({}))
        .unwrap();
    let router = srv.router();
    Env {
        srv,
        router,
        accounts,
        data_dir,
    }
}

pub(super) fn basic(user: &str, pw: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pw}"))
    )
}

pub(super) struct Resp {
    pub(super) status: u16,
    pub(super) headers: http::HeaderMap,
    pub(super) body: Vec<u8>,
}

impl Resp {
    pub(super) fn ctype(&self) -> &str {
        self.header("content-type")
    }

    pub(super) fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }

    pub(super) fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

impl Env {
    pub(super) async fn send(&self, req: Request<Body>) -> Resp {
        send(&self.router, req).await
    }

    /// Sends a raw JMAP request as alice.
    pub(super) async fn post(&self, body: impl Into<String>) -> Resp {
        let req = Request::post("/jmap/api")
            .header(header::AUTHORIZATION, basic("alice", "pwalice"))
            .body(Body::from(body.into()))
            .unwrap();
        self.send(req).await
    }

    pub(super) async fn get(&self, path: &str, user: &str) -> Resp {
        let mut b = Request::get(path);
        if !user.is_empty() {
            b = b.header(header::AUTHORIZATION, basic(user, &format!("pw{user}")));
        }
        self.send(b.body(Body::empty()).unwrap()).await
    }

    pub(super) async fn upload(&self, account: &str, data: impl Into<Body>) -> Value {
        let req = Request::post(format!("/jmap/upload/{account}/"))
            .header(header::AUTHORIZATION, basic("alice", "pwalice"))
            .body(data.into())
            .unwrap();
        let r = self.send(req).await;
        assert_eq!(r.status, 200, "upload: {}", r.text());
        serde_json::from_slice(&r.body).unwrap()
    }
}

pub(super) async fn send(router: &Router, req: Request<Body>) -> Resp {
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    Resp {
        status,
        headers,
        body,
    }
}

pub(super) struct Inv {
    pub(super) name: String,
    pub(super) args: Value,
    pub(super) call_id: String,
}

/// Decodes methodResponses as [name, args, callId] triples.
pub(super) fn responses(body: &[u8]) -> Vec<Inv> {
    let v: Value = serde_json::from_slice(body)
        .unwrap_or_else(|e| panic!("decode {}: {e}", String::from_utf8_lossy(body)));
    v["methodResponses"]
        .as_array()
        .unwrap_or_else(|| panic!("no methodResponses: {v}"))
        .iter()
        .map(|inv| Inv {
            name: inv[0].as_str().unwrap_or("").to_string(),
            args: inv[1].clone(),
            call_id: inv[2].as_str().unwrap_or("").to_string(),
        })
        .collect()
}

pub(super) fn problem_of(body: &[u8]) -> Value {
    serde_json::from_slice(body)
        .unwrap_or_else(|e| panic!("decode problem {}: {e}", String::from_utf8_lossy(body)))
}

pub(super) async fn wait_for(mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "condition not met in time"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Collects the JSON log lines written while it is the thread's subscriber.
#[derive(Clone, Default)]
pub(super) struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuffer {
    /// Makes this buffer the thread's subscriber. The second dispatcher keeps
    /// tracing from deciding callsite interest by another thread's (empty)
    /// default, which it does while exactly one dispatcher exists.
    pub(super) fn capture(&self) -> (tracing::subscriber::DefaultGuard, tracing::Dispatch) {
        let me = self.clone();
        let sub = tracing_subscriber::fmt()
            .json()
            .flatten_event(true)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || me.clone())
            .finish();
        let other = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        (tracing::subscriber::set_default(sub), other)
    }

    /// Whether a log line has all the given fields.
    pub(super) fn logged(&self, want: &Value) -> bool {
        self.text().lines().any(|line| {
            let Ok(Value::Object(rec)) = serde_json::from_str::<Value>(line) else {
                return false;
            };
            want.as_object()
                .unwrap()
                .iter()
                .all(|(k, v)| rec.get(k) == Some(v))
        })
    }

    pub(super) fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}
