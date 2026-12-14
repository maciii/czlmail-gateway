//! An in-process stand-in for an OAuth 2.0 provider (Google or Microsoft): an
//! authorization endpoint that approves at once, and a token endpoint for
//! authorization_code and refresh_token grants. Access tokens it issues are
//! what the fake Gmail IMAP server and Gmail API accept. Test code only
//! (feature `test-support`).
// A stand-in that cannot listen or draw random bytes fails the test at once.
#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::service::oauth::query_escape;

/// Paths served by [`Server`].
pub const AUTHORIZE_PATH: &str = "/authorize";
pub const TOKEN_PATH: &str = "/token";
pub const REVOKE_PATH: &str = "/revoke";

/// A token endpoint error answer. `aadsts` adds Microsoft's error_codes and the
/// "AADSTSnnnn: ..." description prefix, as login.microsoftonline.com sends
/// them; `status` defaults to 400.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Failure {
    pub status: u16,
    pub code: String,
    pub aadsts: i64,
}

/// The fields of a form-encoded request body, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Form(pub Vec<(String, String)>);

impl Form {
    fn parse(body: &[u8]) -> Form {
        Form(
            url::form_urlencoded::parse(body)
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect(),
        )
    }

    /// The first value of key, "" if none.
    pub fn get(&self, key: &str) -> &str {
        self.0
            .iter()
            .find(|(k, _)| k == key)
            .map_or("", |(_, v)| v.as_str())
    }
}

struct CodeGrant {
    user: String,
    redirect: String,
    /// S256 PKCE challenge, empty if none.
    challenge: String,
    scope: String,
}

struct AccessGrant {
    user: String,
    expires: DateTime<Utc>,
}

#[derive(Default)]
struct Inner {
    client_id: String,
    client_secret: String,
    expires_in: Option<Duration>,
    authorize_user: String,
    tenant_id: String,

    codes: HashMap<String, CodeGrant>,
    /// refresh token -> user
    refresh: HashMap<String, String>,
    access: HashMap<String, AccessGrant>,
    /// Answers for the next token requests, in order.
    fail: VecDeque<Failure>,
    fail_all: String,
    requests: Vec<Form>,
    revoked: Vec<String>,
}

impl Inner {
    fn expires_in(&self) -> Duration {
        self.expires_in
            .filter(|d| !d.is_zero())
            .unwrap_or(Duration::from_secs(3600))
    }

    fn issue(&mut self, user: &str) -> String {
        let tok = format!("at-{}", rand_hex(16));
        let expires = Utc::now() + TimeDelta::from_std(self.expires_in()).unwrap_or(TimeDelta::MAX);
        self.access.insert(
            tok.clone(),
            AccessGrant {
                user: user.to_string(),
                expires,
            },
        );
        tok
    }
}

struct Shared {
    url: String,
    inner: Mutex<Inner>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The fake provider, listening on a loopback port until dropped.
pub struct Server {
    shared: Arc<Shared>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.task.abort();
    }
}

impl Server {
    /// Starts the provider on 127.0.0.1 and an ephemeral port.
    pub async fn start() -> Server {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("oauthtest: listen");
        let addr = listener.local_addr().expect("oauthtest: local address");
        let shared = Arc::new(Shared {
            url: format!("http://{addr}"),
            inner: Mutex::new(Inner::default()),
        });
        let app = Router::new()
            .route(AUTHORIZE_PATH, get(authorize))
            .route(TOKEN_PATH, post(token))
            .route(REVOKE_PATH, post(revoke))
            .with_state(shared.clone());
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(stop.cancelled_owned())
                .await;
        });
        Server {
            shared,
            cancel,
            task,
        }
    }

    /// The base URL, http://127.0.0.1:port.
    pub fn url(&self) -> &str {
        &self.shared.url
    }

    /// The authorization endpoint.
    pub fn auth_url(&self) -> String {
        format!("{}{AUTHORIZE_PATH}", self.shared.url)
    }

    /// The token endpoint.
    pub fn token_url(&self) -> String {
        format!("{}{TOKEN_PATH}", self.shared.url)
    }

    /// The revocation endpoint (RFC 7009 / Google's form: token=...).
    pub fn revoke_url(&self) -> String {
        format!("{}{REVOKE_PATH}", self.shared.url)
    }

    /// When set, the client's credentials (form fields or HTTP Basic) must
    /// match; otherwise the token endpoint answers invalid_client.
    pub fn set_client(&self, id: &str, secret: &str) {
        let mut s = self.shared.lock();
        s.client_id = id.to_string();
        s.client_secret = secret.to_string();
    }

    /// The lifetime of issued access tokens. Default one hour.
    pub fn set_expires_in(&self, d: Duration) {
        self.shared.lock().expires_in = Some(d);
    }

    /// Who the authorization endpoint signs in. Default "user@example.test".
    pub fn set_authorize_user(&self, user: &str) {
        self.shared.lock().authorize_user = user.to_string();
    }

    /// The "tid" claim of issued id_tokens (Microsoft). Code grants whose
    /// authorization request asked for "openid" get an unsigned id_token with
    /// email and preferred_username set to the user.
    pub fn set_tenant_id(&self, tid: &str) {
        self.shared.lock().tenant_id = tid.to_string();
    }

    /// The tokens posted to the revocation endpoint so far.
    pub fn revoked(&self) -> Vec<String> {
        self.shared.lock().revoked.clone()
    }

    /// Registers a refresh token for user and returns it.
    pub fn add_refresh_token(&self, user: &str) -> String {
        let tok = format!("rt-{}", rand_hex(12));
        self.shared
            .lock()
            .refresh
            .insert(tok.clone(), user.to_string());
        tok
    }

    /// A valid access token for user without a token request.
    pub fn issue_access_token(&self, user: &str) -> String {
        self.shared.lock().issue(user)
    }

    /// Makes later refreshes with tok fail with invalid_grant, as when the user
    /// removes the app's access. Access tokens already issued keep working.
    pub fn revoke_refresh_token(&self, tok: &str) {
        self.shared.lock().refresh.remove(tok);
    }

    /// Makes every issued access token invalid, as after its lifetime.
    pub fn expire_access_tokens(&self) {
        self.shared.lock().access.clear();
    }

    /// Makes the next token request fail with err_code (e.g. "invalid_grant",
    /// "temporarily_unavailable"); call it repeatedly to queue several failures.
    pub fn fail_next(&self, err_code: &str) {
        self.fail_next_with(Failure {
            code: err_code.to_string(),
            ..Default::default()
        });
    }

    /// Queues one error answer for the next token request.
    pub fn fail_next_with(&self, f: Failure) {
        self.shared.lock().fail.push_back(f);
    }

    /// Makes every token request fail with err_code until called with "".
    pub fn fail_all(&self, err_code: &str) {
        self.shared.lock().fail_all = err_code.to_string();
    }

    /// Makes every refresh token of user fail with invalid_grant, as when the
    /// user removes the app's access or changes the password.
    pub fn revoke_user(&self, user: &str) {
        self.shared.lock().refresh.retain(|_, u| u != user);
    }

    /// The user an access token belongs to; None for an unknown or expired
    /// one. The fake IMAP server and Gmail API check tokens with it.
    pub fn validate(&self, access_token: &str) -> Option<String> {
        let s = self.shared.lock();
        let g = s.access.get(access_token)?;
        (Utc::now() <= g.expires).then(|| g.user.clone())
    }

    /// The form of every token request so far.
    pub fn requests(&self) -> Vec<Form> {
        self.shared.lock().requests.clone()
    }
}

/// Installs the ring crypto provider (once per process) and returns an HTTP
/// client for talking to stand-ins, with a timeout.
pub fn http_client() -> reqwest::Client {
    install_crypto_provider();
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("oauthtest: http client")
}

/// Makes ring the process-wide rustls provider, as the gateway does at start.
pub fn install_crypto_provider() {
    // ring is the gateway's only provider (no aws-lc for the cross-compiled
    // image); rustls marks its constructor deprecated for lacking post-quantum
    // key exchange.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn bad_request(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, format!("{msg}\n")).into_response()
}

async fn authorize(State(s): State<Arc<Shared>>, RawQuery(raw): RawQuery) -> Response {
    let q = Form::parse(raw.unwrap_or_default().as_bytes());
    let redirect = match url::Url::parse(q.get("redirect_uri")) {
        Ok(u) if q.get("response_type") == "code" => u,
        _ => return bad_request("bad authorization request"),
    };
    let mut g = CodeGrant {
        user: String::new(),
        redirect: q.get("redirect_uri").to_string(),
        challenge: String::new(),
        scope: q.get("scope").to_string(),
    };
    if !q.get("code_challenge").is_empty() {
        if q.get("code_challenge_method") != "S256" {
            return bad_request("only S256 PKCE");
        }
        g.challenge = q.get("code_challenge").to_string();
    }
    let code = format!("code-{}", rand_hex(12));
    {
        let mut inner = s.lock();
        g.user = if inner.authorize_user.is_empty() {
            "user@example.test".to_string()
        } else {
            inner.authorize_user.clone()
        };
        inner.codes.insert(code.clone(), g);
    }

    let mut back: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in redirect.query_pairs() {
        back.entry(k.into_owned()).or_default().push(v.into_owned());
    }
    back.insert("code".into(), vec![code]);
    if !q.get("state").is_empty() {
        back.insert("state".into(), vec![q.get("state").to_string()]);
    }
    let mut query = String::new();
    for (k, vs) in &back {
        for v in vs {
            if !query.is_empty() {
                query.push('&');
            }
            query.push_str(&query_escape(k));
            query.push('=');
            query.push_str(&query_escape(v));
        }
    }
    let mut location = redirect;
    location.set_query(Some(&query));
    (
        StatusCode::FOUND,
        [(header::LOCATION, location.to_string())],
    )
        .into_response()
}

fn is_form(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .and_then(|ct| ct.split(';').next())
        .is_some_and(|m| {
            m.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}

fn basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let h = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let prefix = h.get(..6)?;
    if !prefix.eq_ignore_ascii_case("basic ") {
        return None;
    }
    let raw = STANDARD.decode(h.get(6..)?).ok()?;
    let s = String::from_utf8(raw).ok()?;
    let (id, secret) = s.split_once(':')?;
    Some((id.to_string(), secret.to_string()))
}

async fn token(State(s): State<Arc<Shared>>, headers: HeaderMap, body: Bytes) -> Response {
    let form = if is_form(&headers) {
        Form::parse(&body)
    } else {
        Form::default()
    };
    let mut inner = s.lock();
    inner.requests.push(form.clone());

    if !inner.client_id.is_empty() {
        let (id, secret) = basic_auth(&headers).unwrap_or_else(|| {
            (
                form.get("client_id").to_string(),
                form.get("client_secret").to_string(),
            )
        });
        if id != inner.client_id || secret != inner.client_secret {
            return token_error(StatusCode::UNAUTHORIZED, "invalid_client");
        }
    }
    if !inner.fail_all.is_empty() {
        return token_error(StatusCode::BAD_REQUEST, &inner.fail_all);
    }
    if let Some(f) = inner.fail.pop_front() {
        return write_failure(f);
    }

    let (user, new_refresh, scope) = match form.get("grant_type") {
        "authorization_code" => {
            let g = inner.codes.remove(form.get("code"));
            let Some(g) = g.filter(|g| {
                g.redirect == form.get("redirect_uri")
                    && pkce_ok(&g.challenge, form.get("code_verifier"))
            }) else {
                return token_error(StatusCode::BAD_REQUEST, "invalid_grant");
            };
            let rt = format!("rt-{}", rand_hex(12));
            inner.refresh.insert(rt.clone(), g.user.clone());
            (g.user, Some(rt), g.scope)
        }
        "refresh_token" => {
            let Some(u) = inner.refresh.get(form.get("refresh_token")) else {
                return token_error(StatusCode::BAD_REQUEST, "invalid_grant");
            };
            (u.clone(), None, String::new())
        }
        _ => return token_error(StatusCode::BAD_REQUEST, "unsupported_grant_type"),
    };

    let mut resp = serde_json::Map::new();
    resp.insert("access_token".into(), json!(inner.issue(&user)));
    resp.insert("token_type".into(), json!("Bearer"));
    resp.insert("expires_in".into(), json!(inner.expires_in().as_secs()));
    resp.insert("scope".into(), json!(form.get("scope")));
    if let Some(rt) = new_refresh {
        resp.insert("refresh_token".into(), json!(rt));
    }
    if scope.split_whitespace().any(|s| s == "openid") {
        resp.insert(
            "id_token".into(),
            json!(id_token(&s.url, &inner.client_id, &inner.tenant_id, &user)),
        );
    }
    drop(inner);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        format!("{}\n", serde_json::Value::Object(resp)),
    )
        .into_response()
}

/// Drops a refresh token (and, like Google, every access token of its user)
/// or a single access token.
async fn revoke(State(s): State<Arc<Shared>>, headers: HeaderMap, body: Bytes) -> Response {
    let form = if is_form(&headers) {
        Form::parse(&body)
    } else {
        Form::default()
    };
    let tok = form.get("token");
    if tok.is_empty() {
        return token_error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let mut inner = s.lock();
    inner.revoked.push(tok.to_string());
    if let Some(user) = inner.refresh.remove(tok) {
        inner.access.retain(|_, g| g.user != user);
        return StatusCode::OK.into_response();
    }
    if inner.access.remove(tok).is_some() {
        return StatusCode::OK.into_response();
    }
    token_error(StatusCode::BAD_REQUEST, "invalid_token")
}

/// An unsigned JWT; clients read it from the token response over TLS and need
/// not check the signature.
fn id_token(iss: &str, aud: &str, tid: &str, user: &str) -> String {
    let now = Utc::now().timestamp();
    let claims = json!({
        "iss": iss, "sub": format!("sub-{user}"), "aud": aud, "iat": now,
        "exp": now + 3600, "email": user, "preferred_username": user, "tid": tid,
    });
    format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

fn pkce_ok(challenge: &str, verifier: &str) -> bool {
    challenge.is_empty() || URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) == challenge
}

fn token_error(status: StatusCode, code: &str) -> Response {
    write_failure(Failure {
        status: status.as_u16(),
        code: code.to_string(),
        aadsts: 0,
    })
}

fn write_failure(f: Failure) -> Response {
    let status = StatusCode::from_u16(f.status)
        .ok()
        .filter(|_| f.status != 0)
        .unwrap_or(StatusCode::BAD_REQUEST);
    let mut body = serde_json::Map::new();
    body.insert("error".into(), json!(f.code));
    body.insert(
        "error_description".into(),
        json!(format!("oauthtest: {}", f.code)),
    );
    if f.aadsts != 0 {
        body.insert(
            "error_description".into(),
            json!(format!(
                "AADSTS{}: oauthtest: {}\r\nTrace ID: 00000000-0000-0000-0000-000000000000\r\nTimestamp: 2026-01-01 00:00:00Z",
                f.aadsts, f.code
            )),
        );
        body.insert("error_codes".into(), json!([f.aadsts]));
        body.insert(
            "trace_id".into(),
            json!("00000000-0000-0000-0000-000000000000"),
        );
    }
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        format!("{}\n", serde_json::Value::Object(body)),
    )
        .into_response()
}

fn rand_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("oauthtest: random");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize, Debug, Default)]
    struct TokenResp {
        #[serde(default)]
        access_token: String,
        #[serde(default)]
        refresh_token: String,
        #[serde(default)]
        error: String,
    }

    async fn post(hc: &reqwest::Client, s: &Server, form: &[(&str, &str)]) -> (u16, TokenResp) {
        let body: String = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let res = hc
            .post(s.token_url())
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .unwrap();
        let status = res.status().as_u16();
        (
            status,
            serde_json::from_slice(&res.bytes().await.unwrap()).unwrap(),
        )
    }

    #[tokio::test]
    async fn test_refresh_and_invalid_grant() {
        let s = Server::start().await;
        let hc = http_client();
        let rt = s.add_refresh_token("u@example.test");
        let form = [
            ("grant_type", "refresh_token"),
            ("refresh_token", rt.as_str()),
        ];

        let (code, out) = post(&hc, &s, &form).await;
        assert!(
            code == 200 && !out.access_token.is_empty(),
            "refresh: {code} {out:?}"
        );
        assert_eq!(
            s.validate(&out.access_token).as_deref(),
            Some("u@example.test")
        );

        s.fail_next("temporarily_unavailable");
        let (code, out2) = post(&hc, &s, &form).await;
        assert!(
            code == 400 && out2.error == "temporarily_unavailable",
            "FailNext: {code} {out2:?}"
        );

        s.revoke_refresh_token(&rt);
        let (code, out2) = post(&hc, &s, &form).await;
        assert!(
            code == 400 && out2.error == "invalid_grant",
            "revoked: {code} {out2:?}"
        );

        s.expire_access_tokens();
        assert!(
            s.validate(&out.access_token).is_none(),
            "expired token still valid"
        );
    }

    #[tokio::test]
    async fn test_authorization_code_with_pkce() {
        let s = Server::start().await;
        s.set_client("cid", "secret");
        let verifier = "verifier-verifier-verifier-verifier-0123456789";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let redirect = "http://localhost/callback";

        install_crypto_provider();
        let no_follow = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let q: String = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("response_type", "code"),
                ("redirect_uri", redirect),
                ("state", "st"),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
            ])
            .finish();
        let res = no_follow
            .get(format!("{}?{q}", s.auth_url()))
            .send()
            .await
            .unwrap();
        let loc = url::Url::parse(res.headers()[header::LOCATION].to_str().unwrap()).unwrap();
        let lq: HashMap<String, String> = loc.query_pairs().into_owned().collect();
        assert!(
            lq.get("state").map(String::as_str) == Some("st")
                && lq.get("code").is_some_and(|c| !c.is_empty()),
            "redirect {loc}"
        );

        let hc = http_client();
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", lq["code"].as_str()),
            ("redirect_uri", redirect),
            ("code_verifier", verifier),
            ("client_id", "cid"),
            ("client_secret", "secret"),
        ];
        let (code, out) = post(&hc, &s, &form).await;
        assert!(
            code == 200 && !out.refresh_token.is_empty(),
            "exchange: {code} {out:?}"
        );
        // A code works once.
        let (code, out) = post(&hc, &s, &form).await;
        assert_eq!(out.error, "invalid_grant", "reused code: {code} {out:?}");
        if let Some(last) = form.last_mut() {
            *last = ("client_secret", "wrong");
        }
        let (code, out) = post(&hc, &s, &form).await;
        assert!(
            code == 401 && out.error == "invalid_client",
            "bad client: {code} {out:?}"
        );
    }
}
