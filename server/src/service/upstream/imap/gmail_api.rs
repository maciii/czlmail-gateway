use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use chrono::TimeDelta;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use super::gmail::Gmail;
use crate::pkg::netx;
use crate::service::mailindex;
use crate::service::upstream::{
    AccessTokenFn, Config, Error, ErrorKind, Identity, OnRequestFn, TokenRejectedFn,
};

/// The time one Gmail API call may take.
const GMAIL_API_TIMEOUT: Duration = Duration::from_secs(120);
/// The largest message sent as JSON {raw, threadId}; larger ones go through
/// the media upload, which cannot carry a threadId.
const GMAIL_JSON_MAX: usize = 4 << 20;
/// The most of an answer that is read.
const MAX_ANSWER: usize = 4 << 20;
/// How long settings.sendAs.list is reused.
const IDENTITY_TTL: TimeDelta = TimeDelta::hours(6);

/// Why a Gmail API call failed, kept as the cause of an [`Error`].
#[derive(Debug, thiserror::Error)]
enum ApiError {
    #[error("no OAuth token")]
    NoToken,
    #[error("gmail api: {status} {google_status} {reason}: {message}")]
    Status {
        status: u16,
        google_status: String,
        reason: String,
        message: String,
    },
    #[error("invalid API base {0:?}")]
    Base(String),
    #[error("i/o timeout")]
    Timeout,
    #[error("{0}")]
    Http(#[from] hyper::Error),
    #[error("{0}")]
    Request(#[from] http::Error),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Dial(#[from] netx::Error),
    #[error("decode answer: {0}")]
    Json(#[from] serde_json::Error),
    #[error("no message id in the answer")]
    NoMessageId,
}

fn unreachable(op: &str, e: impl Into<ApiError>) -> Error {
    Error::new(ErrorKind::Unreachable, op, e.into())
}

/// Calls the Gmail REST API of one account with its OAuth token, through the
/// upstream's dialer.
pub(super) struct GmailApi {
    base: String,
    dialer: Arc<dyn netx::Dial>,
    token: Option<AccessTokenFn>,
    rejected: Option<TokenRejectedFn>,
    on_request: Option<OnRequestFn>,
}

/// Google's error body.
#[derive(Debug, Default, Deserialize)]
struct ApiErrorBody {
    #[serde(default)]
    error: ApiErrorInner,
}

#[derive(Debug, Default, Deserialize)]
struct ApiErrorInner {
    #[serde(default)]
    message: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    errors: Vec<ApiErrorReason>,
}

#[derive(Debug, Default, Deserialize)]
struct ApiErrorReason {
    #[serde(default)]
    reason: String,
}

/// A failed attempt; `rejected` is the access token a 401 refused.
struct Failure {
    err: Error,
    rejected: Option<String>,
}

impl From<Error> for Failure {
    fn from(err: Error) -> Self {
        Self {
            err,
            rejected: None,
        }
    }
}

/// users.messages.send's answer; the id is the hexadecimal X-GM-MSGID.
#[derive(Debug, Default, Deserialize)]
pub(super) struct SendResponse {
    #[serde(default)]
    pub(super) id: String,
}

#[derive(Debug, Default, Deserialize)]
struct SendAs {
    #[serde(default, rename = "sendAsEmail")]
    send_as_email: String,
    #[serde(default, rename = "displayName")]
    display_name: String,
    #[serde(default, rename = "replyToAddress")]
    reply_to_address: String,
    #[serde(default)]
    signature: String,
    #[serde(default, rename = "isPrimary")]
    is_primary: bool,
    #[serde(default, rename = "verificationStatus")]
    verification_status: String,
}

#[derive(Debug, Default, Deserialize)]
struct SendAsList {
    #[serde(default, rename = "sendAs")]
    send_as: Vec<SendAs>,
}

/// Classifies an API error: 401 means the grant is gone, rate limits are
/// throttling, other 4xx reject this one request, 5xx are retried.
fn api_failure(status: u16, body: &[u8]) -> Error {
    let e: ApiErrorBody = serde_json::from_slice(body).unwrap_or_default();
    let reason = e
        .error
        .errors
        .first()
        .map(|r| r.reason.clone())
        .unwrap_or_default();
    let kind = if status == 401 {
        ErrorKind::Auth
    } else if status == 429 || reason == "rateLimitExceeded" || reason == "userRateLimitExceeded" {
        ErrorKind::Throttled
    } else if (400..500).contains(&status) {
        ErrorKind::Rejected
    } else {
        ErrorKind::Unreachable
    };
    Error::new(
        kind,
        "gmail api",
        ApiError::Status {
            status,
            google_status: e.error.status,
            reason,
            message: e.error.message,
        },
    )
}

impl GmailApi {
    pub(super) fn new(cfg: &Config) -> Self {
        let mut base = cfg.api_base.trim_end_matches('/').to_owned();
        if base.is_empty() {
            base = "https://gmail.googleapis.com".into();
        }
        Self {
            base,
            dialer: Arc::clone(&cfg.dialer),
            token: cfg.access_token.clone(),
            rejected: cfg.token_rejected.clone(),
            on_request: cfg.on_request.clone(),
        }
    }

    /// Runs one call; a refused token is reported to the token source and the
    /// call tried once more with a fresh one.
    async fn call(
        &self,
        method: Method,
        path: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, Error> {
        match self.try_call(&method, path, content_type, body).await {
            Ok(v) => Ok(v),
            Err(Failure {
                rejected: Some(tok),
                err,
            }) => {
                let Some(rejected) = &self.rejected else {
                    return Err(err);
                };
                rejected(&tok);
                self.try_call(&method, path, content_type, body)
                    .await
                    .map_err(|f| f.err)
            }
            Err(f) => Err(f.err),
        }
    }

    async fn try_call(
        &self,
        method: &Method,
        path: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, Failure> {
        let Some(token) = &self.token else {
            return Err(Error::new(ErrorKind::Auth, "gmail api", ApiError::NoToken).into());
        };
        let tok = token().await?;
        if let Some(f) = &self.on_request {
            f();
        }
        let (status, data) = tokio::time::timeout(
            GMAIL_API_TIMEOUT,
            self.round_trip(method, path, content_type, body, &tok),
        )
        .await
        .map_err(|_| unreachable("gmail api", ApiError::Timeout))??;
        if !(200..300).contains(&status) {
            return Err(Failure {
                err: api_failure(status, &data),
                rejected: (status == 401).then_some(tok),
            });
        }
        Ok(data)
    }

    /// One HTTP/1.1 exchange on a fresh connection through the dialer.
    async fn round_trip(
        &self,
        method: &Method,
        path: &str,
        content_type: &str,
        body: &[u8],
        tok: &str,
    ) -> Result<(u16, Vec<u8>), Error> {
        let full = format!("{}{path}", self.base);
        let url = url::Url::parse(&full)
            .map_err(|_| unreachable("gmail api", ApiError::Base(self.base.clone())))?;
        let host = url.host_str().unwrap_or_default().to_owned();
        let port = url.port_or_known_default().unwrap_or(443);
        let https = url.scheme() == "https";
        let addr = netx::join_host_port(&host, &port.to_string());
        let conn = self
            .dialer
            .dial_context(&addr)
            .await
            .map_err(|e| unreachable("gmail api", e))?;
        let conn = if https {
            netx::tls::connect(conn, &host, None)
                .await
                .map_err(|e| unreachable("gmail api", e))?
        } else {
            conn
        };
        let host_header = match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };
        let target = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_owned(),
        };
        let mut req = Request::builder()
            .method(method.clone())
            .uri(target)
            .header(header::HOST, host_header)
            .header(header::AUTHORIZATION, format!("Bearer {tok}"));
        if !content_type.is_empty() {
            req = req.header(header::CONTENT_TYPE, content_type);
        }
        let req = req
            .body(Full::new(Bytes::copy_from_slice(body)))
            .map_err(|e| unreachable("gmail api", e))?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(conn))
            .await
            .map_err(|e| unreachable("gmail api", e))?;
        // The connection is driven alongside the exchange; dropping the sender
        // once the answer is read lets it finish.
        let exchange = async move {
            let res = sender.send_request(req).await?;
            let status = res.status();
            let mut body = res.into_body();
            let mut data = Vec::new();
            while let Some(frame) = body.frame().await {
                if let Ok(chunk) = frame?.into_data()
                    && data.len() < MAX_ANSWER
                {
                    let room = MAX_ANSWER - data.len();
                    data.extend_from_slice(&chunk[..chunk.len().min(room)]);
                }
            }
            drop(sender);
            Ok::<_, hyper::Error>((status, data))
        };
        let (res, _) = tokio::join!(exchange, connection);
        let (status, data): (StatusCode, Vec<u8>) = res.map_err(|e| unreachable("gmail api", e))?;
        Ok((status.as_u16(), data))
    }

    async fn call_json<T: for<'de> Deserialize<'de>>(
        &self,
        method: Method,
        path: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<T, Error> {
        let data = self.call(method, path, content_type, body).await?;
        serde_json::from_slice(&data).map_err(|e| unreachable("gmail api", e))
    }

    /// Posts raw (with `thread_id`, "" for none) to users.messages.send.
    pub(super) async fn send(&self, raw: &[u8], thread_id: &str) -> Result<SendResponse, Error> {
        let out: SendResponse = if !thread_id.is_empty() && raw.len() <= GMAIL_JSON_MAX {
            let body = serde_json::json!({
                "raw": base64::engine::general_purpose::URL_SAFE.encode(raw),
                "threadId": thread_id,
            });
            self.call_json(
                Method::POST,
                "/gmail/v1/users/me/messages/send",
                "application/json",
                body.to_string().as_bytes(),
            )
            .await?
        } else {
            self.call_json(
                Method::POST,
                "/upload/gmail/v1/users/me/messages/send?uploadType=media",
                "message/rfc822",
                raw,
            )
            .await?
        };
        if out.id.is_empty() {
            return Err(unreachable("gmail send", ApiError::NoMessageId));
        }
        Ok(out)
    }

    async fn send_as_list(&self) -> Result<Vec<SendAs>, Error> {
        let out: SendAsList = self
            .call_json(Method::GET, "/gmail/v1/users/me/settings/sendAs", "", &[])
            .await?;
        Ok(out.send_as)
    }
}

/// The stable Identity id of an address: "i" + 20 base32 characters of its
/// SHA-256 (lower-cased address).
pub fn identity_id(email: &str) -> String {
    let sum = Sha256::digest(email.trim().to_lowercase().as_bytes());
    let mut s = base32_lower(&sum);
    s.truncate(20);
    format!("i{s}")
}

/// RFC 4648 base32 without padding, lower-cased.
fn base32_lower(b: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::with_capacity(b.len().div_ceil(5) * 8);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for &x in b {
        acc = (acc << 8) | u32::from(x);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((acc << (5 - bits)) & 31) as usize]));
    }
    out
}

impl Gmail {
    /// The addresses the account may send as, from settings.sendAs.list,
    /// cached for six hours (the last list is kept when a refresh fails); see
    /// `upstream::IdentitySource`.
    pub(super) async fn send_as_identities(&self) -> Result<Vec<Identity>, Error> {
        let mut cache = self.identities.lock().await;
        let now = self.u.now();
        if let Some((list, at)) = cache.as_ref()
            && now - *at < IDENTITY_TTL
        {
            return Ok(list.clone());
        }
        let list = match self.api.send_as_list().await {
            Ok(l) => l,
            Err(e) => {
                if let Some((list, _)) = cache.as_ref() {
                    tracing::warn!(account = %self.u.cfg.account_id, err = %e, "gmail sendAs refresh failed; using the last list");
                    return Ok(list.clone());
                }
                return Err(e);
            }
        };
        let mut out = Vec::with_capacity(list.len());
        for s in list {
            if !s.is_primary && s.verification_status != "accepted" {
                continue;
            }
            let mut name = s.display_name;
            if name.is_empty() {
                name = self.sender_name(&s.send_as_email).await;
            }
            out.push(Identity {
                id: identity_id(&s.send_as_email),
                name,
                email: s.send_as_email.to_lowercase(),
                reply_to: s.reply_to_address,
                html_signature: s.signature,
                may_delete: false,
            });
        }
        *cache = Some((out.clone(), now));
        Ok(out)
    }

    /// The display name of `addr` in the newest indexed From headers. Gmail
    /// leaves the primary send-as displayName empty unless the user set one;
    /// its mail then goes out under the Google account name, which this finds.
    async fn sender_name(&self, addr: &str) -> String {
        // LIKE narrows the scan (case-insensitive, '_' a wildcard); the loop decides.
        let rows: Vec<String> = match sqlx::query_scalar::<_, Option<String>>(
            "SELECT from_addr FROM emails WHERE from_addr LIKE ? ORDER BY received_at DESC LIMIT 20",
        )
        .bind(format!("%{}%", addr.to_lowercase()))
        .fetch_all(self.u.idx.db())
        .await
        {
            Ok(r) => r.into_iter().map(Option::unwrap_or_default).collect(),
            Err(_) => return String::new(),
        };
        for r in rows {
            for a in mailindex::decode_addresses(&r) {
                let n = a.name.trim();
                if !n.is_empty() && a.email.eq_ignore_ascii_case(addr) {
                    return n.to_owned();
                }
            }
        }
        String::new()
    }
}
