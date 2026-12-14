use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::net::TcpListener;
use tokio_util::sync::{CancellationToken, DropGuard};

use super::{Server, TokenValidator};

const MAX_UPLOAD: usize = 36 << 20;

/// One entry of users.settings.sendAs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendAs {
    #[serde(rename = "sendAsEmail")]
    pub send_as_email: String,
    #[serde(
        rename = "displayName",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub display_name: String,
    #[serde(
        rename = "replyToAddress",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub reply_to_address: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature: String,
    #[serde(rename = "isPrimary", default, skip_serializing_if = "is_false")]
    pub is_primary: bool,
    #[serde(rename = "isDefault", default, skip_serializing_if = "is_false")]
    pub is_default: bool,
    #[serde(rename = "treatAsAlias", default, skip_serializing_if = "is_false")]
    pub treat_as_alias: bool,
    #[serde(
        rename = "verificationStatus",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub verification_status: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// One message received by users.messages.send.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sent {
    pub id: String,
    pub thread_id: String,
    pub raw: Vec<u8>,
}

struct Inner {
    send_as: Vec<SendAs>,
    sent: Vec<Sent>,
    next_id: u64,
    /// (HTTP status, Google error reason) for the next sends, in order.
    fail_send: VecDeque<(u16, String)>,
}

struct ApiShared {
    tokens: Option<Arc<dyn TokenValidator>>,
    /// When set, receives every sent message under \Sent with the X-GM-MSGID
    /// the API returned (Gmail API ids are X-GM-MSGID in hex), so IMAP sees it too.
    mail: Option<Server>,
    /// The address tokens must belong to; the mail server's account.
    account: String,
    inner: Mutex<Inner>,
}

impl ApiShared {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A stand-in for the Gmail REST API of one account. Clones share it; it
/// stops when the last clone is dropped or [`Api::close`] is called.
#[derive(Clone)]
pub struct Api {
    shared: Arc<ApiShared>,
    url: String,
    stop: CancellationToken,
    _guard: Arc<DropGuard>,
}

impl Api {
    /// Starts the API on a loopback port. `tokens` checks the Bearer token
    /// (None accepts none); `mail` may be None.
    pub async fn new(tokens: Option<Arc<dyn TokenValidator>>, mail: Option<&Server>) -> Api {
        let mut send_as = Vec::new();
        let mut account = String::new();
        if let Some(m) = mail {
            account = m.account().to_owned();
            send_as.push(SendAs {
                send_as_email: account.clone(),
                is_primary: true,
                is_default: true,
                verification_status: "accepted".to_owned(),
                ..SendAs::default()
            });
        }
        let shared = Arc::new(ApiShared {
            tokens,
            mail: mail.cloned(),
            account,
            inner: Mutex::new(Inner {
                send_as,
                sent: Vec::new(),
                next_id: 0x18f0_0000_0000_0001,
                fail_send: VecDeque::new(),
            }),
        });
        let app = Router::new()
            .route("/gmail/v1/users/{user}/messages/send", post(send_json))
            .route(
                "/upload/gmail/v1/users/{user}/messages/send",
                post(send_upload),
            )
            .route("/gmail/v1/users/{user}/settings/sendAs", get(list_send_as))
            .route("/gmail/v1/users/{user}/profile", get(profile))
            .fallback(|| async { plain(StatusCode::NOT_FOUND, "404 page not found\n") })
            .layer(DefaultBodyLimit::disable())
            .with_state(shared.clone());
        let ln = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("gmailtest: listen: {e}"),
        };
        let url = match ln.local_addr() {
            Ok(a) => format!("http://{a}"),
            Err(e) => panic!("gmailtest: local address: {e}"),
        };
        let stop = CancellationToken::new();
        let done = stop.clone();
        tokio::spawn(async move {
            let _ = axum::serve(ln, app)
                .with_graceful_shutdown(done.cancelled_owned())
                .await;
        });
        Api {
            shared,
            url,
            _guard: Arc::new(stop.clone().drop_guard()),
            stop,
        }
    }

    /// The base URL, http://127.0.0.1:port.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The address tokens must belong to ("" accepts any valid token).
    pub fn account(&self) -> &str {
        &self.shared.account
    }

    /// Stops the API.
    pub fn close(&self) {
        self.stop.cancel();
    }

    /// Replaces the send-as list.
    pub fn set_send_as(&self, list: Vec<SendAs>) {
        self.shared.lock().send_as = list;
    }

    /// Every message sent so far.
    pub fn sent_messages(&self) -> Vec<Sent> {
        self.shared.lock().sent.clone()
    }

    /// Makes the next send fail with an HTTP status and Google error reason,
    /// e.g. (429, "rateLimitExceeded") or (400, "invalidArgument").
    pub fn fail_next_send(&self, status: u16, reason: &str) {
        self.shared
            .lock()
            .fail_send
            .push_back((status, reason.to_owned()));
    }
}

fn plain(code: StatusCode, body: &'static str) -> Response {
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = code;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

fn json_response(code: StatusCode, v: &serde_json::Value) -> Response {
    let mut body = v.to_string();
    body.push('\n');
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = code;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json; charset=UTF-8"),
    );
    resp
}

/// Google's JSON error shape.
fn google_error(code: u16, status: &str, reason: &str, msg: &str) -> Response {
    json_response(
        StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        &json!({"error": {
            "code": code,
            "message": msg,
            "status": status,
            "errors": [{"message": msg, "domain": "global", "reason": reason}],
        }}),
    )
}

/// Checks the Bearer token and the {user} path segment.
fn authorize(a: &ApiShared, headers: &HeaderMap, path_user: &str) -> Result<(), Response> {
    let tok = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let user = match (tok, a.tokens.as_ref()) {
        (Some(tok), Some(v)) => v.validate(tok),
        _ => None,
    };
    let user = match user {
        Some(u) if a.account.is_empty() || u.eq_ignore_ascii_case(&a.account) => u,
        _ => {
            let mut resp = google_error(
                401,
                "UNAUTHENTICATED",
                "authError",
                "Request had invalid authentication credentials. Expected OAuth 2 access token.",
            );
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static(
                    r#"Bearer realm="https://accounts.google.com/", error="invalid_token""#,
                ),
            );
            return Err(resp);
        }
    };
    if path_user != "me" && !path_user.eq_ignore_ascii_case(&user) {
        return Err(google_error(
            403,
            "PERMISSION_DENIED",
            "forbidden",
            &format!("Delegation denied for {user}"),
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
struct SendBody {
    #[serde(default)]
    raw: Option<String>,
    #[serde(rename = "threadId", default)]
    thread_id: Option<String>,
}

async fn send_json(
    State(a): State<Arc<ApiShared>>,
    Path(user): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = authorize(&a, &headers, &user) {
        return resp;
    }
    let parsed = serde_json::Deserializer::from_slice(&body)
        .into_iter::<SendBody>()
        .next();
    let Some(Ok(body)) = parsed else {
        return google_error(
            400,
            "INVALID_ARGUMENT",
            "badRequest",
            "Invalid JSON payload",
        );
    };
    let encoded: String = body
        .raw
        .unwrap_or_default()
        .chars()
        .filter(|&c| c != '\r' && c != '\n')
        .collect();
    let Ok(raw) = URL_SAFE
        .decode(&encoded)
        .or_else(|_| URL_SAFE_NO_PAD.decode(&encoded))
    else {
        return google_error(
            400,
            "INVALID_ARGUMENT",
            "invalidArgument",
            "Invalid value for ByteString",
        );
    };
    send(&a, raw, body.thread_id.unwrap_or_default())
}

async fn send_upload(
    State(a): State<Arc<ApiShared>>,
    Path(user): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = authorize(&a, &headers, &user) {
        return resp;
    }
    let upload_type = form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find(|(k, _)| k == "uploadType")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    if upload_type != "media" {
        return google_error(
            400,
            "INVALID_ARGUMENT",
            "badRequest",
            "gmailtest supports uploadType=media only",
        );
    }
    let raw = body.get(..MAX_UPLOAD).unwrap_or(&body).to_vec();
    send(&a, raw, String::new())
}

fn send(a: &ApiShared, raw: Vec<u8>, thread_id: String) -> Response {
    let lower = raw.to_ascii_lowercase();
    let has_to = lower.starts_with(b"to:") || lower.windows(4).any(|w| w == b"\nto:");
    if raw.is_empty() || !has_to {
        return google_error(
            400,
            "INVALID_ARGUMENT",
            "invalidArgument",
            "Recipient address required",
        );
    }

    let mut inner = a.lock();
    if let Some((status, reason)) = inner.fail_send.pop_front() {
        drop(inner);
        let text = StatusCode::from_u16(status)
            .ok()
            .and_then(|s| s.canonical_reason())
            .unwrap_or("");
        return google_error(status, text, &reason, "gmailtest: injected failure");
    }
    let (id, mut thr) = match &a.mail {
        Some(mail) => {
            let (id, thr) = mail.insert_sent(&raw);
            (format!("{id:x}"), format!("{thr:x}"))
        }
        None => {
            let id = format!("{:x}", inner.next_id);
            inner.next_id += 1;
            (id.clone(), id)
        }
    };
    if !thread_id.is_empty() {
        thr = thread_id;
    }
    inner.sent.push(Sent {
        id: id.clone(),
        thread_id: thr.clone(),
        raw,
    });
    drop(inner);

    json_response(
        StatusCode::OK,
        &json!({"id": id, "threadId": thr, "labelIds": ["SENT"]}),
    )
}

async fn list_send_as(
    State(a): State<Arc<ApiShared>>,
    Path(user): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = authorize(&a, &headers, &user) {
        return resp;
    }
    let list = a.lock().send_as.clone();
    json_response(StatusCode::OK, &json!({ "sendAs": list }))
}

async fn profile(
    State(a): State<Arc<ApiShared>>,
    Path(user): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = authorize(&a, &headers, &user) {
        return resp;
    }
    let total = a.mail.as_ref().map_or(0, Server::total);
    json_response(
        StatusCode::OK,
        &json!({
            "emailAddress": a.account,
            "messagesTotal": total,
            "threadsTotal": total,
            "historyId": "1",
        }),
    )
}
