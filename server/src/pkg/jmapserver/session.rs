use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::Response;
use http::{HeaderValue, StatusCode, header};
use serde::Serialize;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

use super::api::Caller;
use super::problem::{
    problem_internal, problem_no_upstream, problem_too_many_requests, problem_unauthorized,
};
use super::push_types::{EMAIL_PUSH_CAPABILITY, MAIL_CAPABILITY, email_push_account_capability};
use super::{AuthError, BoxError, Server, go_marshal};

/// What an AccountSource reports for one user.
#[derive(Debug, Clone, Default)]
pub struct UserSession {
    /// Shown by clients as the signed-in identity.
    pub username: String,
    /// Accounts by accountId. accountIds are public random ids, stable for the
    /// account's lifetime (across re-authorisation of the upstream).
    pub accounts: BTreeMap<String, Account>,
    /// Maps a capability URI to the accountId used by default.
    pub primary_accounts: BTreeMap<String, String>,
    /// An opaque version of everything above that the source tracks (for
    /// example upstream statuses). The Session state is derived from the whole
    /// Session plus this value, so any visible change also changes it.
    pub state: String,
}

/// One entry of the Session's accounts.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Account {
    pub name: String,
    #[serde(rename = "isPersonal")]
    pub is_personal: bool,
    #[serde(rename = "isReadOnly")]
    pub is_read_only: bool,
    /// Values must be JSON objects (see `serde_json::value::to_raw_value`).
    #[serde(rename = "accountCapabilities")]
    pub account_capabilities: BTreeMap<String, Box<RawValue>>,
}

impl Account {
    /// Reports whether the account supports the capability.
    pub fn has_capability(&self, uri: &str) -> bool {
        self.account_capabilities.contains_key(uri)
    }
}

#[derive(Serialize)]
struct SessionView<'a> {
    capabilities: &'a BTreeMap<String, Box<RawValue>>,
    accounts: &'a BTreeMap<String, Account>,
    #[serde(rename = "primaryAccounts")]
    primary_accounts: &'a BTreeMap<String, String>,
    username: &'a str,
    #[serde(rename = "apiUrl")]
    api_url: String,
    #[serde(rename = "downloadUrl")]
    download_url: String,
    #[serde(rename = "uploadUrl")]
    upload_url: String,
    #[serde(rename = "eventSourceUrl")]
    event_source_url: String,
    state: &'a str,
}

/// A loaded UserSession with its rendered state.
pub(crate) struct LoadedSession {
    pub(crate) user: UserSession,
    caps: BTreeMap<String, Box<RawValue>>,
    pub(crate) state: String,
}

impl Server {
    pub(crate) async fn load_session(&self, user_id: &str) -> Result<LoadedSession, BoxError> {
        let mut us = self.accounts.user_session(user_id).await?;
        // New-mail push needs mail; every mail account gets it while push is on.
        if self.push.get().is_some() {
            for a in us.accounts.values_mut() {
                if a.has_capability(MAIL_CAPABILITY) {
                    a.account_capabilities.insert(
                        EMAIL_PUSH_CAPABILITY.to_string(),
                        email_push_account_capability()?,
                    );
                }
            }
        }
        let caps = self.caps.read().unwrap_or_else(|e| e.into_inner()).clone();
        let mut sess = LoadedSession {
            user: us,
            caps,
            state: String::new(),
        };
        // Map keys are sorted, so equal sessions hash equally.
        let body = go_marshal(&self.session_view(&sess, ""))?;
        let mut sum = Sha256::new();
        sum.update(&body);
        sum.update([0u8]);
        sum.update(sess.user.state.as_bytes());
        let digest = sum.finalize();
        sess.state = digest.iter().take(12).map(|b| format!("{b:02x}")).collect();
        Ok(sess)
    }

    fn session_view<'a>(&self, sess: &'a LoadedSession, state: &'a str) -> SessionView<'a> {
        SessionView {
            capabilities: &sess.caps,
            accounts: &sess.user.accounts,
            primary_accounts: &sess.user.primary_accounts,
            username: &sess.user.username,
            api_url: self.url("/jmap/api"),
            download_url: self.url("/jmap/download/{accountId}/{blobId}/{name}?type={type}"),
            upload_url: self.url("/jmap/upload/{accountId}/"),
            event_source_url: self
                .url("/jmap/eventsource?types={types}&closeafter={closeafter}&ping={ping}"),
            state,
        }
    }

    /// Answers 401 (or 429) when the request has no valid credentials.
    pub(crate) async fn authenticate(
        &self,
        parts: &http::request::Parts,
    ) -> Result<String, Response> {
        self.authenticate_credential(parts).await.map(|c| c.user_id)
    }

    /// Like authenticate, also returning the credential id the Authenticator reports.
    pub(crate) async fn authenticate_credential(
        &self,
        parts: &http::request::Parts,
    ) -> Result<Caller, Response> {
        match self.auth.authenticate(parts).await {
            Err(AuthError::RetryAfter(secs)) => {
                let mut r = self.problem(parts, problem_too_many_requests());
                if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
                    r.headers_mut().insert(header::RETRY_AFTER, v);
                }
                Err(r)
            }
            Ok(a) if !a.user_id.is_empty() => Ok(Caller {
                user_id: a.user_id,
                credential_id: a.credential_id,
            }),
            _ => {
                let mut r = self.problem(parts, problem_unauthorized());
                r.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static(r#"Basic realm="czlmail gateway", charset="UTF-8""#),
                );
                Err(r)
            }
        }
    }
}

/// Redirects /.well-known/jmap to the Session resource (RFC 8620 §2.2).
pub(crate) async fn well_known(State(s): State<Arc<Server>>) -> Response {
    let url = s.url("/jmap/session");
    let body = format!("<a href=\"{}\">Found</a>.\n\n", html_escape(&url));
    let mut r = Response::new(Body::from(body));
    *r.status_mut() = StatusCode::FOUND;
    if let Ok(v) = HeaderValue::from_str(&url) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    r
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}

/// Serves the Session resource. A user without any account gets 403
/// no-upstream instead of an empty Session, so the client can tell them to add
/// a mailbox in the gateway admin.
pub(crate) async fn session(State(s): State<Arc<Server>>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let user_id = match s.authenticate(&parts).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let sess = match s.load_session(&user_id).await {
        Ok(sess) => sess,
        Err(e) => {
            tracing::error!(trace_id = %s.trace_id(&parts.extensions), user = %user_id, err = %e, "load session");
            return s.problem(&parts, problem_internal());
        }
    };
    if sess.user.accounts.is_empty() {
        return s.problem(&parts, problem_no_upstream(&s.base_url));
    }
    let mut r = json_response(StatusCode::OK, &s.session_view(&sess, &sess.state));
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store, must-revalidate"),
    );
    r
}

/// A JSON response as Go's writeJSON writes it: not HTML-escaped (keeps "&"
/// readable in the URL templates), newline-terminated.
pub(crate) fn json_response(status: StatusCode, v: &impl Serialize) -> Response {
    let mut body = match serde_json::to_vec(v) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(err = %e, "encode response");
            Vec::new()
        }
    };
    body.push(b'\n');
    let mut r = Response::new(Body::from(body));
    *r.status_mut() = status;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    r
}
