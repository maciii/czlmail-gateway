//! Shared state and helpers of the admin API handlers (`/api/admin/`).

use std::convert::Infallible;
use std::sync::Arc;

use axum::extract::{FromRequest, Request};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::future::BoxFuture;
use http::header::{SET_COOKIE, USER_AGENT};
use http::request::Parts;
use http::{HeaderMap, HeaderValue};
use http_body_util::{BodyExt, Limited};
use rust_web_utils::cookieutil;
use rust_web_utils::resputil;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use super::admin_errors::{ApiError, PublicError, fail};
use crate::cron::{self, Scheduler};
use crate::middleware::{ClientIpFn, SESSION_COOKIE, principal, trace_id};
use crate::model::{Upstream, User};
use crate::service::accounts::Accounts;
use crate::service::accounts_session::{AdminPrincipal, SESSION_MAX_AGE};
use crate::service::audit::Audit;
use crate::service::errors::Error as ServiceError;
use crate::service::oauth_flow::OAuth;
use crate::service::settings::Settings;
use crate::service::submission::{self, IdentityError, SentCopyError};
use crate::service::system::System;

/// Admin request bodies are small JSON objects (the audit middleware enforces the same
/// limit on writes).
const MAX_BODY: usize = 64 << 10;

/// What the admin handlers need from the upstream service (`service::upstreams`).
pub trait UpstreamAccess: Send + Sync {
    /// The upstream `public_id` if `actor` may manage it, else `UpstreamNotFound`.
    fn get<'a>(
        &'a self,
        actor: &'a User,
        public_id: &'a str,
    ) -> BoxFuture<'a, Result<Upstream, ServiceError>>;
}

/// Serves /api/admin/: setup, sign-in, the signed-in user, app passwords, users,
/// settings, the audit log, OAuth apps, identities and the system pages.
pub struct Admin {
    pub accounts: Arc<Accounts>,
    pub settings: Arc<Settings>,
    pub audit: Arc<Audit>,
    pub system: Arc<System>,
    pub tasks: Arc<Scheduler>,
    /// Identities, send-test and re-authorisation resolve `{id}` through it; without it
    /// those routes are not mounted.
    pub upstreams: Option<Arc<dyn UpstreamAccess>>,
    /// `None` leaves the identity routes unmounted.
    pub submission: Option<Arc<submission::Service>>,
    /// `None` leaves the OAuth routes (apps, start, re-auth, callback) unmounted.
    pub oauth: Option<Arc<OAuth>>,
    pub client_ip: ClientIpFn,
    /// Marks cookies Secure (the base URL is https).
    pub secure_cookies: bool,
}

/// Errors of the admin handlers.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid request body")]
    InvalidRequest,
    #[error("invalid email")]
    InvalidEmail,
    #[error("password must be 10 to 256 characters")]
    InvalidPassword,
    #[error("role must be admin or user")]
    InvalidRole,
    #[error("name must be 1 to 64 characters")]
    InvalidName,
    #[error("invalid host")]
    InvalidHost,
    #[error("invalid port")]
    InvalidPort,
    #[error("invalid tls mode")]
    InvalidTlsMode,
    #[error("invalid proxy")]
    InvalidProxy,
    #[error("missing password")]
    MissingPassword,
    #[error("invalid sent copy")]
    InvalidSentCopy,
    #[error("invalid secret expiry")]
    InvalidExpiry,
    #[error(transparent)]
    Service(#[from] ServiceError),
    #[error(transparent)]
    Task(#[from] cron::Error),
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    SentCopy(#[from] SentCopyError),
    #[error(transparent)]
    Cookie(#[from] cookieutil::Error),
}

impl PublicError for Error {
    fn api_error(&self) -> Option<ApiError> {
        Some(match self {
            Error::InvalidRequest => ApiError::INVALID_REQUEST,
            Error::InvalidEmail => ApiError::INVALID_EMAIL,
            Error::InvalidPassword => ApiError::INVALID_PASSWORD,
            Error::InvalidRole => ApiError::INVALID_ROLE,
            Error::InvalidName => ApiError::INVALID_NAME,
            Error::InvalidHost => ApiError::INVALID_HOST,
            Error::InvalidPort => ApiError::INVALID_PORT,
            Error::InvalidTlsMode => ApiError::INVALID_TLS_MODE,
            Error::InvalidProxy => ApiError::INVALID_PROXY,
            Error::MissingPassword => ApiError::MISSING_PASSWORD,
            Error::InvalidSentCopy => ApiError::INVALID_SENT_COPY,
            Error::InvalidExpiry => ApiError::INVALID_SECRET_EXPIRY,
            Error::Service(e) => return e.api_error(),
            Error::Task(e) => return e.api_error(),
            Error::Identity(e) => match e {
                IdentityError::NotFound => ApiError::IDENTITY_NOT_FOUND,
                IdentityError::Managed => ApiError::IDENTITY_MANAGED,
                IdentityError::Invalid => ApiError::INVALID_IDENTITY,
                IdentityError::AccountNotFound => ApiError::UPSTREAM_NOT_FOUND,
                IdentityError::NotAllowed | IdentityError::Db(_) | IdentityError::Database(_) => {
                    return None;
                }
            },
            Error::SentCopy(e) => match e {
                SentCopyError::UpstreamNotRunning => ApiError::UPSTREAM_NOT_RUNNING,
                SentCopyError::CannotTestSend => ApiError::SEND_TEST_UNSUPPORTED,
                SentCopyError::Invalid | SentCopyError::Db(_) => return None,
            },
            Error::Cookie(_) => return None,
        })
    }

    fn retry_after_seconds(&self) -> Option<u64> {
        match self {
            Error::Service(e) => e.retry_after_seconds(),
            _ => None,
        }
    }
}

/// What a handler returns before the error is turned into its public form.
pub type Reply = Result<Response, Error>;

/// One admin request: its head and its body (`None` when reading it failed, e.g. over
/// the size limit).
pub struct Ctx {
    pub parts: Parts,
    body: Option<Bytes>,
}

impl<S: Send + Sync> FromRequest<S> for Ctx {
    type Rejection = Infallible;

    async fn from_request(req: Request, _: &S) -> Result<Self, Infallible> {
        let (parts, body) = req.into_parts();
        let body = Limited::new(body, MAX_BODY)
            .collect()
            .await
            .ok()
            .map(|c| c.to_bytes());
        Ok(Self { parts, body })
    }
}

impl Ctx {
    /// The signed-in user (routes behind `require_session`).
    pub fn principal(&self) -> Result<&AdminPrincipal, Error> {
        principal(&self.parts.extensions).ok_or(Error::Service(ServiceError::Unauthenticated))
    }

    /// The signed-in user's row.
    pub fn actor(&self) -> Result<&User, Error> {
        Ok(&self.principal()?.user)
    }

    /// Whether the request has a body at all.
    pub fn has_body(&self) -> bool {
        self.body.as_ref().is_none_or(|b| !b.is_empty())
    }

    /// Reads a JSON object (`null` reads as `{}`); unknown fields are an error, so typos
    /// do not pass silently.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, Error> {
        let body = self.body.as_ref().ok_or(Error::InvalidRequest)?;
        let v = match serde_json::from_slice(body) {
            Ok(Value::Null) => Value::Object(Map::new()),
            Ok(v @ Value::Object(_)) => v,
            _ => return Err(Error::InvalidRequest),
        };
        serde_json::from_value(v).map_err(|_| Error::InvalidRequest)
    }

    /// The query parameter `key`, or "".
    pub fn query(&self, key: &str) -> String {
        self.parts
            .uri
            .query()
            .and_then(|q| {
                form_urlencoded::parse(q.as_bytes())
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v.into_owned())
            })
            .unwrap_or_default()
    }

    pub fn user_agent(&self) -> &str {
        self.parts
            .headers
            .get(USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    }

    pub fn trace_id(&self) -> &str {
        trace_id(&self.parts.extensions)
    }

    /// The response, or the public form of the error (unknown errors are logged with
    /// the trace id and path and become 50000).
    pub fn reply(&self, r: Reply) -> Response {
        match r {
            Ok(resp) => resp,
            Err(e) => fail(&e, self.parts.uri.path(), self.trace_id()),
        }
    }
}

/// `{"code":200,"data":v,"msg":"success"}`.
pub fn ok<T: Serialize>(v: T) -> Reply {
    Ok(resputil::ok(v).into_response())
}

/// The `data` of responses that carry nothing.
#[derive(Debug, Serialize)]
pub struct Empty {}

/// Deserializes JSON `null` as the type's default value (`""`, `0`, `false`) instead of
/// refusing it.
pub fn null_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

impl Admin {
    pub fn client_ip(&self, ctx: &Ctx) -> String {
        (self.client_ip)(&ctx.parts)
    }

    fn cookie_options(&self) -> cookieutil::Options {
        cookieutil::Options {
            secure: self.secure_cookies,
            same_site: cookieutil::SameSite::Lax,
            max_age: Some(SESSION_MAX_AGE),
            ..Default::default()
        }
    }

    /// Sets the session cookie and a fresh CSRF token.
    pub fn sign_in(&self, headers: &mut HeaderMap, token: &str) -> Result<(), Error> {
        let csrf = cookieutil::new_csrf_token()?;
        let opts = self.cookie_options();
        cookieutil::set_auth(headers, SESSION_COOKIE, token, &opts)?;
        cookieutil::set_csrf(headers, &csrf, &opts)?;
        Ok(())
    }

    pub fn sign_out(&self, headers: &mut HeaderMap) -> Result<(), Error> {
        let opts = self.cookie_options();
        cookieutil::clear(headers, SESSION_COOKIE, &opts)?;
        let mut csrf = format!("{}=; Path=/; Max-Age=0", cookieutil::DEFAULT_CSRF_COOKIE);
        if opts.secure {
            csrf.push_str("; Secure");
        }
        csrf.push_str("; SameSite=Lax");
        headers.append(
            SET_COOKIE,
            HeaderValue::from_str(&csrf)
                .map_err(|_| cookieutil::Error::InvalidAttribute(csrf.clone()))?,
        );
        Ok(())
    }

    /// Re-issues the CSRF cookie when the browser lost it but still has a session.
    pub fn ensure_csrf(&self, req: &HeaderMap, headers: &mut HeaderMap) {
        if cookieutil::cookie_value(req, cookieutil::DEFAULT_CSRF_COOKIE)
            .is_some_and(|v| !v.is_empty())
        {
            return;
        }
        if let Ok(csrf) = cookieutil::new_csrf_token() {
            // A cookie built from a fresh token and fixed options always encodes.
            let _ = cookieutil::set_csrf(headers, &csrf, &self.cookie_options());
        }
    }
}

/// An RFC 3339 timestamp in UTC with whole seconds (`2026-01-02T15:04:05Z`).
pub fn rfc3339(t: &DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}
