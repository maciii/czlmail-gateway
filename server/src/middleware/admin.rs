use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::header::CONTENT_TYPE;
use http::{Extensions, Method};
use rust_web_utils::cookieutil;

use super::trace_id;
use crate::handler::admin_errors::ApiError;
use crate::model::User;
use crate::service::accounts_session::AdminPrincipal;
use crate::service::errors::Error as ServiceError;

/// Holds the admin session token (HttpOnly). The CSRF token is in
/// `cookieutil::DEFAULT_CSRF_COOKIE` and must be echoed in the `X-CSRF-Token` header.
pub const SESSION_COOKIE: &str = "gw_session";

/// What [`SessionResolver`] returns.
pub type SessionFuture = Pin<Box<dyn Future<Output = Result<AdminPrincipal, ServiceError>> + Send>>;

/// Turns a session cookie value into the signed-in user.
pub type SessionResolver = Arc<dyn Fn(String) -> SessionFuture + Send + Sync>;

/// The signed-in admin user, set by [`require_session`].
pub fn principal(ext: &Extensions) -> Option<&AdminPrincipal> {
    ext.get::<AdminPrincipal>()
}

/// Answers 401 without a valid session cookie, and checks the CSRF double-submit
/// token on every request that is not GET, HEAD or OPTIONS. Mount it with
/// `axum::middleware::from_fn_with_state(resolver, require_session)`.
pub async fn require_session(
    State(resolve): State<SessionResolver>,
    mut req: Request,
    next: Next,
) -> Response {
    let token = cookieutil::cookie_value(req.headers(), SESSION_COOKIE)
        .unwrap_or_default()
        .to_owned();
    let p = match resolve(token).await {
        Ok(p) => p,
        Err(ServiceError::Unauthenticated) => return ApiError::UNAUTHENTICATED.into_response(),
        Err(e) => {
            tracing::error!(trace_id = trace_id(req.extensions()), err = %e, "resolve admin session");
            return ApiError::INTERNAL_ERROR.into_response();
        }
    };
    set_audit_actor(req.extensions(), &p.user);
    if !is_safe_method(req.method()) && !cookieutil::validate_csrf(req.headers()) {
        return ApiError::CSRF_FAILED.into_response();
    }
    req.extensions_mut().insert(p);
    next.run(req).await
}

/// Rejects write requests whose body is not `application/json`. Browsers cannot send
/// that cross-site without a CORS preflight, which the gateway never allows, so sign-in
/// and setup are safe from login CSRF without a token.
pub async fn require_json(req: Request, next: Next) -> Response {
    // An empty body (no Content-Length and no chunked encoding, or Content-Length 0)
    // needs no type.
    let empty = http_body::Body::size_hint(req.body()).exact() == Some(0);
    if !is_safe_method(req.method()) && !empty {
        let ct = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if media_type(ct).as_deref() != Some("application/json") {
            return ApiError::UNSUPPORTED_MEDIA_TYPE.into_response();
        }
    }
    next.run(req).await
}

/// The lower-cased media type of a Content-Type value; `None` if it does not parse
/// (no type/subtype, or a parameter without a value).
fn media_type(v: &str) -> Option<String> {
    let mut parts = v.split(';');
    let mt = parts.next()?.trim().to_ascii_lowercase();
    let (ty, sub) = mt.split_once('/')?;
    if !is_token(ty) || !is_token(sub) {
        return None;
    }
    for p in parts {
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        let (k, _) = p.split_once('=')?;
        if !is_token(k.trim()) {
            return None;
        }
    }
    Some(mt)
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

pub(super) fn is_safe_method(m: &Method) -> bool {
    m == Method::GET || m == Method::HEAD || m == Method::OPTIONS
}

/// Lets the session check, or a sign-in handler, tell the audit middleware who acted.
/// [`super::audit::audit`] puts one into the request extensions.
#[derive(Debug, Clone, Default)]
pub struct AuditActor(Arc<Mutex<Option<User>>>);

impl AuditActor {
    pub(super) fn take(&self) -> Option<User> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

/// Names the user the audit record of this request belongs to.
pub fn set_audit_actor(ext: &Extensions, u: &User) {
    if let Some(h) = ext.get::<AuditActor>() {
        *h.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(u.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_types() {
        assert_eq!(
            media_type("application/json").as_deref(),
            Some("application/json")
        );
        assert_eq!(
            media_type("Application/JSON; charset=utf-8").as_deref(),
            Some("application/json")
        );
        assert_eq!(media_type("text/plain").as_deref(), Some("text/plain"));
        assert_eq!(media_type(""), None);
        assert_eq!(media_type("application/json; charset"), None);
        assert_eq!(media_type("json"), None);
    }
}
