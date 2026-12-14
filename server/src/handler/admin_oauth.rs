//! OAuth apps, adding and re-authorising OAuth upstreams, and the provider callback.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, NaiveDate, Utc};
use http::header::{CACHE_CONTROL, CONTENT_TYPE, LOCATION};
use http::{HeaderValue, StatusCode};
use rust_web_utils::cookieutil;
use serde::{Deserialize, Serialize};

use super::admin::{Admin, Ctx, Empty, Error, null_default, ok};
use super::admin_errors::{ApiError, PublicError};
use super::admin_validate::{ProxyBody, valid_email, valid_name, valid_proxy};
use crate::middleware::SESSION_COOKIE;
use crate::model::AuditLog;
use crate::service::errors::Error as ServiceError;
use crate::service::oauth_apps::OAuthAppInput;
use crate::service::oauth_flow::{OAuth, OAuthStart, admin_consent_answer};

fn oauth(h: &Admin) -> Result<&OAuth, Error> {
    // The routes are mounted only with the OAuth service.
    h.oauth
        .as_deref()
        .ok_or(Error::Service(ServiceError::OAuthProviderNotFound))
}

/// GET /api/admin/oauth-apps (site admins).
pub async fn list_oauth_apps(State(h): State<Arc<Admin>>, ctx: Ctx) -> Response {
    ctx.reply(async { ok(oauth(&h)?.list_apps(ctx.actor()?).await?) }.await)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OAuthAppBody {
    #[serde(rename = "clientId", default, deserialize_with = "null_default")]
    client_id: String,
    #[serde(rename = "clientSecret", default)]
    client_secret: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    tenant: String,
    /// YYYY-MM-DD or RFC 3339; null or "" clears.
    #[serde(rename = "secretExpiresAt", default)]
    secret_expires_at: Option<String>,
}

/// PUT /api/admin/oauth-apps/{provider}. An empty or missing clientSecret keeps the
/// stored one.
pub async fn put_oauth_app(
    State(h): State<Arc<Admin>>,
    Path(provider): Path<String>,
    ctx: Ctx,
) -> Response {
    ctx.reply(
        async {
            let in_: OAuthAppBody = ctx.json()?;
            let mut svc = OAuthAppInput {
                client_id: in_.client_id,
                client_secret: in_.client_secret,
                tenant: in_.tenant,
                secret_expires_at: None,
            };
            if let Some(s) = in_.secret_expires_at.filter(|s| !s.is_empty()) {
                svc.secret_expires_at = Some(parse_date(&s).ok_or(Error::InvalidExpiry)?);
            }
            if svc.tenant.len() > 64 || svc.tenant.contains([' ', '/', '\\', '?', '#']) {
                return Err(Error::InvalidRequest);
            }
            ok(oauth(&h)?.put_app(ctx.actor()?, &provider, &svc).await?)
        }
        .await,
    )
}

/// A date (midnight UTC) or an RFC 3339 time.
fn parse_date(s: &str) -> Option<DateTime<Utc>> {
    if s.len() == 10
        && let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d")
    {
        return d.and_hms_opt(0, 0, 0).map(|t| t.and_utc());
    }
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

/// DELETE /api/admin/oauth-apps/{provider}.
pub async fn delete_oauth_app(
    State(h): State<Arc<Admin>>,
    Path(provider): Path<String>,
    ctx: Ctx,
) -> Response {
    ctx.reply(
        async {
            oauth(&h)?.delete_app(ctx.actor()?, &provider).await?;
            ok(Empty {})
        }
        .await,
    )
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct OAuthStartBody {
    /// Admins: whose upstream.
    #[serde(default, deserialize_with = "null_default")]
    user: String,
    /// Account name; default the address.
    #[serde(default, deserialize_with = "null_default")]
    name: String,
    /// Login hint.
    #[serde(default, deserialize_with = "null_default")]
    email: String,
    #[serde(default)]
    proxy: Option<ProxyBody>,
}

#[derive(Serialize)]
struct OAuthUrl {
    url: String,
}

/// POST /api/admin/upstreams/oauth/{provider}/start → {url}, the provider's
/// authorisation page. The browser comes back to /oauth/{provider}/callback, which
/// redirects to the admin's mailboxes page.
pub async fn start_oauth_upstream(
    State(h): State<Arc<Admin>>,
    Path(provider): Path<String>,
    ctx: Ctx,
) -> Response {
    ctx.reply(
        async {
            let in_: OAuthStartBody = if ctx.has_body() {
                ctx.json()?
            } else {
                OAuthStartBody::default()
            };
            let mut start = OAuthStart {
                owner: in_.user,
                ..Default::default()
            };
            if !in_.email.is_empty() {
                start.login_hint = valid_email(&in_.email)?;
            }
            if !in_.name.is_empty() {
                start.name = valid_name(&in_.name, &start.login_hint)?;
            }
            if let Some(p) = &in_.proxy {
                start.proxy = Some(valid_proxy(p)?);
            }
            let url = oauth(&h)?.start(ctx.principal()?, &provider, start).await?;
            ok(OAuthUrl { url })
        }
        .await,
    )
}

/// POST /api/admin/upstreams/{id}/reauth → {url} for OAuth upstreams. Password
/// upstreams are re-authorised with PATCH (new password).
pub async fn reauth_upstream(
    State(h): State<Arc<Admin>>,
    Path(id): Path<String>,
    ctx: Ctx,
) -> Response {
    ctx.reply(
        async {
            let o = oauth(&h)?;
            let ups = h
                .upstreams
                .as_deref()
                .ok_or(Error::Service(ServiceError::UpstreamNotFound))?;
            let p = ctx.principal()?;
            let up = ups.get(&p.user, &id).await?;
            let provider = o
                .provider_of_kind(&up.kind)
                .ok_or(Error::Service(ServiceError::UpstreamKindReadOnly))?;
            let url = o
                .start(
                    p,
                    &provider,
                    OAuthStart {
                        reauth: up.public_id,
                        ..Default::default()
                    },
                )
                .await?;
            ok(OAuthUrl { url })
        }
        .await,
    )
}

/// GET /oauth/{provider}/callback. The provider's redirect lands here in the admin's
/// browser; its session cookie (SameSite=Lax is sent on this top-level navigation) must
/// be the one that started the flow. It answers with a redirect to /admin/mailboxes/:
/// ?added=<id> for a new mailbox, ?reauthorized=<id> after re-authorisation,
/// ?oauthError=<msg>&code=<n> on failure.
pub async fn oauth_callback(
    State(h): State<Arc<Admin>>,
    Path(provider): Path<String>,
    ctx: Ctx,
) -> Response {
    let q: Vec<(String, String)> = ctx
        .parts
        .uri
        .query()
        .map(|q| form_urlencoded::parse(q.as_bytes()).into_owned().collect())
        .unwrap_or_default();
    if let Some(res) = admin_consent_answer(&q) {
        return admin_consent_callback(&ctx, res);
    }
    let Some(o) = h.oauth.as_deref() else {
        // The route is mounted only with the OAuth service.
        return ApiError::NOT_FOUND.into_response();
    };
    let mut p = None;
    if let Some(token) = cookieutil::cookie_value(&ctx.parts.headers, SESSION_COOKIE) {
        p = h.accounts.resolve_session(token).await.ok();
    }
    let res = o.callback(p.as_ref(), &provider, &q).await;
    let mut entry = AuditLog {
        id: 0,
        public_id: String::new(),
        actor_id: Some(String::new()),
        actor_email: Some(String::new()),
        method: ctx.parts.method.to_string(),
        path: ctx.parts.uri.path().to_owned(),
        params: Some(String::new()),
        status: i64::from(StatusCode::FOUND.as_u16()),
        code: 200,
        msg: Some("success".to_owned()),
        ip: Some(h.client_ip(&ctx)),
        trace_id: Some(ctx.trace_id().to_owned()),
        created_at: None,
    };
    if let Some(p) = &p {
        entry.actor_id = Some(p.user.public_id.clone());
        entry.actor_email = Some(p.user.email.clone());
    }
    let q = match res {
        Err(err) => {
            let e = callback_error(&ctx, &err);
            entry.code = i64::from(e.code);
            entry.msg = Some(e.msg.to_owned());
            vec![
                ("oauthError", e.msg.to_owned()),
                ("code", e.code.to_string()),
            ]
        }
        Ok(r) if r.created => {
            entry.params = Some(format!(
                r#"{{"upstream":"{}","created":true}}"#,
                r.account_id
            ));
            vec![("added", r.account_id)]
        }
        Ok(r) => {
            entry.params = Some(format!(r#"{{"upstream":"{}"}}"#, r.account_id));
            vec![("reauthorized", r.account_id)]
        }
    };
    if let Err(e) = h.audit.record(&mut entry).await {
        tracing::error!(trace_id = ctx.trace_id(), err = %e, "write audit log");
    }
    redirect(&q)
}

/// The public form of a callback failure.
fn callback_error(ctx: &Ctx, err: &ServiceError) -> ApiError {
    match err {
        // Go matches only its error table here, which has no rate-limit entry.
        ServiceError::RateLimited(_) => None,
        _ => err.api_error(),
    }
    .unwrap_or_else(|| {
        tracing::error!(trace_id = ctx.trace_id(), err = %err, "oauth callback failed");
        ApiError::INTERNAL_ERROR
    })
}

/// Ends a tenant admin's consent (the link in the OAuth app settings): a redirect to
/// /admin/mailboxes/ with ?adminConsent=granted, or ?oauthError=oauth_denied&code=40330.
/// Nothing is stored, so no session is needed: the admin who consents is usually not a
/// gateway user.
fn admin_consent_callback(ctx: &Ctx, res: Result<(), ServiceError>) -> Response {
    match res {
        Ok(()) => redirect(&[("adminConsent", "granted".to_owned())]),
        Err(err) => {
            let e = callback_error(ctx, &err);
            redirect(&[
                ("oauthError", e.msg.to_owned()),
                ("code", e.code.to_string()),
            ])
        }
    }
}

/// A 302 to /admin/mailboxes/ with the query `q` (keys sorted), answered the way Go's
/// `http.Redirect` answers a GET.
fn redirect(q: &[(&str, String)]) -> Response {
    let mut pairs = q.to_vec();
    pairs.sort_by(|a, b| a.0.cmp(b.0));
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    let url = format!("/admin/mailboxes/?{query}");
    let body = format!("<a href=\"{}\">Found</a>.\n\n", html_escape(&url));
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = StatusCode::FOUND;
    let hdr = resp.headers_mut();
    hdr.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    hdr.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&url) {
        hdr.insert(LOCATION, v);
    }
    resp
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '\'' => out.push_str("&#39;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            c => out.push(c),
        }
    }
    out
}
