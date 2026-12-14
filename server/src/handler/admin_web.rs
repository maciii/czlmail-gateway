use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use http::header::{CONTENT_TYPE, LOCATION, X_CONTENT_TYPE_OPTIONS};
use http::{HeaderValue, Method, StatusCode, Uri};
use rust_web_utils::nextstatic::{self, NextStatic};

use super::admin_errors::ApiError;

/// Where the admin pages live; the Next.js build uses it as basePath.
pub const ADMIN_WEB_PREFIX: &str = "/admin";

const NOT_INSTALLED: &str = "The admin web is not installed in this build (GATEWAY_WEB_DIR). The admin API is under /api/admin/.";

/// Serves the admin web build under /admin/; see [`new_admin_web`].
#[derive(Clone, Debug)]
pub struct AdminWeb {
    static_files: Option<NextStatic>,
}

/// Serves the admin web build in `root` under /admin/. The build is exported with
/// basePath /admin, so its files sit at the root of the directory and the prefix is
/// stripped before lookup. Without a build it answers 503 with a hint instead; the
/// flag says whether the build was found. Indexes the directory (blocking I/O), so
/// call it at startup.
pub fn new_admin_web(root: impl Into<PathBuf>) -> (AdminWeb, bool) {
    let cfg = nextstatic::Config {
        trailing_slash: true,
        api_prefixes: Some(Vec::new()),
        ..nextstatic::Config::new(root)
    };
    match NextStatic::new(cfg) {
        Ok(s) => (
            AdminWeb {
                static_files: Some(s),
            },
            true,
        ),
        Err(e) => {
            tracing::debug!(err = %e, "admin web not installed");
            (AdminWeb { static_files: None }, false)
        }
    }
}

impl AdminWeb {
    /// Answers one request under /admin.
    pub async fn handle(&self, req: Request) -> Response {
        let Some(static_files) = &self.static_files else {
            return plain_error(StatusCode::SERVICE_UNAVAILABLE, NOT_INSTALLED);
        };
        let p = req.uri().path();
        // nextstatic redirects to a trailing slash itself, but it would drop the prefix.
        if (req.method() == Method::GET || req.method() == Method::HEAD)
            && !p.ends_with('/')
            && path_ext(p).is_empty()
        {
            return redirect_keep_query(&req, &format!("{p}/"), StatusCode::PERMANENT_REDIRECT);
        }
        let (mut parts, body) = req.into_parts();
        parts.uri = strip_prefix(&parts.uri);
        static_files
            .handle(Request::from_parts(parts, body))
            .await
            .map(Body::new)
    }
}

/// Mounts the admin pages and the two redirects into the gateway's router: /admin and
/// everything below it, /setup (the setup link printed by earlier versions) and the
/// bare origin. Other methods on /setup and / get the JSON 404 like any unknown path.
pub fn mount<S>(router: Router<S>, web: AdminWeb) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let page = move |req: Request| {
        let web = web.clone();
        async move { web.handle(req).await }
    };
    router
        .route(ADMIN_WEB_PREFIX, any(page.clone()))
        .route("/admin/", any(page.clone()))
        .route("/admin/{*path}", any(page))
        .route("/setup", any(legacy_setup))
        .route("/", any(admin_home))
}

/// Sends the setup link printed by earlier versions (/setup?token=) to the admin's
/// setup page.
pub async fn legacy_setup(req: Request) -> Response {
    if !is_get(req.method()) {
        return ApiError::NOT_FOUND.into_response();
    }
    redirect_keep_query(&req, "/admin/setup/", StatusCode::FOUND)
}

/// Sends the bare origin to the admin.
pub async fn admin_home(req: Request) -> Response {
    if !is_get(req.method()) {
        return ApiError::NOT_FOUND.into_response();
    }
    redirect(&req, "/admin/".to_owned(), StatusCode::FOUND)
}

fn is_get(m: &Method) -> bool {
    m == Method::GET || m == Method::HEAD
}

/// The extension of the last path element, with the dot; "" if none.
fn path_ext(p: &str) -> &str {
    let last = p.rsplit('/').next().unwrap_or_default();
    last.rfind('.').map_or("", |i| &last[i..])
}

fn strip_prefix(uri: &Uri) -> Uri {
    let path = uri.path();
    let rest = path.strip_prefix(ADMIN_WEB_PREFIX).unwrap_or(path);
    let rest = if rest.is_empty() { "/" } else { rest };
    let pq = match uri.query() {
        Some(q) => format!("{rest}?{q}"),
        None => rest.to_owned(),
    };
    pq.parse().unwrap_or_else(|_| Uri::from_static("/"))
}

fn redirect_keep_query(req: &Request, to: &str, status: StatusCode) -> Response {
    let loc = match req.uri().query() {
        Some(q) => format!("{to}?{q}"),
        None => to.to_owned(),
    };
    redirect(req, loc, status)
}

/// A redirect: the Location, and for GET and HEAD a short HTML body.
fn redirect(req: &Request, loc: String, status: StatusCode) -> Response {
    let Ok(v) = HeaderValue::from_str(&loc) else {
        return ApiError::NOT_FOUND.into_response();
    };
    let body = if is_get(req.method()) {
        format!(
            "<a href=\"{}\">{}</a>.\n\n",
            html_escape(&loc),
            status.canonical_reason().unwrap_or_default()
        )
    } else {
        String::new()
    };
    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(LOCATION, v);
    if is_get(req.method()) {
        resp.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
    }
    resp
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}

/// A plain-text error: the message and a newline, not sniffable.
fn plain_error(status: StatusCode, msg: &str) -> Response {
    let mut resp = (status, format!("{msg}\n")).into_response();
    let h = resp.headers_mut();
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp
}

#[cfg(test)]
#[path = "admin_web_test.rs"]
mod admin_web_test;
