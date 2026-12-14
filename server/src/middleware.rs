//! HTTP middleware shared by the JMAP endpoints and the admin API.
//!
//! The gateway's root router gets [`common`]: [`logging`] outermost, then [`recover`].
//! The admin API router gets [`admin_api`]: [`audit::audit`] outermost, then
//! [`admin::require_json`]; routes that need a signed-in user add
//! [`admin::require_session`] as a route layer.

pub mod admin;
pub mod audit;

use std::any::Any;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::{HeaderValue, Method};
use http_body::{Frame, SizeHint};
use rust_web_utils::resputil;
use tokio_util::task::TaskTracker;
use tower_http::catch_panic::CatchPanicLayer;
use tracing::Instrument;

use crate::config::Config;
pub use crate::service::basic_auth::ClientIpFn;

pub use admin::{
    AuditActor, SESSION_COOKIE, SessionResolver, principal, require_json, require_session,
    set_audit_actor,
};
pub use audit::{AuditRecorder, AuditState, audit};

/// The request's trace id, in the request extensions; echoed as `X-Request-Id` and
/// logged as `trace_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceId(pub String);

/// The request's trace id, or "" outside [`logging`].
pub fn trace_id(ext: &http::Extensions) -> &str {
    ext.get::<TraceId>().map_or("", |t| t.0.as_str())
}

/// The client IP resolver for `cfg`: the direct peer (from `ConnectInfo`), or a
/// forwarded address when it comes from a trusted proxy. The server must be started
/// with `into_make_service_with_connect_info::<SocketAddr>()`.
pub fn client_ip_fn(cfg: Arc<Config>) -> ClientIpFn {
    Arc::new(move |parts: &http::request::Parts| {
        cfg.client_ip(&parts.headers, remote_addr(&parts.extensions))
    })
}

/// The direct peer, or 0.0.0.0:0 when the server does not record it (tests). IPv4
/// peers of the dual-stack listener arrive as `::ffff:a.b.c.d` and are returned as
/// plain IPv4, as Go reports them.
pub fn remote_addr(ext: &http::Extensions) -> SocketAddr {
    ext.get::<ConnectInfo<SocketAddr>>()
        .map_or(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)), |c| {
            SocketAddr::new(c.0.ip().to_canonical(), c.0.port())
        })
}

/// Wraps the gateway's root router: [`logging`] outermost, then [`recover`].
pub fn common<S>(router: Router<S>, client_ip: ClientIpFn) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router
        .layer(recover())
        .layer(axum::middleware::from_fn_with_state(client_ip, logging))
}

/// Wraps the admin API router: [`audit::audit`] outermost, then [`admin::require_json`].
pub fn admin_api<S>(router: Router<S>, audit_state: AuditState) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router
        .layer(axum::middleware::from_fn(require_json))
        .layer(axum::middleware::from_fn_with_state(audit_state, audit))
}

/// Assigns a trace id (echoed as `X-Request-Id`, carried by a span so every log line of
/// the request has `trace_id`) and writes one `request` line per request when the
/// response body ends, so EventSource streams are logged when they close.
pub async fn logging(State(client_ip): State<ClientIpFn>, req: Request, next: Next) -> Response {
    let id = new_trace_id();
    let (mut parts, body) = req.into_parts();
    let ip = client_ip(&parts);
    let method = parts.method.clone();
    let path = parts.uri.path().to_owned();
    parts.extensions.insert(TraceId(id.clone()));
    let start = Instant::now();
    let span = tracing::info_span!("request", trace_id = %id);
    let mut resp = next
        .run(Request::from_parts(parts, body))
        .instrument(span)
        .await;
    if let Ok(v) = HeaderValue::from_str(&id) {
        resp.headers_mut().insert("x-request-id", v);
    }
    let line = AccessLog {
        trace_id: id,
        method,
        path,
        status: resp.status().as_u16(),
        start,
        ip,
    };
    resp.map(|inner| Body::new(LoggedBody { inner, _line: line }))
}

/// Runs the rest of the chain as a task on `tasks` and waits for it. hyper drops the
/// handler when the client hangs up; an admin write cut there would leave its
/// follow-up undone (an upstream row deleted but its runner still syncing, a batch of
/// metrics taken out of memory and never written). As in Go, the handler runs to the
/// end and only the response is lost. Wait on `tasks` at shutdown.
///
/// Not for streaming routes: their work is the response body.
pub async fn run_to_completion(
    State(tasks): State<TaskTracker>,
    req: Request,
    next: Next,
) -> Response {
    let task = tasks.spawn(next.run(req).instrument(tracing::Span::current()));
    match task.await {
        Ok(resp) => resp,
        // Re-raised so [`recover`] answers and logs it as for any handler.
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        // Cancelled only when the runtime shuts down; nobody reads the answer.
        Err(_) => Response::new(Body::empty()),
    }
}

/// Turns a panic into a 500 response and logs it. The panic hook installed by
/// `bootutil` logs the location (and the backtrace with `RUST_BACKTRACE`) in the same
/// request span.
pub fn recover() -> CatchPanicLayer<fn(Box<dyn Any + Send + 'static>) -> Response> {
    CatchPanicLayer::custom(on_panic as fn(Box<dyn Any + Send + 'static>) -> Response)
}

fn on_panic(v: Box<dyn Any + Send + 'static>) -> Response {
    let msg = v
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| v.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".to_owned());
    // Runs inside the request span, so the line carries trace_id.
    tracing::error!(panic = %msg, "panic");
    resputil::fail_status(500, 50000, "internal_error").into_response()
}

fn new_trace_id() -> String {
    let mut b = [0u8; 8];
    // The OS random source failing leaves zeros; a trace id is not a secret.
    let _ = getrandom::fill(&mut b);
    hex::encode(b)
}

struct AccessLog {
    trace_id: String,
    method: Method,
    path: String,
    status: u16,
    start: Instant,
    ip: String,
}

impl Drop for AccessLog {
    fn drop(&mut self) {
        tracing::info!(
            trace_id = %self.trace_id,
            method = %self.method,
            path = %self.path,
            status = self.status,
            duration_ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX),
            ip = %self.ip,
            "request"
        );
    }
}

/// A response body that writes the access log line when it is dropped (finished or
/// abandoned by the client).
struct LoggedBody {
    inner: Body,
    _line: AccessLog,
}

impl http_body::Body for LoggedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod middleware_test;
