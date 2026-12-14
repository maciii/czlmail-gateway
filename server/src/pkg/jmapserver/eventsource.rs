use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::Response;
use bytes::Bytes;
use http::{HeaderValue, header};
use serde::Serialize;
use tokio::time::{Instant, Interval};

use super::blob_http::query_get;
use super::bus::{Changes, SubscriptionGuard};
use super::problem::problem_bad_query;
use super::{Server, go_marshal};

/// Caps the heartbeat interval a client may ask for.
const MAX_PING: u64 = 300;

#[derive(Serialize)]
pub(crate) struct StateChange<'a> {
    #[serde(rename = "@type")]
    pub(crate) type_: &'static str,
    pub(crate) changed: &'a Changes,
}

/// Serves GET /jmap/eventsource?types=&closeafter=&ping= (RFC 8620 §7.3).
pub(crate) async fn event_source(State(s): State<Arc<Server>>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let user_id = match s.authenticate(&parts).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let q = parts.uri.query();
    let types = parse_types(&query_get(q, "types"));
    let close_after = query_get(q, "closeafter");
    if !close_after.is_empty() && close_after != "state" && close_after != "no" {
        return s.problem(&parts, problem_bad_query("closeafter must be state or no"));
    }
    let ping = match parse_ping(&query_get(q, "ping")) {
        Ok(p) => p,
        Err(e) => return s.problem(&parts, problem_bad_query(e)),
    };

    let guard = s.bus.subscribe(&user_id, types);
    let tick = (ping > 0).then(|| {
        let period = Duration::from_secs(ping);
        tokio::time::interval_at(Instant::now() + period, period)
    });
    let stream = Stream {
        guard,
        tick,
        ping,
        close_after_state: close_after == "state",
        finished: false,
    };
    let body = futures_util::stream::unfold(stream, |mut st| async move {
        let event = st.next().await?;
        Some((Ok::<Bytes, Infallible>(event), st))
    });

    let mut r = Response::new(Body::from_stream(body));
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store"),
    );
    // nginx: do not buffer the stream.
    h.insert("X-Accel-Buffering", HeaderValue::from_static("no"));
    r
}

/// One open stream; dropping it (the client went away) unsubscribes.
struct Stream {
    guard: SubscriptionGuard,
    tick: Option<Interval>,
    ping: u64,
    close_after_state: bool,
    finished: bool,
}

impl Stream {
    async fn next(&mut self) -> Option<Bytes> {
        if self.finished {
            return None;
        }
        let sub = Arc::clone(&self.guard.sub);
        loop {
            tokio::select! {
                _ = sub.done.cancelled() => return None,
                _ = tick(&mut self.tick) => {
                    return Some(event("ping", &format!(r#"{{"interval":{}}}"#, self.ping)));
                }
                _ = sub.notify.notified() => {
                    let c = sub.take();
                    if c.is_empty() {
                        continue;
                    }
                    let data = go_marshal(&StateChange { type_: "StateChange", changed: &c }).unwrap_or_default();
                    self.finished = self.close_after_state;
                    return Some(event("state", &String::from_utf8_lossy(&data)));
                }
            }
        }
    }
}

async fn tick(t: &mut Option<Interval>) {
    match t {
        Some(t) => {
            t.tick().await;
        }
        None => std::future::pending().await,
    }
}

fn event(event: &str, data: &str) -> Bytes {
    Bytes::from(format!("event: {event}\ndata: {data}\n\n"))
}

/// Reads the comma-separated type list; "*" or empty means all types.
fn parse_types(raw: &str) -> Option<HashSet<String>> {
    if raw.is_empty() {
        return None;
    }
    let mut types = HashSet::new();
    for t in raw.split(',') {
        let t = t.trim();
        if t == "*" {
            return None;
        }
        if !t.is_empty() {
            types.insert(t.to_string());
        }
    }
    Some(types)
}

fn parse_ping(raw: &str) -> Result<u64, &'static str> {
    if raw.is_empty() {
        return Ok(0);
    }
    match raw.parse::<i64>() {
        Ok(n) if n >= 0 => Ok((n as u64).min(MAX_PING)),
        _ => Err("ping must be a non-negative integer"),
    }
}
