use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use serde::Deserialize;

use super::admin::{AuditActor, is_safe_method};
use super::{ClientIpFn, trace_id};
use crate::model::AuditLog;
use crate::service::audit::Audit;
use crate::service::audit_mask::mask_params;
use crate::service::errors::Error as ServiceError;

/// Admin request bodies are small JSON objects.
const MAX_ADMIN_BODY: usize = 64 << 10;
/// Write responses are single small objects; enough to read code and msg.
const MAX_CAPTURED_OUT: usize = 16 << 10;

/// Stores audit entries.
#[async_trait]
pub trait AuditRecorder: Send + Sync {
    async fn record(&self, e: &mut AuditLog) -> Result<(), ServiceError>;
}

#[async_trait]
impl AuditRecorder for Audit {
    async fn record(&self, e: &mut AuditLog) -> Result<(), ServiceError> {
        Audit::record(self, e).await
    }
}

/// What [`audit`] needs.
#[derive(Clone)]
pub struct AuditState {
    pub recorder: Arc<dyn AuditRecorder>,
    pub client_ip: ClientIpFn,
}

#[derive(Deserialize)]
struct CodeMsg {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    msg: String,
}

/// Records every admin write request: who, which endpoint, the masked body, and the
/// response status, code and msg. The response body itself is never stored. Bodies
/// over 64 KiB reach the handler as a read error.
pub async fn audit(State(st): State<AuditState>, req: Request, next: Next) -> Response {
    if is_safe_method(req.method()) {
        return next.run(req).await;
    }
    let (mut parts, body) = req.into_parts();
    let (body, read_ok) = match Limited::new(body, MAX_ADMIN_BODY).collect().await {
        Ok(c) => {
            let b = c.to_bytes();
            (b.clone(), Body::from(b))
        }
        Err(e) => {
            let err = std::io::Error::other(e.to_string());
            (
                Bytes::new(),
                Body::from_stream(futures_util::stream::once(
                    async move { Err::<Bytes, _>(err) },
                )),
            )
        }
    };
    let actor = AuditActor::default();
    parts.extensions.insert(actor.clone());
    let method = parts.method.to_string();
    let path = parts.uri.path().to_owned();
    let ip = (st.client_ip)(&parts);
    let trace = trace_id(&parts.extensions).to_owned();

    let resp = next.run(Request::from_parts(parts, read_ok)).await;

    // Write responses are small; buffer the body to read code and msg, then pass it on.
    let (rparts, rbody) = resp.into_parts();
    let status = rparts.status.as_u16();
    let out = match rbody.collect().await {
        Ok(c) => c.to_bytes(),
        Err(e) => {
            tracing::error!(trace_id = %trace, err = %e, "read admin response");
            Bytes::new()
        }
    };
    let captured = &out[..out.len().min(MAX_CAPTURED_OUT)];
    let (code, msg) = match serde_json::from_slice::<CodeMsg>(captured) {
        Ok(r) => (r.code, r.msg),
        Err(_) => (i64::from(status) * 100, String::new()),
    };
    let user = actor.take();
    let mut entry = AuditLog {
        id: 0,
        public_id: String::new(),
        actor_id: Some(
            user.as_ref()
                .map(|u| u.public_id.clone())
                .unwrap_or_default(),
        ),
        actor_email: Some(user.map(|u| u.email).unwrap_or_default()),
        method,
        path,
        params: Some(mask_params(&body)),
        status: i64::from(status),
        code,
        msg: Some(truncate(&msg, 64).to_owned()),
        ip: Some(ip),
        trace_id: Some(trace.clone()),
        created_at: None,
    };
    if let Err(e) = st.recorder.record(&mut entry).await {
        tracing::error!(trace_id = %trace, err = %e, "write audit log");
    }
    Response::from_parts(rparts, Body::from(out))
}

/// At most `n` bytes of `s`, cut at a character boundary.
fn truncate(s: &str, n: usize) -> &str {
    if s.len() <= n {
        return s;
    }
    let mut cut = n;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    &s[..cut]
}
