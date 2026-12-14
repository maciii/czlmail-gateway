use axum::body::Body;
use axum::response::Response;
use http::{HeaderValue, StatusCode, header};
use serde::Serialize;

use super::{Server, UpstreamError};

/// Request-level error types (RFC 8620 §3.6.1) and the gateway's own.
pub const PROBLEM_UNKNOWN_CAPABILITY: &str = "urn:ietf:params:jmap:error:unknownCapability";
pub const PROBLEM_NOT_JSON: &str = "urn:ietf:params:jmap:error:notJSON";
pub const PROBLEM_NOT_REQUEST: &str = "urn:ietf:params:jmap:error:notRequest";
pub const PROBLEM_LIMIT: &str = "urn:ietf:params:jmap:error:limit";
pub const PROBLEM_NO_UPSTREAM: &str = "https://czl.net/jmap/gateway/no-upstream";
pub const PROBLEM_UPSTREAM: &str = "https://czl.net/jmap/gateway/upstream-unavailable";
const PROBLEM_BLANK: &str = "about:blank";

/// An RFC 7807 problem details object. Besides the standard members it carries
/// the gateway's numeric code and snake_case identifier.
#[derive(Debug, Clone, Serialize)]
pub struct Problem {
    #[serde(rename = "type")]
    pub type_: String,
    pub status: u16,
    pub detail: String,
    pub code: i64,
    pub msg: String,
    /// Names the exceeded limit for PROBLEM_LIMIT.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub limit: String,
    /// Tells the user where to add a mailbox (no-upstream).
    #[serde(rename = "adminUrl", skip_serializing_if = "String::is_empty")]
    pub admin_url: String,
    /// Describes the unavailable upstream (upstream-unavailable).
    #[serde(rename = "czlUpstream", skip_serializing_if = "Option::is_none")]
    pub upstream: Option<UpstreamError>,
}

impl Server {
    /// Answers with p and logs it with the request's trace id, so a client's
    /// "HTTP 400" can be matched to its cause in the gateway log. 401 is logged at
    /// debug only: clients probe without credentials and reconnect often. The
    /// detail names limits, capabilities and parse positions, never message content.
    pub(crate) fn problem(&self, parts: &http::request::Parts, p: Problem) -> Response {
        let trace_id = self.trace_id(&parts.extensions);
        let limit = (!p.limit.is_empty()).then_some(p.limit.as_str());
        if p.status == StatusCode::UNAUTHORIZED.as_u16() {
            tracing::debug!(trace_id = %trace_id, method = %parts.method, path = %parts.uri.path(),
                status = p.status, code = p.code, "type" = %p.type_, detail = %p.detail, limit, "jmap problem");
        } else {
            tracing::info!(trace_id = %trace_id, method = %parts.method, path = %parts.uri.path(),
                status = p.status, code = p.code, "type" = %p.type_, detail = %p.detail, limit, "jmap problem");
        }
        problem_body(&p)
    }
}

pub(crate) fn problem_body(p: &Problem) -> Response {
    let mut body = serde_json::to_vec(p).unwrap_or_default();
    body.push(b'\n');
    let mut r = Response::new(Body::from(body));
    *r.status_mut() = StatusCode::from_u16(p.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn problem(type_: &str, status: StatusCode, code: i64, msg: &str, detail: &str) -> Problem {
    Problem {
        type_: type_.to_string(),
        status: status.as_u16(),
        detail: detail.to_string(),
        code,
        msg: msg.to_string(),
        limit: String::new(),
        admin_url: String::new(),
        upstream: None,
    }
}

pub(crate) fn problem_unauthorized() -> Problem {
    problem(
        PROBLEM_BLANK,
        StatusCode::UNAUTHORIZED,
        40100,
        "unauthenticated",
        "Valid credentials are required.",
    )
}

pub(crate) fn problem_too_many_requests() -> Problem {
    problem(
        PROBLEM_BLANK,
        StatusCode::TOO_MANY_REQUESTS,
        42900,
        "too_many_requests",
        "Too many failed sign-in attempts; retry later.",
    )
}

pub(crate) fn problem_no_upstream(base_url: &str) -> Problem {
    Problem {
        admin_url: format!("{base_url}/admin/"),
        ..problem(
            PROBLEM_NO_UPSTREAM,
            StatusCode::FORBIDDEN,
            40301,
            "no_upstream",
            "No mailbox is connected to this gateway user yet.",
        )
    }
}

pub(crate) fn problem_not_json() -> Problem {
    problem(
        PROBLEM_NOT_JSON,
        StatusCode::BAD_REQUEST,
        40020,
        "not_json",
        "The request body is not valid JSON.",
    )
}

pub(crate) fn problem_not_request(detail: &str) -> Problem {
    problem(
        PROBLEM_NOT_REQUEST,
        StatusCode::BAD_REQUEST,
        40021,
        "not_request",
        detail,
    )
}

pub(crate) fn problem_unknown_capability(uri: &str) -> Problem {
    problem(
        PROBLEM_UNKNOWN_CAPABILITY,
        StatusCode::BAD_REQUEST,
        40022,
        "unknown_capability",
        &format!("Unsupported capability: {uri}"),
    )
}

pub(crate) fn problem_limit(limit: &str) -> Problem {
    Problem {
        limit: limit.to_string(),
        ..problem(
            PROBLEM_LIMIT,
            StatusCode::BAD_REQUEST,
            40023,
            "limit_exceeded",
            "The request exceeds a server limit.",
        )
    }
}

pub(crate) fn problem_bad_query(detail: &str) -> Problem {
    problem(
        PROBLEM_BLANK,
        StatusCode::BAD_REQUEST,
        40024,
        "invalid_query",
        detail,
    )
}

pub(crate) fn problem_upload_too_large() -> Problem {
    Problem {
        limit: "maxSizeUpload".to_string(),
        ..problem(
            PROBLEM_LIMIT,
            StatusCode::PAYLOAD_TOO_LARGE,
            41320,
            "upload_too_large",
            "The upload exceeds maxSizeUpload.",
        )
    }
}

pub(crate) fn problem_account_not_found() -> Problem {
    problem(
        PROBLEM_BLANK,
        StatusCode::NOT_FOUND,
        40420,
        "account_not_found",
        "The account does not exist.",
    )
}

pub(crate) fn problem_blob_not_found() -> Problem {
    problem(
        PROBLEM_BLANK,
        StatusCode::NOT_FOUND,
        40421,
        "blob_not_found",
        "The blob does not exist.",
    )
}

pub(crate) fn problem_upstream_unavailable(u: &UpstreamError) -> Problem {
    Problem {
        upstream: Some(u.clone()),
        ..problem(
            PROBLEM_UPSTREAM,
            StatusCode::SERVICE_UNAVAILABLE,
            50320,
            "upstream_unavailable",
            "The mailbox is temporarily unavailable.",
        )
    }
}

pub(crate) fn problem_internal() -> Problem {
    problem(
        PROBLEM_BLANK,
        StatusCode::INTERNAL_SERVER_ERROR,
        50000,
        "internal_error",
        "Internal server error.",
    )
}
