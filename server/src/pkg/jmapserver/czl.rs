//! czlmail extensions to the Session.

use chrono::{DateTime, Timelike, Utc};
use serde::{Deserialize, Serialize, Serializer};

/// The session-level capability identifying a czlmail gateway.
pub const GATEWAY_CAPABILITY: &str = "https://czl.net/jmap/gateway";
/// The account-level capability describing the mailbox behind the account. It
/// lives on the account because clients drop unknown session-level capabilities
/// but keep account capabilities.
pub const UPSTREAM_CAPABILITY: &str = "https://czl.net/jmap/upstream";

/// The value of GATEWAY_CAPABILITY.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayInfo {
    pub version: String,
    /// Changes only when the gateway's extensions change incompatibly.
    #[serde(rename = "protocolVersion")]
    pub protocol_version: i64,
    #[serde(rename = "adminUrl")]
    pub admin_url: String,
}

/// Upstream statuses.
pub const UPSTREAM_OK: &str = "ok";
/// First import running; code 50310.
pub const UPSTREAM_SYNCING: &str = "syncing";
/// The user must sign in to the mailbox again; code 40110.
pub const UPSTREAM_AUTH_REQUIRED: &str = "authRequired";
/// The mailbox server fails or cannot be reached; code 50210, or 42910 when the provider throttles.
pub const UPSTREAM_UNREACHABLE: &str = "unreachable";
/// Paused by the user or an admin; code 42310.
pub const UPSTREAM_PAUSED: &str = "paused";

/// Codes reported with a non-ok upstream status.
pub const CODE_UPSTREAM_AUTH_REQUIRED: i64 = 40110;
pub const CODE_UPSTREAM_UNREACHABLE: i64 = 50210;
pub const CODE_UPSTREAM_SYNCING: i64 = 50310;
pub const CODE_UPSTREAM_RATE_LIMITED: i64 = 42910;
pub const CODE_UPSTREAM_PAUSED: i64 = 42310;

/// The value of UPSTREAM_CAPABILITY on an account. An account never disappears
/// from the Session because its upstream fails (the client would drop its
/// cache); its status changes instead, and with it the Session state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamInfo {
    /// The upstream type: "imap", "gmail", "microsoft".
    pub kind: String,
    pub status: String,
    /// When status last changed (UTC).
    #[serde(rename = "statusSince", serialize_with = "serialize_go_time")]
    pub status_since: DateTime<Utc>,
    /// The gateway error code for a non-ok status, null when ok.
    pub code: Option<i64>,
    /// Opens the gateway admin page that re-authorises this mailbox, null
    /// unless status is authRequired.
    #[serde(rename = "reauthUrl")]
    pub reauth_url: Option<String>,
    /// The first full import, null once it has finished.
    #[serde(rename = "initialSync")]
    pub initial_sync: Option<InitialSync>,
}

/// The progress of an upstream's first import, in messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitialSync {
    pub done: i64,
    pub total: i64,
}

/// Why an upstream cannot serve a call; methods return it through
/// `MethodError::server_unavailable` and blob sources return it directly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("upstream {status}")]
pub struct UpstreamError {
    pub status: String,
    pub code: i64,
}

/// Formats a time as Go's encoding/json does (RFC 3339 with nanoseconds,
/// trailing zeros trimmed), so the Session state hashes the same bytes.
pub(crate) fn go_time(t: &DateTime<Utc>) -> String {
    let mut s = t.format("%Y-%m-%dT%H:%M:%S").to_string();
    let nanos = t.nanosecond() % 1_000_000_000;
    if nanos != 0 {
        let frac = format!("{nanos:09}");
        s.push('.');
        s.push_str(frac.trim_end_matches('0'));
    }
    s.push('Z');
    s
}

fn serialize_go_time<S: Serializer>(t: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&go_time(t))
}
