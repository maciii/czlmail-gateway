use super::GoTime;

/// One admin write request. `params` is a JSON summary of the request body with secret
/// fields masked; response bodies are never stored.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct AuditLog {
    pub id: i64,
    /// Time-ordered, used as the page cursor.
    pub public_id: String,
    /// User public id; empty before sign-in.
    pub actor_id: Option<String>,
    pub actor_email: Option<String>,
    pub method: String,
    pub path: String,
    pub params: Option<String>,
    /// HTTP status.
    pub status: i64,
    /// Response code.
    pub code: i64,
    pub msg: Option<String>,
    pub ip: Option<String>,
    pub trace_id: Option<String>,
    pub created_at: Option<GoTime>,
}

impl AuditLog {
    pub const TABLE: &str = "audit_logs";
}
