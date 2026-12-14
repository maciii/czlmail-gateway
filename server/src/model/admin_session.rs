use super::GoTime;

/// A signed-in admin browser. The cookie carries a random token; only its SHA-256 is
/// stored, so a copy of the database cannot be used to sign in.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct AdminSession {
    pub id: i64,
    /// Hex SHA-256 of the cookie value.
    pub token_hash: String,
    pub user_id: i64,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: Option<GoTime>,
    pub last_seen_at: GoTime,
    /// Absolute limit; idle sessions end earlier.
    pub expires_at: GoTime,
}

impl AdminSession {
    pub const TABLE: &str = "admin_sessions";
}
