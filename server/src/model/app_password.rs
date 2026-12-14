use super::GoTime;

/// A per-device password for JMAP Basic authentication. The full value
/// (`czl_<prefix>_<secret>`) is shown once at creation; the row keeps the prefix for
/// lookup and an argon2id hash of the whole value. Revoking deletes the row.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct AppPassword {
    pub id: i64,
    pub public_id: String,
    pub user_id: i64,
    pub name: String,
    pub prefix: String,
    pub hash: String,
    pub last_used_at: Option<GoTime>,
    pub last_used_ip: Option<String>,
    pub created_at: Option<GoTime>,
}

impl AppPassword {
    pub const TABLE: &str = "app_passwords";
}
