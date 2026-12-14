use super::GoTime;

/// The first user, created by the setup link; there is exactly one.
pub const ROLE_OWNER: &str = "owner";
pub const ROLE_ADMIN: &str = "admin";
pub const ROLE_USER: &str = "user";

/// A person who signs in to the gateway: to the admin with email + password, and from
/// czlmail with an app password. `id` never leaves the server; `public_id` does.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct User {
    pub id: i64,
    pub public_id: String,
    /// Lower-case.
    pub email: String,
    pub name: String,
    /// argon2id, admin sign-in only; never accepted for Basic.
    pub password_hash: String,
    pub role: String,
    pub disabled: bool,
    pub last_login_at: Option<GoTime>,
    pub created_at: Option<GoTime>,
    pub updated_at: Option<GoTime>,
}

impl User {
    pub const TABLE: &str = "users";

    /// Whether the user may manage users and settings.
    pub fn is_admin(&self) -> bool {
        self.role == ROLE_OWNER || self.role == ROLE_ADMIN
    }
}
