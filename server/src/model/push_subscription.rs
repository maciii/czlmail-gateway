use super::GoTime;

/// A JMAP PushSubscription (RFC 8620 §7.2) of a gateway user. `url` and `auth` are
/// sealed with the master key (purpose push-key): together with the public `p256dh`
/// they let anyone send notifications to the device.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct PushSubscription {
    pub id: i64,
    /// The JMAP id.
    pub public_id: String,
    pub user_public_id: String,
    /// App password public id.
    pub credential_id: String,
    pub device_client_id: String,
    /// Sealed.
    pub url: String,
    /// base64url; empty without keys.
    pub p256dh: Option<String>,
    /// Sealed; empty without keys.
    pub auth: Option<String>,
    pub verification_code: String,
    pub verified: bool,
    pub expires: GoTime,
    /// JSON: null = all types.
    pub types: String,
    /// JSON: accountId → EmailPushConfig, or null.
    pub email_push: String,
    pub created_at: Option<GoTime>,
    pub updated_at: Option<GoTime>,
}

impl PushSubscription {
    pub const TABLE: &str = "push_subscriptions";
}
