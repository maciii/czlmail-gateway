use super::GoTime;

/// The OAuth client a site admin registered with a provider (Google Cloud, Microsoft
/// Entra). One row per provider; without it that provider's mailboxes cannot be added.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct OAuthApp {
    /// The OAuth provider name.
    pub provider: String,
    pub client_id: String,
    /// Purpose oauth-client, AAD (oauth_apps, provider, client_secret_sealed).
    pub client_secret_sealed: Option<String>,
    /// Microsoft's directory ("common", "organizations" or a tenant id).
    pub tenant: Option<String>,
    /// When a Microsoft client secret stops working (they expire after at most
    /// 24 months); the admin is warned before.
    pub secret_expires_at: Option<GoTime>,
    /// User public id.
    pub updated_by: Option<String>,
    pub created_at: Option<GoTime>,
    pub updated_at: Option<GoTime>,
}

impl OAuthApp {
    pub const TABLE: &str = "oauth_apps";
}
