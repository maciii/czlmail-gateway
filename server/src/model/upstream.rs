use super::GoTime;

pub const UPSTREAM_KIND_IMAP: &str = "imap";
pub const UPSTREAM_KIND_GMAIL: &str = "gmail";
pub const UPSTREAM_KIND_MICROSOFT: &str = "microsoft";

/// Use the global default (setting proxy.default).
pub const PROXY_FOLLOW: &str = "follow";
/// Always connect directly.
pub const PROXY_NONE: &str = "none";
/// `proxy_url` + `proxy_password_sealed`.
pub const PROXY_CUSTOM: &str = "custom";

/// One mailbox a user connected. `public_id` is its JMAP accountId; it stays the same
/// for the upstream's whole life (also across re-authorisation). Its index lives in
/// `data/upstreams/<public_id>.sqlite`.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Upstream {
    pub id: i64,
    pub public_id: String,
    pub user_id: i64,
    pub kind: String,
    /// Shown as the account name.
    pub name: String,
    /// The mailbox address.
    pub email: String,

    pub imap_host: Option<String>,
    pub imap_port: Option<i64>,
    /// tls, starttls, plain.
    pub imap_tls: Option<String>,
    pub imap_username: Option<String>,
    pub smtp_host: Option<String>,
    pub smtp_port: Option<i64>,
    pub smtp_tls: Option<String>,
    /// Empty: same as IMAP.
    pub smtp_username: Option<String>,

    /// Sealed with purpose upstream-secret, AAD (upstreams, public_id, column).
    pub password_sealed: Option<String>,
    /// Empty: same as IMAP.
    pub smtp_password_sealed: Option<String>,
    /// The OAuth token set of gmail / microsoft upstreams.
    pub oauth_token_sealed: Option<String>,

    /// Default "follow".
    pub proxy_mode: String,
    /// socks5://[user@]host:port, without password.
    pub proxy_url: Option<String>,
    /// Purpose proxy-secret.
    pub proxy_password_sealed: Option<String>,

    pub paused: bool,
    pub is_default: bool,
    /// `email` is only the OAuth sign-in name (`imap_username`) and the mailbox's own
    /// address is not known yet. The gateway looks for it in the synced mail; setting
    /// the email in the admin clears it.
    pub address_pending: bool,

    /// The last jmapserver upstream status, kept across restarts (default "syncing").
    pub status: String,
    pub status_code: Option<i64>,
    pub status_since: Option<GoTime>,
    /// The upstream's own error text, for the admin only.
    pub last_error: Option<String>,
    /// JSON upstream capabilities seen at the last connection test or connection.
    pub server_caps: Option<String>,
    /// How sent mail reaches the Sent folder: auto (not known yet), gateway (the
    /// gateway files the draft) or server (the server saves its own copy).
    pub sent_copy: String,

    pub created_at: Option<GoTime>,
    pub updated_at: Option<GoTime>,
}

impl Upstream {
    pub const TABLE: &str = "upstreams";
}
