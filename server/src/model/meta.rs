use super::GoTime;

/// Internal bookkeeping that is never edited in the admin, such as the master key
/// version and its check value.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Meta {
    pub key: String,
    pub value: String,
    pub updated_at: Option<GoTime>,
}

impl Meta {
    pub const TABLE: &str = "meta";
}

pub const META_MASTER_KEY_VERSION: &str = "master_key_version";
pub const META_MASTER_KEY_CHECK: &str = "master_key_check";

/// One admin-editable configuration value, stored as JSON. Keys are grouped by prefix
/// (site., security., oauth., proxy., sync., limits.) and registered with their type and
/// default in `service::settings`; business code never reads this table directly.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Setting {
    pub key: String,
    /// JSON, or the sealed text of a secret setting.
    pub value: String,
    pub updated_at: Option<GoTime>,
    /// Public id of the admin who changed it.
    pub updated_by: Option<String>,
}

impl Setting {
    pub const TABLE: &str = "settings";
}
