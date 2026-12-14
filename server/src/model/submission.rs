use super::GoTime;

/// One sent message (RFC 8621 §7), kept for seven days. The gateway sends at once, so
/// undoStatus is always final.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct EmailSubmission {
    pub id: i64,
    /// JMAP id.
    pub public_id: String,
    pub account_id: String,
    pub identity_id: String,
    pub email_id: String,
    pub thread_id: String,
    /// The JSON JMAP Envelope used.
    pub envelope: String,
    pub send_at: GoTime,
    /// "final".
    pub undo_status: String,
    /// The JSON map of recipient → JMAP DeliveryStatus.
    pub delivery_status: String,
    /// SHA-256 of the message as fetched, for the duplicate guard.
    pub content_hash: String,
    /// The delivered message's Message-ID (also for the guard).
    pub message_id: Option<String>,
    pub created_at: GoTime,
}

impl EmailSubmission {
    pub const TABLE: &str = "email_submissions";
}

/// The upstream's own address; follows `Upstream::email`.
pub const IDENTITY_PRIMARY: &str = "primary";
/// Registered by the user (admin or Identity/set).
pub const IDENTITY_ALIAS: &str = "alias";
/// Listed by the upstream (Gmail send-as).
pub const IDENTITY_PROVIDER: &str = "provider";

/// A From address of an account (RFC 8621 §6). The address may be `*@domain`: any
/// local part of that domain.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Identity {
    pub id: i64,
    /// JMAP id.
    pub public_id: String,
    pub account_id: String,
    pub source: String,
    /// The upstream's id of a provider identity (also its public id).
    pub provider_key: Option<String>,
    pub email: String,
    pub name: Option<String>,
    /// JSON [{name,email}] or empty.
    pub reply_to: Option<String>,
    /// JSON [{name,email}] or empty.
    pub bcc: Option<String>,
    pub text_signature: Option<String>,
    pub html_signature: Option<String>,
    pub created_at: Option<GoTime>,
    pub updated_at: Option<GoTime>,
}

impl Identity {
    pub const TABLE: &str = "identities";
}

/// A changelog entry of a gateway-stored JMAP type (EmailSubmission, Identity). States
/// are the account's latest `seq` of the type.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ObjectChange {
    pub seq: i64,
    pub account_id: String,
    #[sqlx(rename = "type")]
    pub type_: String,
    pub object_id: String,
    /// created, updated, destroyed.
    pub kind: String,
    pub created_at: GoTime,
}

impl ObjectChange {
    pub const TABLE: &str = "object_changes";
}

/// The oldest state of a type /changes can still answer from after old entries were
/// pruned.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ObjectChangeFloor {
    pub account_id: String,
    #[sqlx(rename = "type")]
    pub type_: String,
    pub min_seq: i64,
}

impl ObjectChangeFloor {
    pub const TABLE: &str = "object_change_floors";
}
