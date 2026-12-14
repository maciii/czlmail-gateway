//! Rows of one upstream's own database (`data/upstreams/<accountId>.sqlite`), never of
//! gateway.sqlite. `service::mailindex` owns and migrates them.

use super::GoTime;

/// The single row (id 1) describing the index and its changelog.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct IndexMeta {
    pub id: i64,
    /// The first half of every state string: the index's creation time in Unix
    /// seconds, so a recreated index never accepts an old state.
    pub generation: i64,
    /// The last changelog sequence number handed out.
    pub seq: i64,
    /// The last seq of each type: the type's state.
    pub mailbox_seq: i64,
    pub email_seq: i64,
    pub thread_seq: i64,
    /// Changes since a state below it cannot be calculated (trimmed).
    pub min_seq: i64,
    /// Set once the first full import finished; before that there is no state.
    pub ready: bool,
    pub last_full_sync: Option<GoTime>,
    pub updated_at: Option<GoTime>,
}

impl IndexMeta {
    pub const TABLE: &str = "index_meta";
}

/// One upstream folder.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct IndexMailbox {
    pub id: String,
    /// Full IMAP name, decoded.
    pub name: String,
    pub delimiter: Option<String>,
    pub parent_id: Option<String>,
    /// JMAP role: inbox, sent, drafts, trash, junk, archive, all, flagged, important.
    pub role: Option<String>,
    /// JSON array of LIST attributes.
    pub attrs: Option<String>,
    pub no_select: Option<bool>,
    pub subscribed: Option<bool>,
    pub sort_order: Option<i64>,
    /// The OBJECTID MAILBOXID.
    pub upstream_id: Option<String>,
    /// Folders the engine syncs that are not JMAP mailboxes (Gmail's [Gmail]/All Mail,
    /// the source of the labels). Readers skip them and their memberships.
    pub hidden: bool,
    /// No IMAP folder of its own: memberships are derived from a source folder's
    /// messages (Gmail labels, the Archive mailbox), with the source folder's UID.
    #[sqlx(rename = "virtual")]
    pub virtual_: bool,
    /// The Gmail label a virtual mailbox stands for, as X-GM-LABELS shows it
    /// (\Inbox, \Sent, \Draft, Work/Projects); "" for Archive.
    pub label: Option<String>,
    // Sync point, committed with the index rows it covers.
    pub uid_validity: Option<u32>,
    pub uid_next: Option<u32>,
    pub highest_mod_seq: Option<i64>,
    // Last STATUS seen, for change detection.
    pub messages: Option<u32>,
    pub unseen: Option<u32>,
    /// The last time the folder was compared.
    pub synced_at: Option<GoTime>,
    /// The last time the folder had changes.
    pub changed_at: Option<GoTime>,
}

impl IndexMailbox {
    pub const TABLE: &str = "mailboxes";
}

/// One message. Address and list fields are JSON.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct IndexEmail {
    pub id: String,
    pub thread_id: String,
    /// The stable upstream key: "oid:<EMAILID>", "guid:<X-GUID>" or "".
    pub upstream_id: Option<String>,
    /// OBJECTID THREADID / X-GM-THRID.
    pub upstream_thread_id: Option<String>,
    /// Without angle brackets.
    pub message_id: Option<String>,
    /// JSON []string.
    pub in_reply_to: Option<String>,
    #[sqlx(rename = "refs")]
    pub references: Option<String>,
    pub subject: Option<String>,
    /// JSON [{name,email}].
    #[sqlx(rename = "from_addr")]
    pub from: Option<String>,
    pub sender: Option<String>,
    pub reply_to: Option<String>,
    #[sqlx(rename = "to_addr")]
    pub to: Option<String>,
    pub cc: Option<String>,
    pub bcc: Option<String>,
    pub sent_at: Option<GoTime>,
    pub received_at: GoTime,
    pub size: i64,
    pub preview: Option<String>,
    pub has_attachment: bool,
    /// JSON object {"$seen":true}.
    pub keywords: String,
    pub seen: bool,
    pub flagged: bool,
    pub draft: bool,
    pub answered: bool,
    /// JSON body part tree; paths are IMAP sections.
    pub body_structure: Option<String>,
    /// Set while the email has lost its membership during a sync round and may still be
    /// found elsewhere; readers treat a non-empty value as "not found".
    pub orphaned_from: Option<String>,
    /// The Gmail labels (JSON []string) an email had when the gateway moved it to
    /// Trash, restored when it leaves Trash again.
    pub trash_labels: Option<String>,
    pub created_at: Option<GoTime>,
}

impl IndexEmail {
    pub const TABLE: &str = "emails";
}

/// Places an email in a mailbox under a UID.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct IndexMembership {
    pub mailbox_id: String,
    pub uid: u32,
    pub email_id: String,
    pub mod_seq: Option<i64>,
}

impl IndexMembership {
    pub const TABLE: &str = "memberships";
}

/// The Message-IDs an email references, so a parent that arrives after its reply still
/// joins the reply's thread.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct IndexEmailRef {
    pub message_id: String,
    pub email_id: String,
}

impl IndexEmailRef {
    pub const TABLE: &str = "email_refs";
}

/// Keeps the body structure of a destroyed draft for a grace period, so its part blobs
/// still resolve from the mail cache: clients save a draft as create-new +
/// destroy-old and may reference the old one's parts afterwards.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct IndexDeletedDraft {
    pub email_id: String,
    /// "" when indexed without one.
    pub body_structure: String,
    pub deleted_at: GoTime,
}

impl IndexDeletedDraft {
    pub const TABLE: &str = "deleted_drafts";
}

/// One changelog entry.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct IndexChange {
    pub seq: i64,
    #[sqlx(rename = "type")]
    pub type_: String,
    pub object_id: String,
    /// created, updated, counts, destroyed.
    pub kind: String,
    pub created_at: GoTime,
}

impl IndexChange {
    pub const TABLE: &str = "changelog";
}
