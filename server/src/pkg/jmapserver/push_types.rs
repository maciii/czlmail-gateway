//! Push (RFC 8620 §7.2) and new-mail push (draft-ietf-jmap-emailpush).

use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;

use super::{BoxError, BoxFuture};

/// Announced on the session (an empty object) and on every account that has
/// MAIL_CAPABILITY while push is enabled.
pub const EMAIL_PUSH_CAPABILITY: &str = "urn:ietf:params:jmap:emailpush";
/// RFC 8621's capability; new-mail push only applies to accounts that have it.
pub const MAIL_CAPABILITY: &str = "urn:ietf:params:jmap:mail";

/// Caps a subscription's expires, as Stalwart does; clients renew before it runs out.
pub const MAX_PUSH_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
/// How many subscriptions one user may hold (one per device and sign-in).
pub const MAX_PUSH_SUBSCRIPTIONS: usize = 32;
/// The plaintext budget of one push message. The CZL Connect relay puts the
/// ciphertext base64url-encoded into an APNs payload of at most 4096 bytes and
/// drops it when it does not fit, so the ciphertext must stay under about 2900
/// bytes; RFC 8291 adds 103 bytes (header, delimiter, tag) and the rest is
/// margin for the localized alert text.
pub const DEFAULT_MAX_PUSH_PAYLOAD: usize = 2600;
/// The account capability's maxFilterDepth.
pub(crate) const MAX_FILTER_DEPTH: usize = 4;

/// A stored subscription. The engine creates and changes it; a PushStore only
/// persists it.
#[derive(Debug, Clone, Default)]
pub struct PushSubscription {
    pub id: String,
    pub user_id: String,
    /// The credential (app password) the subscription was created with, when the
    /// Authenticator reports one; revoking it deletes the subscription.
    pub credential_id: String,
    pub device_client_id: String,
    pub url: String,
    /// p256dh (65-byte uncompressed point) and auth (16 bytes) are None when the
    /// client gave no keys; messages are then sent unencrypted.
    pub p256dh: Option<Vec<u8>>,
    pub auth: Option<Vec<u8>>,
    /// The code pushed in the PushVerification; verified is set once the client
    /// echoes it back. Nothing else is pushed before that.
    pub verification_code: String,
    pub verified: bool,
    pub expires: DateTime<Utc>,
    /// Limits StateChange pushes; None means all types, empty means none.
    pub types: Option<Vec<String>>,
    /// The emailpush configuration by accountId; None when unset.
    pub email_push: Option<BTreeMap<String, EmailPushConfig>>,
    pub created_at: DateTime<Utc>,
}

/// One account's entry in a subscription's emailPush.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailPushConfig {
    pub filter: Option<Box<RawValue>>,
    pub properties: Vec<String>,
    pub urgency: String,
}

/// Persists push subscriptions; the gateway keeps them in gateway.sqlite.
pub trait PushStore: Send + Sync {
    /// All of the user's subscriptions, expired ones included.
    fn list_push<'a>(
        &'a self,
        user_id: &'a str,
    ) -> BoxFuture<'a, Result<Vec<PushSubscription>, BoxError>>;
    fn create_push<'a>(&'a self, sub: &'a PushSubscription) -> BoxFuture<'a, Result<(), BoxError>>;
    /// Saves the mutable fields: verification_code, verified, expires, types, email_push.
    fn update_push<'a>(&'a self, sub: &'a PushSubscription) -> BoxFuture<'a, Result<(), BoxError>>;
    /// Deletes the user's subscriptions with the given ids; unknown ids are ignored.
    fn delete_push<'a>(
        &'a self,
        user_id: &'a str,
        ids: &'a [String],
    ) -> BoxFuture<'a, Result<(), BoxError>>;
    /// The users that have at least one subscription.
    fn push_users(&self) -> BoxFuture<'_, Result<Vec<String>, BoxError>>;
}

/// An RFC 8621 EmailAddress.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailAddress {
    pub name: String,
    pub email: String,
}

/// A message just delivered into an account, as the mail layer reports it to
/// `Server::new_mail`. Only deliveries count (a message synchronised in from the
/// upstream mailbox), never messages created through Email/set, Email/import or
/// IMAP APPEND by the user. The typed fields are what push filters look at;
/// email is the payload.
#[derive(Debug, Clone, Default)]
pub struct NewMail {
    pub account_id: String,
    pub mailbox_ids: Vec<String>,
    pub keywords: Vec<String>,
    pub from: Vec<EmailAddress>,
    pub to: Vec<EmailAddress>,
    pub cc: Vec<EmailAddress>,
    pub bcc: Vec<EmailAddress>,
    pub subject: String,
    /// The message's properties in the JSON shape of Email/get, keyed by
    /// property name; it must cover EMAIL_PUSH_PROPERTIES.
    pub email: BTreeMap<String, Value>,
    /// The account's Email state after this message was added; empty when unknown.
    pub state: String,
}

/// The Email properties a subscription may ask to be pushed.
pub const EMAIL_PUSH_PROPERTIES: &[&str] = &[
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
    "messageId",
    "inReplyTo",
    "references",
    "sender",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "subject",
    "sentAt",
    "hasAttachment",
    "preview",
];

/// The FilterCondition properties push filters support.
pub(crate) const EMAIL_PUSH_FILTER_CONDITIONS: &[&str] = &[
    "inMailbox",
    "inMailboxOtherThan",
    "hasKeyword",
    "notKeyword",
    "from",
    "to",
    "cc",
    "bcc",
    "subject",
];

/// What the mail layer needs from the server to report deliveries; `Server`
/// implements it.
pub trait NewMailNotifier: Send + Sync {
    fn new_mail(&self, user_id: &str, mails: Vec<NewMail>);
}

/// The account-level capability value.
pub(crate) fn email_push_account_capability() -> Result<Box<RawValue>, serde_json::Error> {
    #[derive(Serialize)]
    struct Cap {
        // EmailCount pushes are not supported.
        #[serde(rename = "countProperties")]
        count_properties: [&'static str; 0],
        #[serde(rename = "filterConditions")]
        filter_conditions: &'static [&'static str],
        #[serde(rename = "maxFilterDepth")]
        max_filter_depth: usize,
    }
    serde_json::value::to_raw_value(&Cap {
        count_properties: [],
        filter_conditions: EMAIL_PUSH_FILTER_CONDITIONS,
        max_filter_depth: MAX_FILTER_DEPTH,
    })
}
