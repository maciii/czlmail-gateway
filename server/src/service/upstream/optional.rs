//! Optional capabilities. JMAP methods ask for them through the `as_*` methods
//! of [`super::Upstream`]; an upstream that does not implement one gets the
//! generic behaviour.

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use super::{Error, SearchQuery};
use crate::service::mailindex::States;

/// Implemented by upstreams whose emails can be in several mailboxes at once
/// (Gmail labels; Session maxMailboxesPerEmail is null). Email/set changes of
/// mailboxIds go here instead of `move_emails`: `add` and `remove` are mailbox
/// ids applied to every email. Moving to Trash keeps what is needed to restore
/// the email's mailboxes when it leaves Trash again.
#[async_trait]
pub trait MailboxSetter: Send + Sync {
    async fn set_mailboxes(
        &self,
        email_ids: &[String],
        add: &[String],
        remove: &[String],
    ) -> Result<States, Error>;
}

/// The part of an RFC 8621 FilterCondition a server can search in message
/// text; the caller evaluates mailbox, keyword and the rest from the index.
/// Empty fields are not set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchFilter {
    pub text: String,
    pub from: String,
    pub to: String,
    pub cc: String,
    pub bcc: String,
    pub subject: String,
    pub body: String,
    /// receivedAt bounds.
    pub before: Option<DateTime<Utc>>,
    pub after: Option<DateTime<Utc>>,
    pub min_size: i64,
    pub max_size: i64,
    pub has_attachment: Option<bool>,
    /// `[name]` or `[name, value]` conditions; a server that cannot search a
    /// header answers [`super::ErrorKind::Rejected`].
    pub header: Vec<Vec<String>>,
}

/// The [`SearchFilter`] of a per-folder [`SearchQuery`].
pub fn search_filter_of(q: &SearchQuery) -> SearchFilter {
    SearchFilter {
        text: q.text.join(" "),
        body: q.body.join(" "),
        bcc: q.bcc.join(" "),
        header: q.header.clone(),
        ..SearchFilter::default()
    }
}

/// Implemented by upstreams that search on the server (Gmail: X-GM-RAW). It
/// returns the ids of matching emails in the index, in no order.
#[async_trait]
pub trait TextSearcher: Send + Sync {
    async fn search_text(&self, f: &SearchFilter) -> Result<Vec<String>, Error>;
}

/// Goes with one message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SendOptions {
    /// The draft being sent, "" for none. After sending, the draft is removed
    /// and the sent message takes its Email id.
    pub draft_email_id: String,
    /// The email being answered, for the provider's conversation (Gmail
    /// threadId); "" lets the provider decide.
    pub in_reply_to_email_id: String,
}

/// A sent message as it is now in the index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SendResult {
    pub email_id: String,
    pub thread_id: String,
    pub states: States,
}

/// Implemented by upstreams that send through the provider's API instead of
/// SMTP (Gmail users.messages.send). Recipients come from the message's To /
/// Cc / Bcc headers (the API takes no envelope; Bcc is removed by the
/// provider). The provider stores the message in Sent itself: callers must
/// not append it.
#[async_trait]
pub trait MessageSender: Send + Sync {
    async fn send_message(&self, raw: &[u8], opts: &SendOptions) -> Result<SendResult, Error>;
}

/// One address the upstream may send as (RFC 8621 Identity).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    pub id: String,
    pub name: String,
    pub email: String,
    /// "" for none.
    pub reply_to: String,
    pub html_signature: String,
    pub may_delete: bool,
}

/// Implemented by upstreams that know their send-as addresses (Gmail
/// settings.sendAs.list). The list may be cached by the upstream; ids are
/// stable for an address.
#[async_trait]
pub trait IdentitySource: Send + Sync {
    async fn identities(&self) -> Result<Vec<Identity>, Error>;
}
