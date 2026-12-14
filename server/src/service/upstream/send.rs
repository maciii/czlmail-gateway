use std::collections::HashMap;
use std::error::Error as StdError;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use super::{BoxError, Error};
use crate::service::mailindex::States;

/// One message to deliver.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outgoing {
    /// The draft being sent (for logs and the Sent copy).
    pub email_id: String,
    /// The SMTP envelope.
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
    /// The message as delivered: Bcc removed, Message-ID and Date present.
    pub raw: Vec<u8>,
    /// Raw's Message-ID without angle brackets.
    pub message_id: String,
}

/// What the server answered for one RCPT TO.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecipientResult {
    pub accepted: bool,
    pub code: u16,
    /// The server's own text, for logs and the admin only.
    pub reply: String,
}

/// A delivery the SMTP server accepted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryResult {
    /// Recipients by envelope address, as given in [`Outgoing::rcpt_to`].
    pub recipients: HashMap<String, RecipientResult>,
    /// The server's final answer to the message data (admin only).
    pub reply: String,
}

/// Delivers mail over SMTP with an explicit envelope (the IMAP upstream,
/// through `imap::dial_smtp`); the Sent copy is then filed through
/// [`SentFiler`]. Upstreams that send through a provider API implement
/// [`super::MessageSender`] instead, which also files the Sent copy.
#[async_trait]
pub trait Sender: Send + Sync {
    async fn send(&self, msg: &Outgoing) -> Result<DeliveryResult, SendError>;
}

/// SMTP stages a [`SendError`] can come from.
pub const STAGE_CONNECT: &str = "connect"; // dial, greeting, EHLO, TLS, AUTH
pub const STAGE_MAIL: &str = "mail";
pub const STAGE_RCPT: &str = "rcpt";
pub const STAGE_DATA: &str = "data";

/// An SMTP reply other than the expected one (Go `textproto.Error`).
#[derive(Clone, Debug, Default, PartialEq, Eq, thiserror::Error)]
#[error("{code} {msg}")]
pub struct SmtpReply {
    pub code: u16,
    pub msg: String,
}

/// A delivery the server refused. `code` is the SMTP reply code (0 for network
/// failures); `reply` and `err` are the server's words, never shown to clients.
#[derive(Debug, Default)]
pub struct SendError {
    pub stage: &'static str,
    pub code: u16,
    pub reply: String,
    /// The recipients refused with a permanent (5xx) RCPT reply.
    pub rejected: HashMap<String, RecipientResult>,
    pub err: Option<BoxError>,
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.err {
            Some(e) => write!(f, "smtp {}: {e}", self.stage),
            None => write!(f, "smtp {}: {}", self.stage, self.reply),
        }
    }
}

impl StdError for SendError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.err.as_deref().map(|e| e as &(dyn StdError + 'static))
    }
}

impl SendError {
    /// Reports a 4xx reply worth retrying.
    pub fn temporary(&self) -> bool {
        (400..500).contains(&self.code)
    }
}

/// The reply code and text of an SMTP error ((0, "") when there is none).
pub fn smtp_code(err: &(dyn StdError + 'static)) -> (u16, String) {
    let mut cur = Some(err);
    while let Some(e) = cur {
        if let Some(r) = e.downcast_ref::<SmtpReply>() {
            return (r.code, r.msg.clone());
        }
        if let Some(r) = e.downcast_ref::<Error>()
            && let Some(r) = r.err.downcast_ref::<SmtpReply>()
        {
            return (r.code, r.msg.clone());
        }
        cur = e.source();
    }
    (0, String::new())
}

/// Sent-copy strategies of an upstream (model.Upstream.SentCopy).
///
/// Not decided yet: the next send waits for a server copy and remembers what
/// it saw.
pub const SENT_COPY_AUTO: &str = "auto";
/// The server does not keep sent mail; the draft is moved to Sent.
pub const SENT_COPY_GATEWAY: &str = "gateway";
/// The server saves its own copy; the draft is deleted and the server's copy
/// takes over the draft's Email id.
pub const SENT_COPY_SERVER: &str = "server";

/// How long the gateway waits for a server's own Sent copy.
pub const SENT_COPY_WAIT: Duration = Duration::from_secs(15);

/// How long after a timeout a late server copy still replaces the gateway's own.
pub const LATE_COPY_WINDOW: Duration = Duration::from_secs(3600);

/// Called with what the server did; see [`FileSentRequest::learned`].
pub type LearnedFn = Arc<dyn Fn(bool) + Send + Sync>;

/// Files a sent draft in the Sent mailbox, keeping its Email id.
#[derive(Clone, Default)]
pub struct FileSentRequest {
    pub draft_id: String,
    pub sent_mailbox_id: String,
    /// Of the delivered message, without angle brackets.
    pub message_id: String,
    /// [`SENT_COPY_GATEWAY`], [`SENT_COPY_SERVER`] or [`SENT_COPY_AUTO`].
    pub mode: String,
    /// Keywords to add and remove on the filed message ($draft off, $seen on, ...).
    pub add_keywords: Vec<String>,
    pub remove_keywords: Vec<String>,
    /// When set, what the gateway files as its own copy instead of moving the
    /// draft: the delivered bytes when they differ from the draft (the gateway
    /// added a Message-ID or Date), so Sent shows what was sent and a late
    /// server copy can still be matched by Message-ID.
    pub own_copy: Option<Vec<u8>>,
    /// Overrides [`SENT_COPY_WAIT`] (tests).
    pub wait: Option<Duration>,
    /// Called with what the server did when `mode` is auto, and again with
    /// true if a server copy turns up after the gateway filed its own.
    pub learned: Option<LearnedFn>,
}

impl std::fmt::Debug for FileSentRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileSentRequest")
            .field("draft_id", &self.draft_id)
            .field("sent_mailbox_id", &self.sent_mailbox_id)
            .field("message_id", &self.message_id)
            .field("mode", &self.mode)
            .field("own_copy", &self.own_copy.as_ref().map(Vec::len))
            .field("wait", &self.wait)
            .finish_non_exhaustive()
    }
}

/// Says how the message was filed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileSentResult {
    /// True when the server's own copy now carries the Email id.
    pub server_copy: bool,
    pub states: States,
}

/// Implemented by upstreams that can make the sent message the one Sent copy
/// under the draft's Email id.
#[async_trait]
pub trait SentFiler: Send + Sync {
    /// Announces the draft before it is sent, so a sync round that sees the
    /// server's copy first binds it instead of creating a new email. The
    /// returned function undoes it when sending fails.
    fn prepare_sent(
        &self,
        draft_id: &str,
        sent_mailbox_id: &str,
        message_id: &str,
    ) -> Box<dyn FnOnce() + Send>;
    async fn file_sent(&self, req: FileSentRequest) -> Result<FileSentResult, Error>;
}

/// Sends a test message to the upstream's own address and reports whether the
/// server stored a copy in Sent within `wait`. The test message is removed
/// from Sent (and from the inbox when it arrived) afterwards.
#[async_trait]
pub trait SentCopyTester: Send + Sync {
    async fn test_sent_copy(&self, wait: Duration) -> Result<bool, Error>;
}
