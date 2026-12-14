//! An in-memory stand-in for one Gmail account: an IMAP server with the
//! X-GM-EXT-1 subset the gateway relies on, and a Gmail API stand-in
//! (users.messages.send, settings.sendAs.list, profile). Test code only
//! (feature `test-support`).
//!
//! The IMAP side models Gmail's label store: every message lives once, folders
//! are views over labels, and each folder numbers its messages with its own
//! UIDs. That is what makes the jmap-perl#125 traps reproducible:
//!
//!   - A UID only means something in the folder it came from. After APPEND to
//!     [Gmail]/Drafts, APPENDUID's UID may well exist in [Gmail]/All Mail as a
//!     different message; the message has to be found there by X-GM-MSGID.
//!   - Labels with spaces must be quoted. STORE +X-GM-LABELS (Work Projects)
//!     adds the two labels "Work" and "Projects", exactly as Gmail does.
//!   - The \Draft message flag and the \Drafts folder are one thing: a message
//!     is in [Gmail]/Drafts exactly when it has \Draft, and X-GM-LABELS lists
//!     "\\Draft".
//!
//! Supported: CAPABILITY, ID, NAMESPACE, ENABLE (CONDSTORE), LOGIN,
//! AUTHENTICATE (PLAIN, XOAUTH2 with SASL-IR), LIST / XLIST (SPECIAL-USE,
//! RETURN (SPECIAL-USE STATUS)), STATUS, SELECT / EXAMINE (CONDSTORE), CREATE,
//! DELETE, RENAME, APPEND (APPENDUID), [UID] FETCH (UID FLAGS INTERNALDATE
//! RFC822.SIZE ENVELOPE BODY[...] RFC822 MODSEQ X-GM-MSGID X-GM-THRID
//! X-GM-LABELS, CHANGEDSINCE), [UID] STORE (FLAGS, X-GM-LABELS, .SILENT),
//! [UID] SEARCH (common keys, MODSEQ, X-GM-RAW, X-GM-MSGID, X-GM-THRID,
//! X-GM-LABELS), [UID] COPY / MOVE (COPYUID), EXPUNGE, UID EXPUNGE, CLOSE,
//! UNSELECT, IDLE, NOOP, LOGOUT. `Options::object_id` adds OBJECTID (EMAILID,
//! THREADID, MAILBOXID), which real Gmail does not offer; Dovecot has no
//! OBJECTID either, so this is where gateway code for that tier gets exercised.
//!
//! Not supported: BODYSTRUCTURE, QRESYNC, NOTIFY, ESEARCH, COMPRESS, non-ASCII
//! folder names (modified UTF-7).

use std::sync::Arc;

mod api;
mod fetch;
mod header;
mod modify;
mod parse;
mod search;
mod server;
mod session;
mod store;

#[cfg(test)]
mod api_tests;
#[cfg(test)]
mod tests;

pub use api::{Api, SendAs, Sent};
pub use server::{InterceptFn, Server};
pub use store::{
    ALL_MAIL, DRAFTS, IMPORTANT, INBOX, LABEL_DRAFT, LABEL_IMPORTANT, LABEL_INBOX, LABEL_SENT,
    LABEL_SPAM, LABEL_STARRED, LABEL_TRASH, Message, SENT_MAIL, SPAM, STARRED, TRASH,
};

use parse::{go_quote, quote};

/// Checks OAuth access tokens: the user a token belongs to, None when it is
/// unknown or expired. [`crate::pkg::oauthtest::Server`] implements it.
pub trait TokenValidator: Send + Sync {
    fn validate(&self, access_token: &str) -> Option<String>;
}

impl TokenValidator for crate::pkg::oauthtest::Server {
    fn validate(&self, access_token: &str) -> Option<String> {
        crate::pkg::oauthtest::Server::validate(self, access_token)
    }
}

/// Configure a [`Server`].
#[derive(Clone, Default)]
pub struct Options {
    /// The Gmail address; LOGIN and XOAUTH2 must name it. Default "user@gmail.test".
    pub account: String,
    /// Enables LOGIN and AUTHENTICATE PLAIN (an app password). Empty disables them.
    pub password: String,
    /// Enables AUTHENTICATE XOAUTH2. None rejects every token.
    pub tokens: Option<Arc<dyn TokenValidator>>,
    /// Adds RFC 8474 OBJECTID, which real Gmail does not have.
    pub object_id: bool,
    /// Leaves \Draft out of FETCH FLAGS outside [Gmail]/Drafts, as real Gmail
    /// does for drafts seen from All Mail: there the draft shows only in
    /// X-GM-LABELS. Off by default.
    pub hide_draft_flag: bool,
    /// Makes UID commands leave new messages of the selected folder
    /// unannounced, as Gmail does at times: a session that selected a folder
    /// before another connection appended to it finds nothing at the new UID
    /// until NOOP (or a plain command) delivers the EXISTS. Off by default.
    pub lazy_exists: bool,
}

/// What the fixture methods of [`Server`] report.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An unknown (or unselectable) folder name.
    #[error("gmailtest: no such folder: {0:?}")]
    NoFolder(String),
}
