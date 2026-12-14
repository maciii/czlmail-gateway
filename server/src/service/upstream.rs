//! What the gateway needs from one upstream mailbox and how it runs: the
//! [`Upstream`] trait, its configuration, error classes, and the runner that
//! drives sync, watching, backoff and the status state machine.
//!
//! Implementations live in submodules (imap; gmail and microsoft reuse imap with
//! their own authentication and dialect) and are found by kind through
//! [`new`] / [`probe`].
//!
//! Cancellation: every async method is cancelled by dropping its future (the
//! request ended, the session was torn down). A dropped IMAP command closes its
//! connection, which the pool then discards. Only [`Upstream::watch`], which
//! runs for the whole session, takes an explicit stop token so it can end IDLE
//! cleanly.

mod errors;
pub mod imap;
pub mod microsoft;
mod optional;
mod runner;
mod send;

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, PoisonError, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWrite;
use tokio_util::sync::CancellationToken;

use crate::pkg::netx;
use crate::service::mailindex::{self, States};

pub use errors::{
    BoxError, CODE_PROBE_AUTH, CODE_PROBE_PRIVATE, CODE_PROBE_PROXY, CODE_PROBE_REJECTED,
    CODE_PROBE_THROTTLED, CODE_PROBE_TLS, CODE_PROBE_UNREACHABLE, Error, ErrorKind, NotFound,
    classify, is_kind, probe_failure,
};
pub use optional::{
    Identity, IdentitySource, MailboxSetter, MessageSender, SearchFilter, SendOptions, SendResult,
    TextSearcher, search_filter_of,
};
pub use runner::{Events, Runner, Status, Timing};
pub use send::{
    DeliveryResult, FileSentRequest, FileSentResult, LATE_COPY_WINDOW, LearnedFn, Outgoing,
    RecipientResult, SENT_COPY_AUTO, SENT_COPY_GATEWAY, SENT_COPY_SERVER, SENT_COPY_WAIT,
    STAGE_CONNECT, STAGE_DATA, STAGE_MAIL, STAGE_RCPT, SendError, Sender, SentCopyTester,
    SentFiler, SmtpReply, smtp_code,
};

/// Kinds of upstream.
pub const KIND_IMAP: &str = "imap";
pub const KIND_GMAIL: &str = "gmail";
pub const KIND_MICROSOFT: &str = "microsoft";

/// One server of an upstream.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    /// `imapc::TLS_IMPLICIT`, `TLS_STARTTLS` or `TLS_NONE`.
    pub tls: String,
    pub username: String,
    pub password: String,
}

/// Returns a current OAuth access token. An [`Error`] of [`ErrorKind::Auth`]
/// means the grant is gone.
pub type AccessTokenFn = Arc<dyn Fn() -> BoxFuture<'static, Result<String, Error>> + Send + Sync>;
/// Tells the token source the server refused a token.
pub type TokenRejectedFn = Arc<dyn Fn(&str) + Send + Sync>;
/// Describes the account an OAuth grant was issued to, for logs.
pub type TokenOwnerFn = Arc<dyn Fn() -> String + Send + Sync>;
/// Called for every request sent to the upstream.
pub type OnRequestFn = Arc<dyn Fn() + Send + Sync>;

/// Everything an implementation needs to reach one upstream. Secrets are
/// already decrypted; `dialer` already carries the proxy and the
/// private-network guard.
#[derive(Clone)]
pub struct Config {
    pub account_id: String,
    pub kind: String,
    pub email: String,
    pub imap: Endpoint,
    pub smtp: Endpoint,
    pub dialer: Arc<dyn netx::Dial>,
    /// Returns a current OAuth access token for XOAUTH2 (gmail, microsoft).
    /// `None` for password upstreams.
    pub access_token: Option<AccessTokenFn>,
    /// Tells the token source the server refused the token, so the next
    /// `access_token` refreshes instead of returning it again.
    pub token_rejected: Option<TokenRejectedFn>,
    /// Describes the account the current OAuth grant was issued to (oid,
    /// email, preferred_username; never the token), for logging a refused
    /// sign-in next to the user name it used.
    pub token_owner: Option<TokenOwnerFn>,
    /// The provider's REST API root for OAuth kinds (the Gmail API sends mail
    /// and lists identities); it goes through `dialer` too.
    pub api_base: String,
    /// Called for every request sent to the upstream (an IMAP command, an HTTP
    /// call); the admin overview counts them. `None` for connection tests.
    pub on_request: Option<OnRequestFn>,
}

impl Config {
    /// A configuration with `dialer` and everything else empty.
    pub fn new(dialer: Arc<dyn netx::Dial>) -> Self {
        Self {
            account_id: String::new(),
            kind: String::new(),
            email: String::new(),
            imap: Endpoint::default(),
            smtp: Endpoint::default(),
            dialer,
            access_token: None,
            token_rejected: None,
            token_owner: None,
            api_base: String::new(),
            on_request: None,
        }
    }
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("account_id", &self.account_id)
            .field("kind", &self.kind)
            .field("email", &self.email)
            .field("imap", &(&self.imap.host, self.imap.port, &self.imap.tls))
            .field("smtp", &(&self.smtp.host, self.smtp.port, &self.smtp.tls))
            .field("oauth", &self.access_token.is_some())
            .finish_non_exhaustive()
    }
}

/// Records upstream activity for the admin overview (`metrics::Recorder`).
pub trait Metrics: Send + Sync {
    fn rate_limited(&self, account_id: &str);
    fn push_latency(&self, account_id: &str, d: Duration);
}

impl Metrics for crate::service::metrics::Recorder {
    fn rate_limited(&self, account_id: &str) {
        crate::service::metrics::Recorder::rate_limited(self, account_id);
    }

    fn push_latency(&self, account_id: &str, d: Duration) {
        crate::service::metrics::Recorder::push_latency(
            self,
            account_id,
            chrono::TimeDelta::from_std(d).unwrap_or(chrono::TimeDelta::MAX),
        );
    }
}

/// What the server offers, as reported by [`Upstream::probe`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    #[serde(rename = "condstore")]
    pub cond_store: bool,
    #[serde(rename = "qresync")]
    pub qresync: bool,
    pub idle: bool,
    pub notify: bool,
    #[serde(rename = "move")]
    pub move_: bool,
    #[serde(rename = "uidplus")]
    pub uid_plus: bool,
    #[serde(rename = "objectid")]
    pub object_id: bool,
    #[serde(rename = "xguid")]
    pub xguid: bool,
    #[serde(rename = "specialUse")]
    pub special_use: bool,
    #[serde(rename = "listStatus")]
    pub list_status: bool,
    pub sort: bool,
}

/// Reports first-import progress, in messages: (done, total).
pub type ProgressFn = Arc<dyn Fn(usize, usize) + Send + Sync>;

/// Selects what a sync round looks at.
#[derive(Clone, Default)]
pub struct SyncRequest {
    /// Folder names the watcher reported as changed.
    pub mailboxes: Vec<String>,
    /// Checks every folder now (first sync, a client connected, a reconnect).
    pub full: bool,
    /// Re-reads every UID and flag (nightly compare for servers without CONDSTORE).
    pub deep: bool,
    /// The user has had no push connection for a while: polling slows down.
    pub idle: bool,
    /// Reports the first import, in messages.
    pub progress: Option<ProgressFn>,
}

impl std::fmt::Debug for SyncRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncRequest")
            .field("mailboxes", &self.mailboxes)
            .field("full", &self.full)
            .field("deep", &self.deep)
            .field("idle", &self.idle)
            .finish_non_exhaustive()
    }
}

/// The search criteria the index cannot answer; every non-empty field must
/// match (AND). Values are matched as substrings, case-insensitively, as IMAP
/// SEARCH does.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchQuery {
    /// Anywhere in the headers or body.
    pub text: Vec<String>,
    /// In the body.
    pub body: Vec<String>,
    pub bcc: Vec<String>,
    /// `[name]` (the header exists) or `[name, value]` (it contains value).
    pub header: Vec<Vec<String>>,
}

/// A change the watcher saw. Mailbox "" means "something, check all".
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hint {
    pub mailbox: String,
}

/// The states a sync round committed, and how the round ended. A round that
/// fails part way may still have committed changes.
pub type SyncOutcome = (States, Result<(), Error>);

/// One connected mailbox. Methods may be called concurrently; an
/// implementation limits its own connections. Optional capabilities are
/// reached through the `as_*` methods (Go's type assertions); the defaults say
/// "not supported".
#[async_trait]
pub trait Upstream: Send + Sync {
    /// Signs in and reports the server's capabilities.
    async fn probe(&self) -> Result<Capabilities, Error>;
    /// Runs one round and returns the new states of the types that changed.
    /// The first round that completes with the full mailbox imported marks the
    /// index ready.
    async fn sync(&self, req: SyncRequest) -> SyncOutcome;
    /// Holds the listening connection, calling `hint` for changes, until `stop`
    /// is cancelled (`Ok`) or the connection fails.
    async fn watch(
        &self,
        stop: &CancellationToken,
        hint: &(dyn Fn(Hint) + Send + Sync),
    ) -> Result<(), Error>;
    /// The upstream's index.
    fn index(&self) -> &Arc<mailindex::Store>;

    /// Streams the whole message.
    async fn fetch_raw(
        &self,
        email_id: &str,
        w: &mut (dyn AsyncWrite + Unpin + Send),
    ) -> Result<(), Error>;
    /// Streams one MIME part (IMAP section, e.g. "1.2"), still in its transfer
    /// encoding as stored; the part's encoding is in the body structure.
    async fn fetch_section(
        &self,
        email_id: &str,
        section: &str,
        w: &mut (dyn AsyncWrite + Unpin + Send),
    ) -> Result<(), Error>;

    /// Runs a server-side search in one mailbox and returns the matching email
    /// ids (only those in the index). The caller fans out over mailboxes.
    async fn search(&self, mailbox_id: &str, q: &SearchQuery) -> Result<Vec<String>, Error>;

    // Writes go to the server first and to the index right after; the returned
    // states are the new states of the changed types.
    async fn set_keywords(
        &self,
        email_ids: &[String],
        add: &[String],
        remove: &[String],
    ) -> Result<States, Error>;
    async fn move_emails(&self, email_ids: &[String], to_mailbox_id: &str)
    -> Result<States, Error>;
    /// Copies emails and returns the new email ids, in the order of `email_ids`.
    async fn copy_emails(
        &self,
        email_ids: &[String],
        to_mailbox_id: &str,
    ) -> Result<(Vec<String>, States), Error>;
    /// Stores a message; without `received_at` the server uses now.
    async fn append(
        &self,
        mailbox_id: &str,
        raw: &[u8],
        keywords: &[String],
        received_at: Option<DateTime<Utc>>,
    ) -> Result<(String, States), Error>;
    async fn destroy(&self, email_ids: &[String]) -> Result<States, Error>;
    async fn create_mailbox(&self, parent_id: &str, name: &str) -> Result<(String, States), Error>;
    async fn rename_mailbox(
        &self,
        mailbox_id: &str,
        parent_id: &str,
        name: &str,
    ) -> Result<States, Error>;
    async fn delete_mailbox(&self, mailbox_id: &str) -> Result<States, Error>;

    /// Drops every connection.
    fn close(&self);

    fn as_mailbox_setter(&self) -> Option<&dyn MailboxSetter> {
        None
    }
    fn as_text_searcher(&self) -> Option<&dyn TextSearcher> {
        None
    }
    fn as_message_sender(&self) -> Option<&dyn MessageSender> {
        None
    }
    fn as_identity_source(&self) -> Option<&dyn IdentitySource> {
        None
    }
    fn as_sender(&self) -> Option<&dyn Sender> {
        None
    }
    fn as_sent_filer(&self) -> Option<&dyn SentFiler> {
        None
    }
    fn as_sent_copy_tester(&self) -> Option<&dyn SentCopyTester> {
        None
    }
}

/// Builds an [`Upstream`] of one kind.
pub type Factory =
    fn(cfg: Config, index: Arc<mailindex::Store>) -> Result<Arc<dyn Upstream>, Error>;

/// Tests a connection without an index ("test connection" in the admin).
pub type Prober = fn(cfg: Config) -> BoxFuture<'static, Result<ProbeReport, Error>>;

/// The outcome of a connection test.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReport {
    pub imap: ProbePart,
    /// `None` when no SMTP server is configured.
    pub smtp: Option<ProbePart>,
}

/// One server's test result. `code` and `msg` follow the public error scheme;
/// `detail` is the server's own reply, for the admin only.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbePart {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub code: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub msg: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Capabilities>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth: Vec<String>,
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}

/// A kind with no factory or prober.
#[derive(Debug, thiserror::Error)]
enum RegistryError {
    #[error("upstream: kind {0:?} is not available")]
    NotAvailable(String),
    #[error("upstream: kind {0:?} cannot be tested")]
    CannotTest(String),
}

struct Registry {
    factories: HashMap<String, Factory>,
    probers: HashMap<String, Prober>,
}

/// The built-in kinds, registered on first use.
static REGISTRY: LazyLock<RwLock<Registry>> = LazyLock::new(|| {
    let mut factories: HashMap<String, Factory> = HashMap::new();
    let mut probers: HashMap<String, Prober> = HashMap::new();
    factories.insert(KIND_IMAP.to_owned(), imap::factory);
    probers.insert(KIND_IMAP.to_owned(), imap::prober);
    factories.insert(KIND_GMAIL.to_owned(), imap::gmail_factory);
    probers.insert(KIND_GMAIL.to_owned(), imap::prober);
    factories.insert(KIND_MICROSOFT.to_owned(), microsoft::new);
    probers.insert(KIND_MICROSOFT.to_owned(), microsoft::prober);
    RwLock::new(Registry { factories, probers })
});

/// Makes a kind available (tests replace a built-in kind with it).
pub fn register(kind: &str, f: Factory) {
    REGISTRY
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .factories
        .insert(kind.to_owned(), f);
}

/// Makes connection tests available for a kind.
pub fn register_prober(kind: &str, p: Prober) {
    REGISTRY
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .probers
        .insert(kind.to_owned(), p);
}

/// Builds the upstream for `cfg.kind`.
pub fn new(cfg: Config, index: Arc<mailindex::Store>) -> Result<Arc<dyn Upstream>, Error> {
    let f = REGISTRY
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .factories
        .get(&cfg.kind)
        .copied();
    match f {
        Some(f) => f(cfg, index),
        None => Err(classify("new", RegistryError::NotAvailable(cfg.kind))),
    }
}

/// Tests `cfg`'s servers.
pub async fn probe(cfg: Config) -> Result<ProbeReport, Error> {
    let p = REGISTRY
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .probers
        .get(&cfg.kind)
        .copied();
    match p {
        Some(p) => p(cfg).await,
        None => Err(classify("probe", RegistryError::CannotTest(cfg.kind))),
    }
}
