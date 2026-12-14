//! JMAP Mail (RFC 8621) over the upstream index: Mailbox, Email, Thread and
//! SearchSnippet methods, and the `m` / `p` blob sources.
//!
//! Reads come from each upstream's mailindex and keep working while the
//! upstream is unreachable; bodies, headers and server-side searches go to the
//! upstream on demand (through an on-disk [`Cache`]), and writes go to the
//! upstream first. A call that needs an upstream which cannot serve it fails
//! with serverUnavailable and a czlUpstream member saying why.

mod blob;
mod body;
mod cache;
mod common;
mod delivery;
mod email_create;
mod email_get;
mod email_query;
mod email_set;
mod goaddr;
mod gomime;
mod headers;
mod mailbox_get;
mod mailbox_set;
mod message;
mod mime_raw;
mod set;
mod snippet;
mod thread;

#[cfg(test)]
mod fixture_test;
#[cfg(test)]
mod mail_test;
#[cfg(test)]
mod methods_test;
#[cfg(test)]
mod name_test;
#[cfg(test)]
mod size_test;
#[cfg(test)]
mod testutil;

use std::path::PathBuf;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::Value;
use tokio_util::task::TaskTracker;

pub use cache::{Cache, CacheError, DEFAULT_CACHE_BYTES};
pub use common::SetError;
pub use delivery::NewMail;

use crate::pkg::jmapserver::{
    self, BoxError, CODE_UPSTREAM_UNREACHABLE, Call, CallError, MAIL_CAPABILITY, MethodError,
    Server, UPSTREAM_UNREACHABLE, UploadStore, UpstreamError,
};
use crate::service::mailindex::{self, Store};
use crate::service::upstream::{self, ErrorKind, Upstream};

/// The JMAP Mail capability every method here requires.
pub const CAPABILITY: &str = MAIL_CAPABILITY;

/// A running upstream, as the upstream manager hands it out.
#[derive(Clone)]
pub struct Handle {
    pub upstream: Arc<dyn Upstream>,
}

/// Finds the running upstream of an account (the upstream manager). It
/// returns the upstream, or why it cannot serve calls, or both: an upstream
/// that is unreachable but has a ready index still answers reads from it.
pub trait Upstreams: Send + Sync {
    fn lookup(&self, account_id: &str) -> (Option<Handle>, Option<UpstreamError>);
}

/// Receives emails delivered into an upstream, for push.
pub type OnNewMailFn = Arc<dyn Fn(&str, Vec<NewMail>) + Send + Sync>;

/// Configures the service.
pub struct Options {
    pub upstreams: Arc<dyn Upstreams>,
    /// Resolves uploaded blobs for Email/import and Email/set create.
    pub uploads: Option<Arc<UploadStore>>,
    /// Keeps fetched headers and parts; None fetches every time.
    pub cache: Option<Arc<Cache>>,
    /// Receives emails delivered into an upstream (for push); optional.
    pub on_new_mail: Option<OnNewMailFn>,
}

/// Errors of the Mail methods. Method errors go to the client as they are;
/// upstream outages become serverUnavailable; anything else is serverFail.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Method(#[from] MethodError),
    #[error(transparent)]
    Upstream(Arc<upstream::Error>),
    #[error(transparent)]
    Index(#[from] mailindex::Error),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Other(BoxError),
}

impl From<upstream::Error> for Error {
    fn from(e: upstream::Error) -> Self {
        Error::Upstream(Arc::new(e))
    }
}

impl From<CacheError> for Error {
    fn from(e: CacheError) -> Self {
        match e {
            CacheError::Fetch(e) => Error::Upstream(e),
            CacheError::Io(e) => Error::Other(Box::new(e)),
        }
    }
}

impl From<Error> for CallError {
    fn from(e: Error) -> Self {
        match e {
            Error::Method(me) => CallError::Method(me),
            Error::Upstream(ue) => match unavailable(&ue) {
                Some(me) => CallError::Method(me),
                None => CallError::Internal(Box::new(Error::Upstream(ue))),
            },
            e => CallError::Internal(Box::new(e)),
        }
    }
}

/// Holds the Mail methods.
pub struct Service {
    opts: Options,
    cache: Arc<Cache>,
    /// New-mail notifications in flight.
    deliveries: TaskTracker,
}

impl Service {
    /// Returns the service; [`Service::register`] adds its methods to a JMAP server.
    pub async fn new(opts: Options) -> std::io::Result<Arc<Service>> {
        let cache = match &opts.cache {
            Some(c) => Arc::clone(c),
            None => {
                Arc::new(Cache::new(std::env::temp_dir().join("czlmail-gateway-fetch"), 0).await?)
            }
        };
        Ok(Arc::new(Service {
            opts,
            cache,
            deliveries: TaskTracker::new(),
        }))
    }

    /// The cache bodies and headers go through.
    pub fn cache(&self) -> &Arc<Cache> {
        &self.cache
    }

    /// Adds the Mail methods and the m / p blob sources.
    pub fn register(self: &Arc<Self>, srv: &Server) -> Result<(), jmapserver::Error> {
        macro_rules! reg {
            ($name:literal, $method:ident) => {{
                let s = Arc::clone(self);
                srv.register($name, CAPABILITY, move |call: Call| {
                    let s = Arc::clone(&s);
                    async move { s.$method(call).await.map_err(CallError::from) }
                });
            }};
        }
        reg!("Mailbox/get", mailbox_get);
        reg!("Mailbox/changes", mailbox_changes);
        reg!("Mailbox/query", mailbox_query);
        reg!("Mailbox/queryChanges", query_changes);
        reg!("Mailbox/set", mailbox_set);
        reg!("Thread/get", thread_get);
        reg!("Thread/changes", thread_changes);
        reg!("Email/get", email_get);
        reg!("Email/changes", email_changes);
        reg!("Email/query", email_query);
        reg!("Email/queryChanges", query_changes);
        reg!("Email/set", email_set);
        reg!("Email/import", email_import);
        reg!("SearchSnippet/get", snippet_get);
        let src: Arc<dyn jmapserver::BlobSource> = Arc::new(blob::MailBlobs(Arc::clone(self)));
        srv.register_blob_source(blob::BLOB_PREFIX_MESSAGE, Arc::clone(&src))?;
        srv.register_blob_source(blob::BLOB_PREFIX_PART, src)?;
        Ok(())
    }

    /// Checks the account and finds its upstream. The index must be ready;
    /// before the first sync finished every Mail method gets serverUnavailable.
    fn open(&self, call: &Call, account_id: &str) -> Result<Account, Error> {
        call.account(account_id)?;
        self.lookup(account_id)
    }

    fn lookup(&self, account_id: &str) -> Result<Account, Error> {
        let (h, uerr) = self.opts.upstreams.lookup(account_id);
        let Some(h) = h else {
            let uerr = uerr.unwrap_or_else(unreachable_error);
            return Err(MethodError::server_unavailable(&uerr).into());
        };
        let idx = Arc::clone(h.upstream.index());
        Ok(Account {
            id: account_id.to_string(),
            up: h.upstream,
            idx,
            down: uerr,
        })
    }

    /// Answers every /queryChanges: query results come from the index and
    /// from server searches, whose history is not kept.
    async fn query_changes(&self, call: Call) -> Result<Value, Error> {
        #[derive(Deserialize)]
        struct Args {
            #[serde(rename = "accountId", default, deserialize_with = "common::de_null")]
            account_id: String,
        }
        let args: Args = call.decode()?;
        call.account(&args.account_id)?;
        Err(MethodError::cannot_calculate_changes().into())
    }
}

fn unreachable_error() -> UpstreamError {
    UpstreamError {
        status: UPSTREAM_UNREACHABLE.to_string(),
        code: CODE_UPSTREAM_UNREACHABLE,
    }
}

/// One call's view of an upstream account.
struct Account {
    id: String,
    up: Arc<dyn Upstream>,
    idx: Arc<Store>,
    /// Set when the upstream cannot serve calls; the index still answers reads.
    down: Option<UpstreamError>,
}

impl Account {
    /// Fails with serverUnavailable when the upstream cannot serve calls.
    fn online(&self) -> Result<(), MethodError> {
        match &self.down {
            Some(d) => Err(MethodError::server_unavailable(d)),
            None => Ok(()),
        }
    }

    /// The current state of typ (the index is ready once open succeeded).
    fn state(&self, typ: &str) -> String {
        self.idx.state(typ).unwrap_or_default()
    }
}

/// Converts an upstream failure into serverUnavailable. Rejections (the
/// server refused this one operation) are not unavailability: the caller
/// reports a SetError instead.
fn unavailable(e: &upstream::Error) -> Option<MethodError> {
    if e.kind == ErrorKind::Rejected {
        return None;
    }
    let (status, code) = e.status();
    Some(MethodError::server_unavailable(&UpstreamError {
        status: status.to_string(),
        code,
    }))
}

/// Where the default cache lives when none is configured.
pub fn default_cache_dir(data_dir: &std::path::Path) -> PathBuf {
    data_dir.join("cache").join("mail")
}
