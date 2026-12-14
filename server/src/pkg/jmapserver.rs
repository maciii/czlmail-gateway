//! A JMAP Core (RFC 8620) server engine: the Session resource, method dispatch
//! with result references, blob upload and download, and EventSource push.
//!
//! It knows nothing about mail. Authentication, the accounts of a user and the
//! methods are injected: an [`Authenticator`], an [`AccountSource`],
//! [`Server::register`] for each method and [`Server::register_blob_source`] for
//! each kind of downloadable blob.

mod api;
mod blob_http;
mod blob_store;
mod bus;
mod czl;
mod eventsource;
mod limiter;
mod method;
mod problem;
mod push;
mod push_crypto;
mod push_deliver;
mod push_filter;
mod push_methods;
mod push_netguard;
mod push_payload;
mod push_types;
mod resultref;
mod session;

#[cfg(test)]
mod api_test;
#[cfg(test)]
mod blob_test;
#[cfg(test)]
mod eventsource_test;
#[cfg(test)]
mod helpers_test;
#[cfg(test)]
mod push_crypto_test;
#[cfg(test)]
mod push_payload_test;
#[cfg(test)]
mod push_test;
#[cfg(test)]
mod session_test;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use axum::Router;
use axum::routing::{get, post};
use serde::Serialize;
use serde_json::value::RawValue;
use tokio_util::task::TaskTracker;

pub use blob_http::{Blob, BlobBody, BlobError, BlobSource, SeekableRead};
pub use blob_store::{UPLOAD_PREFIX, UPLOAD_TTL, UploadMeta, UploadStore};
pub use bus::{Bus, Changes};
pub use czl::*;
pub use method::{Call, CallError, MethodError};
pub use problem::*;
pub use push::PushOptions;
pub use push_methods::SetError;
pub use push_types::*;
pub use session::{Account, UserSession};

pub use futures_util::future::BoxFuture;

use limiter::UserLimiter;
use method::Method;
use push_deliver::Pusher;

/// Core limits announced in the Session, aligned with Stalwart's defaults.
pub const MAX_SIZE_UPLOAD: u64 = 50_000_000;
pub const MAX_CONCURRENT_UPLOAD: usize = 4;
pub const MAX_SIZE_REQUEST: usize = 10_000_000;
pub const MAX_CONCURRENT_REQUESTS: usize = 4;
pub const MAX_CALLS_IN_REQUEST: usize = 16;
pub const MAX_OBJECTS_IN_GET: usize = 500;
pub const MAX_OBJECTS_IN_SET: usize = 500;

/// The URI every request must use.
pub const CORE_CAPABILITY: &str = "urn:ietf:params:jmap:core";

/// How long changes are collected before one StateChange is sent.
pub const DEFAULT_PUSH_DEBOUNCE: Duration = Duration::from_millis(500);

/// How long [`Server::close`] waits for API requests still running, as long as the
/// gateway's graceful shutdown lets in-flight requests run.
const CLOSE_GRACE: Duration = Duration::from_secs(15);

/// An error from an injected component (account source, store, blob source).
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Who sent a request, as an [`Authenticator`] reports it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Authenticated {
    pub user_id: String,
    /// The credential (such as an app password) the request used, empty when the
    /// authenticator does not name one. Push subscriptions remember it, so
    /// revoking the credential can delete them.
    pub credential_id: String,
}

/// Why an [`Authenticator`] refused a request.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// No or invalid credentials: 401.
    #[error("unauthenticated")]
    Unauthenticated,
    /// Too many failed attempts: 429 with Retry-After (seconds).
    #[error("too many failed sign-in attempts")]
    RetryAfter(u64),
}

/// Identifies the user of a request. Only an error here makes the server answer
/// 401 (or 429 for [`AuthError::RetryAfter`]); per-account problems must never
/// surface as 401, because the client then treats the whole sign-in as revoked.
pub trait Authenticator: Send + Sync {
    fn authenticate<'a>(
        &'a self,
        req: &'a http::request::Parts,
    ) -> BoxFuture<'a, Result<Authenticated, AuthError>>;
}

/// Lists the accounts a user can see.
pub trait AccountSource: Send + Sync {
    fn user_session<'a>(&'a self, user_id: &'a str)
    -> BoxFuture<'a, Result<UserSession, BoxError>>;
}

/// Returns the request's trace id for logs.
pub type TraceIdFn = Arc<dyn Fn(&http::Extensions) -> String + Send + Sync>;

/// Configures a [`Server`].
pub struct Options {
    /// The public origin without a trailing slash; Session URLs are built from it.
    pub base_url: String,
    /// Holds uploaded blobs under `data_dir/blobs`.
    pub data_dir: PathBuf,
    pub auth: Arc<dyn Authenticator>,
    pub accounts: Arc<dyn AccountSource>,
    /// Returns the request's trace id for logs; optional.
    pub trace_id: Option<TraceIdFn>,
    /// Overrides [`DEFAULT_PUSH_DEBOUNCE`]; zero keeps the default.
    pub push_debounce: Duration,
}

/// Errors setting up the server.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("jmapserver: base_url is required")]
    MissingBaseUrl,
    #[error("jmapserver: a tokio runtime is required")]
    NoRuntime,
    #[error("create blob dir: {0}")]
    BlobDir(#[source] std::io::Error),
    #[error("jmapserver: blob prefix 'u' is reserved for uploads")]
    ReservedPrefix,
    #[error("jmapserver: push is already enabled")]
    PushEnabled,
    #[error("jmapserver: load push users: {0}")]
    PushUsers(#[source] BoxError),
    #[error("jmapserver: push tls: {0}")]
    PushTls(#[source] rustls::Error),
    #[error("jmapserver: push client: {0}")]
    PushClient(#[source] reqwest::Error),
    #[error("jmapserver: encode capability: {0}")]
    Capability(#[source] serde_json::Error),
}

/// Serves the JMAP endpoints. Create it with [`Server::new`], register
/// capabilities, methods and blob sources before serving, then mount
/// [`Server::router`].
pub struct Server {
    base_url: String,
    auth: Arc<dyn Authenticator>,
    accounts: Arc<dyn AccountSource>,
    trace_id: Option<TraceIdFn>,
    caps: RwLock<BTreeMap<String, Box<RawValue>>>,
    methods: RwLock<HashMap<String, Method>>,
    blob_src: RwLock<HashMap<u8, Arc<dyn BlobSource>>>,
    uploads: Arc<UploadStore>,
    bus: Arc<Bus>,
    reqs: UserLimiter,
    upl: UserLimiter,
    push: OnceLock<Arc<Pusher>>,
    /// API requests run here, so a client hanging up does not stop them halfway.
    requests: TaskTracker,
}

impl Server {
    /// Returns a Server with the core capability and Core/echo registered. It
    /// must be called inside a tokio runtime (the change bus runs timers on it).
    pub fn new(opts: Options) -> Result<Arc<Server>, Error> {
        if opts.base_url.is_empty() {
            return Err(Error::MissingBaseUrl);
        }
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| Error::NoRuntime)?;
        let uploads = UploadStore::new(opts.data_dir.join("blobs")).map_err(Error::BlobDir)?;
        let debounce = if opts.push_debounce.is_zero() {
            DEFAULT_PUSH_DEBOUNCE
        } else {
            opts.push_debounce
        };
        let mut caps = BTreeMap::new();
        caps.insert(
            CORE_CAPABILITY.to_string(),
            core_capability().map_err(Error::Capability)?,
        );
        let s = Arc::new(Server {
            base_url: opts.base_url,
            auth: opts.auth,
            accounts: opts.accounts,
            trace_id: opts.trace_id,
            caps: RwLock::new(caps),
            methods: RwLock::new(HashMap::new()),
            blob_src: RwLock::new(HashMap::new()),
            uploads: Arc::new(uploads),
            bus: Bus::new(debounce, runtime),
            reqs: UserLimiter::new(MAX_CONCURRENT_REQUESTS),
            upl: UserLimiter::new(MAX_CONCURRENT_UPLOAD),
            push: OnceLock::new(),
            requests: TaskTracker::new(),
        });
        s.register("Core/echo", CORE_CAPABILITY, method::echo);
        Ok(s)
    }

    /// Announces a server-level capability in the Session. Clients may only put
    /// registered capabilities in `using`. Pass `serde_json::json!({})` for an
    /// empty object.
    pub fn register_capability(&self, uri: &str, value: &impl Serialize) -> Result<(), Error> {
        let raw = serde_json::value::to_raw_value(value).map_err(Error::Capability)?;
        self.insert_capability(uri, raw);
        Ok(())
    }

    fn insert_capability(&self, uri: &str, raw: Box<RawValue>) {
        let mut caps = self.caps.write().unwrap_or_else(|e| e.into_inner());
        caps.insert(uri.to_string(), raw);
    }

    /// The per-user change bus feeding EventSource connections.
    pub fn changes(&self) -> &Arc<Bus> {
        &self.bus
    }

    /// Records changed states of the user's accounts for push (see [`Bus::publish`]).
    pub fn publish(&self, user_id: &str, changed: Changes) {
        self.bus.publish(user_id, changed);
    }

    /// Registers `f` to learn each user's number of push connections.
    pub fn observe_streams(&self, f: impl Fn(&str, usize) + Send + Sync + 'static) {
        self.bus.observe(f);
    }

    /// The store of uploaded blobs, for methods that consume them.
    pub fn uploads(&self) -> &Arc<UploadStore> {
        &self.uploads
    }

    /// Closes every EventSource connection of the user, so the client reconnects
    /// and re-reads the Session (after an upstream status change, or when the
    /// user is disabled). It returns how many connections were closed.
    pub fn end_user_streams(&self, user_id: &str) -> usize {
        self.bus.end_user(user_id)
    }

    /// The user's open EventSource connections; "" counts all users.
    pub fn stream_count(&self, user_id: &str) -> usize {
        self.bus.count(user_id)
    }

    /// Ends all EventSource connections and push deliveries, then waits up to 15 s
    /// for API requests still running (also those whose client hung up); call it
    /// before shutting the HTTP server down, which otherwise waits for streams
    /// that never go idle.
    pub async fn close(&self) {
        self.bus.close_all();
        if let Some(p) = self.push.get() {
            p.close().await;
        }
        self.requests.close();
        if tokio::time::timeout(CLOSE_GRACE, self.requests.wait())
            .await
            .is_err()
        {
            tracing::warn!(
                running = self.requests.len(),
                "jmap requests still running at close"
            );
        }
    }

    /// The JMAP routes, as the gateway mounts them.
    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/.well-known/jmap", get(session::well_known))
            .route("/jmap/session", get(session::session))
            .route("/jmap/api", post(api::api))
            .route("/jmap/upload/{accountId}/", post(blob_http::upload))
            .route("/jmap/upload/{accountId}", post(blob_http::upload))
            .route(
                "/jmap/download/{accountId}/{blobId}/{name}",
                get(blob_http::download),
            )
            .route("/jmap/eventsource", get(eventsource::event_source))
            .with_state(Arc::clone(self))
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    fn trace_id(&self, ext: &http::Extensions) -> String {
        match &self.trace_id {
            Some(f) => f(ext),
            None => String::new(),
        }
    }
}

fn core_capability() -> Result<Box<RawValue>, serde_json::Error> {
    // Keys in sorted order, as Go marshals a map.
    RawValue::from_string(format!(
        r#"{{"collationAlgorithms":["i;ascii-numeric","i;ascii-casemap","i;unicode-casemap"],"maxCallsInRequest":{MAX_CALLS_IN_REQUEST},"maxConcurrentRequests":{MAX_CONCURRENT_REQUESTS},"maxConcurrentUpload":{MAX_CONCURRENT_UPLOAD},"maxObjectsInGet":{MAX_OBJECTS_IN_GET},"maxObjectsInSet":{MAX_OBJECTS_IN_SET},"maxSizeRequest":{MAX_SIZE_REQUEST},"maxSizeUpload":{MAX_SIZE_UPLOAD}}}"#
    ))
}

/// Marshals like Go's encoding/json: serde_json's compact output with <, >, &,
/// U+2028 and U+2029 escaped. Those characters only occur inside strings, so a
/// replacement on the output is exact. Session states and push size budgets
/// depend on these bytes.
fn go_marshal(v: &impl Serialize) -> Result<Vec<u8>, serde_json::Error> {
    let s = serde_json::to_string(v)?;
    Ok(go_escape(&s).into_bytes())
}

fn go_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

/// Encodes ids in sortable base32 ("0123456789abcdefghijklmnopqrstuv", no padding).
fn id_encode(b: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let mut out = String::with_capacity((b.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits = 0;
    for &byte in b {
        buf = (buf << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buf >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buf << (5 - bits)) & 31) as usize]));
    }
    out
}

/// A new time-sortable id: 48-bit milliseconds then 80 random bits.
fn new_sortable_id(prefix: char, now_ms: i64) -> Result<String, getrandom::Error> {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&((now_ms as u64) << 16).to_be_bytes());
    getrandom::fill(&mut b[6..])?;
    let mut s = String::with_capacity(27);
    s.push(prefix);
    s.push_str(&id_encode(&b));
    Ok(s)
}
