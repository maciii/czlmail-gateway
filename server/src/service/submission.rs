//! Sending for upstream accounts: EmailSubmission (RFC 8621 §7) and Identity
//! (§6), with the gateway's rules on top: one Sent copy under the draft's Email
//! id, sender checks against the account's identities, a duplicate-submit
//! guard, and SMTP replies mapped to JMAP errors (the server's own words only
//! reach logs and the admin).

mod address;
mod changes;
mod errors;
mod identities;
mod message;
mod methods;
mod on_success;
mod sent_copy;
mod submission_methods;
mod submit;

#[cfg(test)]
mod flow_test;
#[cfg(test)]
mod harness_test;
#[cfg(test)]
mod identity_test;
#[cfg(test)]
mod message_internal_test;
#[cfg(test)]
mod resaved_draft_test;
#[cfg(test)]
mod submission_test;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use sqlx::SqlitePool;
use tokio_util::task::TaskTracker;

use crate::database;
use crate::model::GoTime;
use crate::pkg::jmapserver::{self, Server, UpstreamError};
use crate::service::mailindex::States;
use crate::service::upstream::{self, Upstream};

pub use changes::{TYPE_EMAIL_SUBMISSION, TYPE_IDENTITY};
pub use identities::{Address, Identities, IdentityError, IdentityInput, decode_addresses};
pub use sent_copy::{SentCopyError, SentCopyTest};

use changes::{ChangeLog, KIND_DESTROYED};

/// The JMAP capability of the Identity and EmailSubmission methods.
pub const SUBMISSION_CAPABILITY: &str = "urn:ietf:params:jmap:submission";

/// EmailSubmission records are destroyed after a week.
pub const SUBMISSION_RETENTION: Duration = Duration::from_secs(7 * 24 * 3600);
/// The same draft content submitted again within it returns the first
/// submission instead of sending twice.
pub const DUPLICATE_WINDOW: Duration = Duration::from_secs(10 * 60);
/// Matches the mail changelog window.
pub const CHANGE_RETENTION: Duration = Duration::from_secs(30 * 24 * 3600);
/// Recipients per submission.
pub const MAX_RECIPIENTS: usize = 500;
/// The largest draft fetched for sending.
pub const MAX_MESSAGE_SIZE: u64 = jmapserver::MAX_SIZE_UPLOAD;

/// Tunes a [`Service`]; the default is production.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Overrides [`upstream::SENT_COPY_WAIT`] (tests).
    pub sent_copy_wait: Option<Duration>,
    /// The waits before retrying a temporary SMTP failure (default 2 s, then
    /// 5 s: two retries).
    pub retry_delays: Option<Vec<Duration>>,
}

/// What the service needs from the upstream manager.
#[async_trait]
pub trait Manager: Send + Sync {
    /// The running upstream of the account, and why it cannot serve calls
    /// (paused, first sync, unreachable, not running). The upstream may be
    /// returned together with an error when it is unreachable but ready.
    fn lookup(&self, account_id: &str) -> (Option<Arc<dyn Upstream>>, Option<UpstreamError>);
    /// Pushes new states of types the gateway keeps outside the mail index.
    /// Unknown or stopped accounts are ignored.
    async fn publish(&self, account_id: &str, states: States);
    /// Hands an upstream failure a method met (an SMTP 535) to the account's
    /// runner, which then reports it like its own (authRequired).
    fn fail(&self, account_id: &str, err: upstream::Error);
}

/// Errors of the service outside JMAP responses (retention, admin).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Database(#[from] database::Error),
}

/// Serves the Submission methods.
pub struct Service {
    db: SqlitePool,
    mgr: Arc<dyn Manager>,
    opts: Options,
    changes: ChangeLog,
    pub identities: Identities,
    /// Duplicate guard, by (account, email).
    pending: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Strategy updates reported by an upstream after the request ended.
    tasks: TaskTracker,
}

impl Service {
    pub fn new(db: SqlitePool, mgr: Arc<dyn Manager>, mut opts: Options) -> Arc<Self> {
        if opts.retry_delays.is_none() {
            opts.retry_delays = Some(vec![Duration::from_secs(2), Duration::from_secs(5)]);
        }
        Arc::new(Self {
            identities: Identities::new(db.clone(), Arc::clone(&mgr)),
            changes: ChangeLog::new(db.clone()),
            db,
            mgr,
            opts,
            pending: Mutex::new(HashMap::new()),
            tasks: TaskTracker::new(),
        })
    }

    /// Adds the methods to the JMAP server.
    pub fn register(self: &Arc<Self>, j: &Server) {
        let cap = SUBMISSION_CAPABILITY;
        let s = Arc::clone(self);
        j.register("Identity/get", cap, move |c| {
            let s = Arc::clone(&s);
            async move { s.identity_get(c).await }
        });
        let s = Arc::clone(self);
        j.register("Identity/changes", cap, move |c| {
            let s = Arc::clone(&s);
            async move { s.identity_changes(c).await }
        });
        let s = Arc::clone(self);
        j.register("Identity/set", cap, move |c| {
            let s = Arc::clone(&s);
            async move { s.identity_set(c).await }
        });
        let s = Arc::clone(self);
        j.register("EmailSubmission/get", cap, move |c| {
            let s = Arc::clone(&s);
            async move { s.submission_get(c).await }
        });
        let s = Arc::clone(self);
        j.register("EmailSubmission/changes", cap, move |c| {
            let s = Arc::clone(&s);
            async move { s.submission_changes(c).await }
        });
        let s = Arc::clone(self);
        j.register("EmailSubmission/query", cap, move |c| {
            let s = Arc::clone(&s);
            async move { s.submission_query(c).await }
        });
        let s = Arc::clone(self);
        j.register("EmailSubmission/set", cap, move |c| {
            let s = Arc::clone(&s);
            async move { s.submission_set(c).await }
        });
    }

    /// Waits for strategy updates still being written; call on shutdown.
    pub async fn close(&self) {
        self.tasks.close();
        self.tasks.wait().await;
    }

    /// Pushes the current state of a gateway-kept type.
    async fn publish(&self, account_id: &str, typ: &str) {
        publish_state(&self.changes, &*self.mgr, account_id, typ).await;
    }

    /// Destroys submissions older than [`SUBMISSION_RETENTION`] and trims the
    /// changelog (cron).
    pub async fn prune(&self) -> Result<i64, Error> {
        let cut = GoTime(Utc::now() - chrono_duration(SUBMISSION_RETENTION));
        let old: Vec<(i64, String, String)> = sqlx::query_as(
            "SELECT id, public_id, account_id FROM email_submissions WHERE created_at < ?",
        )
        .bind(cut)
        .fetch_all(&self.db)
        .await?;
        let mut accounts: Vec<String> = Vec::new();
        let mut tx = database::begin_immediate(&self.db).await?;
        for (id, public_id, account_id) in &old {
            sqlx::query("DELETE FROM email_submissions WHERE id = ?")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            changes::record(
                &mut tx,
                account_id,
                TYPE_EMAIL_SUBMISSION,
                public_id,
                KIND_DESTROYED,
            )
            .await?;
            if !accounts.contains(account_id) {
                accounts.push(account_id.clone());
            }
        }
        tx.commit().await?;
        for a in &accounts {
            self.publish(a, TYPE_EMAIL_SUBMISSION).await;
        }
        let n = self.changes.prune(CHANGE_RETENTION).await?;
        Ok(i64::try_from(old.len()).unwrap_or(i64::MAX) + n)
    }

    /// Serialises submissions of the same draft (the duplicate guard). The
    /// returned guard releases the key when dropped.
    async fn lock_key(&self, key: &str) -> KeyGuard<'_> {
        let m = {
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(pending.entry(key.to_owned()).or_default())
        };
        let guard = Arc::clone(&m).lock_owned().await;
        KeyGuard {
            pending: &self.pending,
            key: key.to_owned(),
            lock: m,
            guard: Some(guard),
        }
    }
}

/// Holds one key of the duplicate guard.
struct KeyGuard<'a> {
    pending: &'a Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    key: String,
    lock: Arc<tokio::sync::Mutex<()>>,
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for KeyGuard<'_> {
    fn drop(&mut self) {
        self.guard.take();
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        // The map holds one reference and this guard another; nobody else waits.
        if Arc::strong_count(&self.lock) == 2 {
            pending.remove(&self.key);
        }
    }
}

/// Pushes the current state of a gateway-kept type of the account.
async fn publish_state(changes: &ChangeLog, mgr: &dyn Manager, account_id: &str, typ: &str) {
    if let Ok(st) = changes.state(account_id, typ).await {
        mgr.publish(account_id, States::from([(typ.to_owned(), st)]))
            .await;
    }
}

fn chrono_duration(d: Duration) -> chrono::Duration {
    chrono::Duration::from_std(d).unwrap_or(chrono::Duration::MAX)
}

/// Encodes like Go's encoding/json (HTML characters escaped), so stored
/// values match what the Go gateway wrote.
fn go_json(v: &impl serde::Serialize) -> String {
    let s = serde_json::to_string(v).unwrap_or_default();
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
