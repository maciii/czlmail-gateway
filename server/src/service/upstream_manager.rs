//! Runs one [`Runner`] per active upstream and connects them to the JMAP server:
//! index commits are published, status changes end the user's push streams (the
//! Session changed), push connections steer polling.
//!
//! The manager is shared (`Arc`) by the upstream service, the OAuth flow, the
//! JMAP account source and the JMAP methods; the assembly order is in the
//! [`upstreams`](super::upstreams) module doc.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;

use chrono::{TimeDelta, Utc};
use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use sqlx::SqlitePool;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::errors::Error;
use super::metrics::Recorder;
use super::oauth_flow::{OAuth, UpstreamRunner};
use super::oauth_tokens::{TOKEN_HTTP_TIMEOUT, TokenErrorKind};
use super::settings::{
    SETTING_ALLOW_PRIVATE_NETWORKS, SETTING_PROXY_DEFAULT, SETTING_PROXY_DEFAULT_PASSWORD, Settings,
};
use super::upstream::{self, ErrorKind, Events, Runner, Status, Timing, Upstream};
use super::upstreams::{default_name, text};
use crate::model::{GoTime, PROXY_CUSTOM, PROXY_NONE, Upstream as UpstreamRow};
use crate::pkg::crypto::{Aad, Keyring, PURPOSE_PROXY_SECRET, PURPOSE_UPSTREAM_SECRET};
use crate::pkg::jmapserver::{
    self, CODE_UPSTREAM_AUTH_REQUIRED, CODE_UPSTREAM_PAUSED, CODE_UPSTREAM_SYNCING,
    CODE_UPSTREAM_UNREACHABLE, Changes, UPSTREAM_AUTH_REQUIRED, UPSTREAM_OK, UPSTREAM_PAUSED,
    UPSTREAM_SYNCING, UPSTREAM_UNREACHABLE, UpstreamError,
};
use crate::pkg::netx;
use crate::service::mailindex::{self, States};

/// Changelog retention (the JMAP state window).
pub const CHANGELOG_MAX_AGE: TimeDelta = TimeDelta::days(30);
pub const CHANGELOG_MAX_ENTRIES: i64 = 200_000;

/// How long the capability probe after the first successful round may take.
const PROBE_TIMEOUT: Duration = Duration::from_secs(60);
/// How many of the newest messages `resolve_address` reads.
const ADDRESS_SCAN_LIMIT: i64 = 2000;

/// The part of the JMAP server the manager drives (`jmapserver::Server`).
pub trait Notifier: Send + Sync {
    /// Sends new states to the user's EventSource connections.
    fn publish(&self, user_id: &str, changed: Changes);
    /// Closes them, so clients re-read the Session.
    fn end_user_streams(&self, user_id: &str) -> usize;
}

impl Notifier for jmapserver::Server {
    fn publish(&self, user_id: &str, changed: Changes) {
        jmapserver::Server::publish(self, user_id, changed);
    }

    fn end_user_streams(&self, user_id: &str) -> usize {
        jmapserver::Server::end_user_streams(self, user_id)
    }
}

/// Learns about emails that arrived on an upstream (found new by the sync engine,
/// not created by a gateway write): (user public id, account id, index, email ids).
/// It runs while the index's write lock is held: hand the work to another task.
pub type DeliveryFn = Arc<dyn Fn(&str, &str, &Arc<mailindex::Store>, Vec<String>) + Send + Sync>;

/// Runs after an upstream was deleted (its index is gone), to drop what other
/// parts keep for it, such as cached message bodies. Gets the account id.
pub type RemovedFn = Arc<dyn Fn(String) -> BoxFuture<'static, ()> + Send + Sync>;

/// A running upstream for JMAP methods.
#[derive(Clone)]
pub struct Handle {
    pub upstream: Arc<dyn Upstream>,
    pub status: Status,
}

/// Failures building an upstream's connections.
#[derive(Debug, thiserror::Error)]
enum ManagerError {
    #[error("proxy: {0}")]
    ProxyUrl(#[from] netx::ProxyUrlError),
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
    #[error("http client: {0}")]
    Http(#[from] reqwest::Error),
    #[error("proxy url: {0}")]
    Url(#[from] url::ParseError),
    #[error("oauth service stopped")]
    OAuthGone,
}

impl From<ManagerError> for Error {
    fn from(e: ManagerError) -> Self {
        Error::Internal(e.to_string())
    }
}

struct Managed {
    user_id: String,
    runner: Arc<Runner>,
    up: Arc<dyn Upstream>,
    idx: Arc<mailindex::Store>,
    stop: CancellationToken,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Managed {
    async fn stop(&self) {
        self.stop.cancel();
        let task = lock(&self.task).take();
        if let Some(t) = task
            && let Err(e) = t.await
        {
            tracing::error!(err = %e, "upstream runner task");
        }
        self.up.close();
        self.idx.close().await;
    }
}

struct StatusWrite {
    account_id: String,
    status: Status,
}

#[derive(Default)]
struct State {
    started: bool,
    stopped: bool,
    notifier: Option<Arc<dyn Notifier>>,
    /// By accountId.
    running: HashMap<String, Arc<Managed>>,
    /// accountId → last status recorded, to detect changes.
    statuses: HashMap<String, String>,
    /// Every upstream run or start has seen and remove has not: the rows a
    /// settings change restarts.
    known: HashSet<String>,
    /// User public id → push connections.
    clients: HashMap<String, usize>,
    /// Serialise starting and stopping one upstream.
    locks: HashMap<String, Arc<tokio::sync::Mutex<()>>>,
    metrics: Option<Arc<Recorder>>,
    deliver: Option<DeliveryFn>,
    removed: Vec<RemovedFn>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every critical section leaves the state consistent.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs the upstreams.
pub struct UpstreamManager {
    db: SqlitePool,
    ring: Arc<Keyring>,
    settings: Arc<Settings>,
    data_dir: PathBuf,
    timing: Timing,
    me: Weak<UpstreamManager>,
    /// Set once by the assembly; weak because the OAuth service holds the manager.
    oauth: OnceLock<Weak<OAuth>>,
    state: Mutex<State>,
    /// Ends runners and background probes.
    shutdown: CancellationToken,
    /// Restarts, probes and token bookkeeping started outside a runner.
    bg: TaskTracker,
    /// Status rows are written in order by one task.
    status_tx: mpsc::UnboundedSender<StatusWrite>,
    status_rx: Mutex<Option<mpsc::UnboundedReceiver<StatusWrite>>>,
    status_stop: CancellationToken,
    status_task: Mutex<Option<JoinHandle<()>>>,
}

impl UpstreamManager {
    /// A manager; [`UpstreamManager::run`] launches the upstreams. Upstreams whose
    /// connections depend on changed settings (default proxy, private networks)
    /// restart.
    pub fn new(
        db: SqlitePool,
        ring: Arc<Keyring>,
        settings: Arc<Settings>,
        data_dir: impl Into<PathBuf>,
        timing: Timing,
    ) -> Arc<Self> {
        let (status_tx, status_rx) = mpsc::unbounded_channel();
        let m = Arc::new_cyclic(|me| Self {
            db,
            ring,
            settings: Arc::clone(&settings),
            data_dir: data_dir.into(),
            timing,
            me: me.clone(),
            oauth: OnceLock::new(),
            state: Mutex::new(State::default()),
            shutdown: CancellationToken::new(),
            bg: TaskTracker::new(),
            status_tx,
            status_rx: Mutex::new(Some(status_rx)),
            status_stop: CancellationToken::new(),
            status_task: Mutex::new(None),
        });
        let me = Arc::downgrade(&m);
        settings.on_change(move |keys| {
            if let Some(m) = me.upgrade() {
                m.settings_changed(keys);
            }
        });
        m
    }

    /// Wires the OAuth service in (access tokens of OAuth upstreams, finding the
    /// address of a pending mailbox). Call it before [`UpstreamManager::run`]; only
    /// the first call counts.
    pub fn set_oauth(&self, o: &Arc<OAuth>) {
        let _ = self.oauth.set(Arc::downgrade(o));
    }

    fn oauth(&self) -> Option<Arc<OAuth>> {
        self.oauth.get().and_then(Weak::upgrade)
    }

    /// Records requests, throttling and push latency of the upstreams it starts
    /// from now on; call it before [`UpstreamManager::run`].
    pub fn set_metrics(&self, rec: Arc<Recorder>) {
        lock(&self.state).metrics = Some(rec);
    }

    /// Installs `f` for every upstream started afterwards; call it before
    /// [`UpstreamManager::run`].
    pub fn on_delivered(&self, f: DeliveryFn) {
        lock(&self.state).deliver = Some(f);
    }

    /// Registers `f` to run after an upstream was deleted.
    pub fn on_remove(&self, f: RemovedFn) {
        lock(&self.state).removed.push(f);
    }

    /// Starts every upstream that is not paused; they run until
    /// [`UpstreamManager::stop`]. Index files without an upstream row (left by a
    /// crash during deletion) are removed.
    pub async fn run(&self, notifier: Arc<dyn Notifier>) -> Result<(), Error> {
        {
            let mut st = lock(&self.state);
            st.started = true;
            st.notifier = Some(notifier);
        }
        if let Some(rx) = lock(&self.status_rx).take() {
            let task = tokio::spawn(write_statuses(
                self.db.clone(),
                rx,
                self.status_stop.clone(),
            ));
            *lock(&self.status_task) = Some(task);
        }
        let rows: Vec<UpstreamRow> = sqlx::query_as("SELECT * FROM upstreams ORDER BY id")
            .fetch_all(&self.db)
            .await?;
        let mut known = HashSet::new();
        for row in &rows {
            known.insert(row.public_id.clone());
            lock(&self.state)
                .statuses
                .insert(row.public_id.clone(), row.status.clone());
            self.start(row).await;
        }
        self.remove_stray_files(&known).await;
        Ok(())
    }

    async fn remove_stray_files(&self, known: &HashSet<String>) {
        let dir = self.data_dir.join("upstreams");
        let Ok(mut entries) = tokio::fs::read_dir(&dir).await else {
            return;
        };
        while let Ok(Some(e)) = entries.next_entry().await {
            let name = e.file_name();
            let Some(id) = name.to_str().and_then(|n| n.strip_suffix(".sqlite")) else {
                continue;
            };
            if !known.contains(id) {
                tracing::warn!(account = %id, "removing index of a deleted upstream");
                if let Err(err) = mailindex::Store::remove(&self.data_dir, id).await {
                    tracing::error!(account = %id, err = %err, "remove upstream index");
                }
            }
        }
    }

    /// Stops every runner and waits for them, then writes the pending statuses.
    pub async fn stop(&self) {
        let list: Vec<Arc<Managed>> = {
            let mut st = lock(&self.state);
            st.stopped = true;
            st.running.drain().map(|(_, r)| r).collect()
        };
        self.shutdown.cancel();
        // Restarts find nothing to start once stopped is set.
        self.bg.close();
        self.bg.wait().await;
        for r in list {
            r.stop().await;
        }
        self.status_stop.cancel();
        let task = lock(&self.status_task).take();
        if let Some(t) = task
            && let Err(e) = t.await
        {
            tracing::error!(err = %e, "upstream status writer");
        }
    }

    /// Runs `f` on its own task unless the manager has stopped; `stop` waits for it.
    fn background(&self, f: impl Future<Output = ()> + Send + 'static) {
        let st = lock(&self.state);
        if st.stopped {
            return;
        }
        self.bg.spawn(f);
    }

    fn account_lock(&self, id: &str) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(lock(&self.state).locks.entry(id.to_owned()).or_default())
    }

    /// Runs an upstream (paused ones only get their status).
    pub async fn start(&self, row: &UpstreamRow) {
        let l = self.account_lock(&row.public_id);
        let _g = l.lock().await;
        self.start_locked(row).await;
    }

    async fn start_locked(&self, row: &UpstreamRow) {
        let id = row.public_id.clone();
        lock(&self.state).known.insert(id.clone());
        let user_id = match self.user_public_id(row.user_id).await {
            Ok(Some(u)) => u,
            Ok(None) => {
                tracing::error!(account = %id, "upstream owner missing");
                return;
            }
            Err(err) => {
                tracing::error!(account = %id, err = %err, "upstream owner missing");
                return;
            }
        };
        if row.paused {
            self.record(
                &id,
                &user_id,
                Status {
                    state: UPSTREAM_PAUSED.to_owned(),
                    code: CODE_UPSTREAM_PAUSED,
                    since: Some(Utc::now()),
                    ..Status::default()
                },
            );
            return;
        }
        let (clients, rec, deliver) = {
            let st = lock(&self.state);
            if st.stopped || !st.started || st.running.contains_key(&id) {
                return;
            }
            (
                st.clients.get(&user_id).copied().unwrap_or(0),
                st.metrics.clone(),
                st.deliver.clone(),
            )
        };
        let mut cfg = match self.config(row) {
            Ok(cfg) => cfg,
            Err(err) => {
                tracing::error!(account = %id, err = %err, "upstream config");
                self.record(
                    &id,
                    &user_id,
                    Status {
                        state: UPSTREAM_AUTH_REQUIRED.to_owned(),
                        code: CODE_UPSTREAM_AUTH_REQUIRED,
                        since: Some(Utc::now()),
                        error: err.to_string(),
                        ..Status::default()
                    },
                );
                return;
            }
        };
        if let Some(rec) = &rec {
            let rec = Arc::clone(rec);
            let account = id.clone();
            cfg.on_request = Some(Arc::new(move || rec.upstream_request(&account)));
        }
        let idx = match mailindex::Store::open(&self.data_dir, &id).await {
            Ok(idx) => Arc::new(idx),
            Err(err) => {
                tracing::error!(account = %id, err = %err, "open upstream index");
                return;
            }
        };
        // Every commit that changes a state is pushed, whoever wrote it (a sync
        // round, Mailbox/set, Email/set, a sent message).
        {
            let me = self.me.clone();
            let (user, account) = (user_id.clone(), id.clone());
            idx.on_commit(move |states| {
                if let Some(m) = me.upgrade() {
                    m.publish_states(&user, &account, states);
                }
            });
        }
        if let Some(deliver) = deliver {
            let weak = Arc::downgrade(&idx);
            let (user, account) = (user_id.clone(), id.clone());
            idx.on_delivered(move |ids| {
                if let Some(idx) = weak.upgrade() {
                    deliver(&user, &account, &idx, ids);
                }
            });
        }
        let up = match upstream::new(cfg, Arc::clone(&idx)) {
            Ok(up) => up,
            Err(err) => {
                idx.close().await;
                tracing::error!(account = %id, err = %err, "upstream kind");
                return;
            }
        };
        let events = Arc::new(RunnerEvents {
            m: self.me.clone(),
            user_id: user_id.clone(),
            probed: AtomicBool::new(false),
        });
        let mut runner = Runner::new(&id, Arc::clone(&up), events, self.timing);
        runner.set_clients(clients);
        if let Some(rec) = rec {
            runner.set_metrics(rec);
        }
        let runner = Arc::new(runner);
        let stop = self.shutdown.child_token();
        let r = Arc::new(Managed {
            user_id,
            runner: Arc::clone(&runner),
            up,
            idx,
            stop: stop.clone(),
            task: Mutex::new(None),
        });
        {
            let mut st = lock(&self.state);
            if !st.stopped && !st.running.contains_key(&id) {
                let task = tokio::spawn(async move { runner.run(stop).await });
                *lock(&r.task) = Some(task);
                st.running.insert(id, r);
                return;
            }
        }
        r.stop().await;
    }

    /// Stops an upstream and starts it again from its current row (read inside the
    /// lock, so a restart never runs with settings older than the last save, and a
    /// deleted upstream stays stopped).
    pub async fn restart(&self, row: &UpstreamRow) {
        let l = self.account_lock(&row.public_id);
        let _g = l.lock().await;
        self.stop_one(&row.public_id).await;
        let fresh: Result<Option<UpstreamRow>, _> =
            sqlx::query_as("SELECT * FROM upstreams WHERE public_id = ? ORDER BY id LIMIT 1")
                .bind(&row.public_id)
                .fetch_optional(&self.db)
                .await;
        if let Ok(Some(fresh)) = fresh {
            self.start_locked(&fresh).await;
        }
    }

    /// Tells clients an upstream's name or default changed.
    pub async fn renamed(&self, row: &UpstreamRow) {
        if let Ok(Some(user)) = self.user_public_id(row.user_id).await {
            self.end_streams(&user);
        }
    }

    /// Stops an upstream whose row was deleted and deletes its index.
    pub async fn remove(&self, row: &UpstreamRow) {
        let id = &row.public_id;
        let l = self.account_lock(id);
        let _g = l.lock().await;
        self.stop_one(id).await;
        {
            let mut st = lock(&self.state);
            st.statuses.remove(id);
            st.known.remove(id);
        }
        if let Err(err) = mailindex::Store::remove(&self.data_dir, id).await {
            tracing::error!(account = %id, err = %err, "remove upstream index");
        }
        self.forget_metrics(id).await;
        self.notify_removed(id).await;
        if let Ok(Some(user)) = self.user_public_id(row.user_id).await {
            self.end_streams(&user);
        }
    }

    /// Stops and deletes the upstreams of a deleted user (rows are already gone).
    pub async fn remove_user(&self, user_public_id: &str) {
        let ids: Vec<String> = lock(&self.state)
            .running
            .iter()
            .filter(|(_, r)| r.user_id == user_public_id)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            let l = self.account_lock(&id);
            let _g = l.lock().await;
            self.stop_one(&id).await;
            lock(&self.state).known.remove(&id);
            if let Err(err) = mailindex::Store::remove(&self.data_dir, &id).await {
                tracing::error!(account = %id, err = %err, "remove upstream index");
            }
            self.forget_metrics(&id).await;
            self.notify_removed(&id).await;
        }
        let rows: Result<Vec<String>, _> = sqlx::query_scalar("SELECT public_id FROM upstreams")
            .fetch_all(&self.db)
            .await;
        if let Ok(rows) = rows {
            self.remove_stray_files(&rows.into_iter().collect()).await;
        }
    }

    async fn forget_metrics(&self, id: &str) {
        let rec = lock(&self.state).metrics.clone();
        if let Some(rec) = rec
            && let Err(err) = rec.forget(id).await
        {
            tracing::error!(account = %id, err = %err, "forget upstream metrics");
        }
    }

    async fn notify_removed(&self, id: &str) {
        let fns = lock(&self.state).removed.clone();
        for f in fns {
            f(id.to_owned()).await;
        }
    }

    async fn stop_one(&self, id: &str) {
        let r = lock(&self.state).running.remove(id);
        if let Some(r) = r {
            r.stop().await;
        }
    }

    /// Restarts upstreams whose connections depend on the changed settings.
    fn settings_changed(&self, keys: &[String]) {
        let proxy = keys
            .iter()
            .any(|k| k == SETTING_PROXY_DEFAULT || k == SETTING_PROXY_DEFAULT_PASSWORD);
        let private = keys.iter().any(|k| k == SETTING_ALLOW_PRIVATE_NETWORKS);
        if !proxy && !private {
            return;
        }
        let Some(m) = self.me.upgrade() else {
            return;
        };
        // The upstreams that exist now, as Go reads them inside the callback: the
        // rows are read later on a task, and an upstream added meanwhile starts
        // with the new settings anyway; restarting it too would race its start.
        let known = lock(&self.state).known.clone();
        self.background(async move {
            let rows: Vec<UpstreamRow> = match sqlx::query_as("SELECT * FROM upstreams")
                .fetch_all(&m.db)
                .await
            {
                Ok(rows) => rows,
                Err(err) => {
                    tracing::error!(err = %err, "restart upstreams for settings");
                    return;
                }
            };
            for row in rows {
                if known.contains(&row.public_id)
                    && (private || row.proxy_mode == crate::model::PROXY_FOLLOW)
                {
                    let m2 = Arc::clone(&m);
                    m.background(async move { m2.restart(&row).await });
                }
            }
        });
    }

    /// Is told how many push connections a user has (`jmapserver::Server::observe_streams`).
    pub fn set_clients(&self, user_public_id: &str, n: usize) {
        let rs: Vec<Arc<Managed>> = {
            let mut st = lock(&self.state);
            st.clients.insert(user_public_id.to_owned(), n);
            st.running
                .values()
                .filter(|r| r.user_id == user_public_id)
                .cloned()
                .collect()
        };
        for r in rs {
            r.runner.set_clients(n);
        }
    }

    /// The live status of an upstream, falling back to its stored one.
    pub fn status(&self, row: &UpstreamRow) -> Status {
        if row.paused {
            return Status {
                state: UPSTREAM_PAUSED.to_owned(),
                code: CODE_UPSTREAM_PAUSED,
                since: row.status_since.map(|t| t.0),
                ..Status::default()
            };
        }
        let r = lock(&self.state).running.get(&row.public_id).cloned();
        if let Some(r) = r {
            let st = r.runner.status();
            if !st.state.is_empty() {
                return st;
            }
        }
        Status {
            state: row.status.clone(),
            code: row.status_code.unwrap_or_default(),
            since: row.status_since.map(|t| t.0),
            error: text(&row.last_error).to_owned(),
            ..Status::default()
        }
    }

    /// The running upstream of `account_id`, or an [`UpstreamError`] for
    /// serverUnavailable when it is paused, still on its first sync, or not
    /// running. Reads may still use the handle's index when the upstream is
    /// unreachable but ready (both are returned); that choice is the caller's.
    pub fn lookup(&self, account_id: &str) -> (Option<Handle>, Option<UpstreamError>) {
        let (r, last) = {
            let st = lock(&self.state);
            (
                st.running.get(account_id).cloned(),
                st.statuses.get(account_id).cloned().unwrap_or_default(),
            )
        };
        let err = |status: &str, code: i64| UpstreamError {
            status: status.to_owned(),
            code,
        };
        let Some(r) = r else {
            // Not running: paused, or its settings could not be used.
            let e = match last.as_str() {
                UPSTREAM_AUTH_REQUIRED => err(UPSTREAM_AUTH_REQUIRED, CODE_UPSTREAM_AUTH_REQUIRED),
                UPSTREAM_PAUSED => err(UPSTREAM_PAUSED, CODE_UPSTREAM_PAUSED),
                _ => err(UPSTREAM_UNREACHABLE, CODE_UPSTREAM_UNREACHABLE),
            };
            return (None, Some(e));
        };
        let st = r.runner.status();
        if !r.idx.ready() {
            return (None, Some(err(UPSTREAM_SYNCING, CODE_UPSTREAM_SYNCING)));
        }
        let failed = matches!(
            st.state.as_str(),
            UPSTREAM_AUTH_REQUIRED | UPSTREAM_UNREACHABLE | UPSTREAM_PAUSED
        )
        .then(|| err(&st.state, st.code));
        let h = Handle {
            upstream: Arc::clone(&r.up),
            status: st,
        };
        (Some(h), failed)
    }

    /// The number of JMAP mailboxes (folders, or Gmail labels) in a running
    /// upstream's index; `None` while it is not running or not ready.
    pub async fn mailbox_count(&self, account_id: &str) -> Option<i64> {
        let r = lock(&self.state).running.get(account_id).cloned()?;
        if !r.idx.ready() {
            return None;
        }
        sqlx::query_scalar("SELECT count(*) FROM mailboxes WHERE hidden = ?")
            .bind(false)
            .fetch_one(r.idx.db())
            .await
            .ok()
    }

    /// Prunes every running upstream's changelog (cron).
    pub async fn trim(&self) -> Result<u64, Error> {
        let list: Vec<(String, Arc<Managed>)> = lock(&self.state)
            .running
            .iter()
            .map(|(id, r)| (id.clone(), Arc::clone(r)))
            .collect();
        let mut total = 0;
        let mut first_err = None;
        for (id, r) in list {
            match r.idx.trim(CHANGELOG_MAX_AGE, CHANGELOG_MAX_ENTRIES).await {
                Ok(n) => total += n,
                Err(err) => {
                    first_err.get_or_insert_with(|| Error::Internal(format!("{id}: {err}")));
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(total),
        }
    }

    /// Builds an `upstream::Config` from a row: decrypted secrets and the dialer
    /// with the upstream's proxy and the private-network guard.
    pub fn config(&self, row: &UpstreamRow) -> Result<upstream::Config, Error> {
        let open =
            |column: &str, purpose: &str, sealed: &Option<String>| -> Result<String, Error> {
                let sealed = text(sealed);
                if sealed.is_empty() {
                    return Ok(String::new());
                }
                let aad = Aad {
                    table: "upstreams",
                    row_id: &row.public_id,
                    column,
                };
                let b = self.ring.open(purpose, aad, sealed)?;
                Ok(String::from_utf8_lossy(&b).into_owned())
            };
        let pass = open(
            "password_sealed",
            PURPOSE_UPSTREAM_SECRET,
            &row.password_sealed,
        )?;
        let mut smtp_pass = open(
            "smtp_password_sealed",
            PURPOSE_UPSTREAM_SECRET,
            &row.smtp_password_sealed,
        )?;
        if smtp_pass.is_empty() {
            smtp_pass.clone_from(&pass);
        }
        let proxy = self.proxy_for(row)?;
        let mut smtp_user = text(&row.smtp_username);
        if smtp_user.is_empty() {
            smtp_user = text(&row.imap_username);
        }
        let allow_private = self.settings.bool(SETTING_ALLOW_PRIVATE_NETWORKS);
        let dialer = netx::Dialer::new(netx::Options {
            proxy: proxy.clone(),
            allow_private,
            timeout: Duration::ZERO,
        });
        let port = |p: Option<i64>| u16::try_from(p.unwrap_or_default()).unwrap_or_default();
        let mut cfg = upstream::Config::new(Arc::new(dialer));
        cfg.account_id.clone_from(&row.public_id);
        cfg.kind.clone_from(&row.kind);
        cfg.email.clone_from(&row.email);
        cfg.imap = upstream::Endpoint {
            host: text(&row.imap_host).to_owned(),
            port: port(row.imap_port),
            tls: text(&row.imap_tls).to_owned(),
            username: text(&row.imap_username).to_owned(),
            password: pass,
        };
        cfg.smtp = upstream::Endpoint {
            host: text(&row.smtp_host).to_owned(),
            port: port(row.smtp_port),
            tls: text(&row.smtp_tls).to_owned(),
            username: smtp_user.to_owned(),
            password: smtp_pass,
        };
        if let Some(o) = self.oauth()
            && let Some(p) = o.provider_for_kind(&row.kind)
        {
            o.log_start(row);
            let hc = http_client_for(proxy, allow_private, TOKEN_HTTP_TIMEOUT)?;
            self.oauth_callbacks(&mut cfg, &o, hc);
            cfg.api_base = p.api_base;
        }
        Ok(cfg)
    }

    /// Hands an OAuth upstream its token source.
    fn oauth_callbacks(&self, cfg: &mut upstream::Config, o: &Arc<OAuth>, hc: reqwest::Client) {
        let weak = Arc::downgrade(o);
        let id = cfg.account_id.clone();
        cfg.access_token = Some({
            let (weak, id) = (weak.clone(), id.clone());
            Arc::new(move || {
                let (weak, id, hc) = (weak.clone(), id.clone(), hc.clone());
                Box::pin(async move {
                    let Some(o) = weak.upgrade() else {
                        return Err(upstream::Error::new(
                            ErrorKind::Unreachable,
                            "oauth token",
                            ManagerError::OAuthGone,
                        ));
                    };
                    o.access_token(&id, &hc).await.map_err(|e| {
                        let kind = match e.kind {
                            TokenErrorKind::Auth => ErrorKind::Auth,
                            TokenErrorKind::Unreachable => ErrorKind::Unreachable,
                        };
                        upstream::Error::new(kind, e.op, e.source)
                    })
                })
            })
        });
        // The token cache is behind an async lock; the callbacks are synchronous.
        // Uncontended, the lock is taken at once.
        cfg.token_rejected = Some({
            let (weak, id, bg) = (weak.clone(), id.clone(), self.bg.clone());
            Arc::new(move |token: &str| {
                let Some(o) = weak.upgrade() else {
                    return;
                };
                let (id, token) = (id.clone(), token.to_owned());
                let mut f = Box::pin(async move { o.token_rejected(&id, &token).await });
                if (&mut f).now_or_never().is_none() {
                    bg.spawn(f);
                }
            })
        });
        cfg.token_owner = Some(Arc::new(move || {
            let Some(o) = weak.upgrade() else {
                return "-".to_owned();
            };
            let id = id.clone();
            Box::pin(async move { o.token_owner(&id).await })
                .now_or_never()
                .unwrap_or_else(|| "-".to_owned())
        }));
    }

    /// An HTTP client whose connections go through the upstream's proxy, or
    /// directly with the private-network guard.
    pub fn http_client(
        &self,
        row: &UpstreamRow,
        timeout: Duration,
    ) -> Result<reqwest::Client, Error> {
        let proxy = self.proxy_for(row)?;
        let allow_private = self.settings.bool(SETTING_ALLOW_PRIVATE_NETWORKS);
        Ok(http_client_for(proxy, allow_private, timeout)?)
    }

    /// Resolves an upstream's proxy mode to a proxy, or `None` for direct.
    pub fn proxy_for(&self, row: &UpstreamRow) -> Result<Option<netx::Proxy>, Error> {
        match row.proxy_mode.as_str() {
            PROXY_NONE => Ok(None),
            PROXY_CUSTOM => {
                let mut p =
                    netx::parse_proxy_url(text(&row.proxy_url)).map_err(ManagerError::from)?;
                let sealed = text(&row.proxy_password_sealed);
                if !sealed.is_empty() {
                    let aad = Aad {
                        table: "upstreams",
                        row_id: &row.public_id,
                        column: "proxy_password_sealed",
                    };
                    let b = self.ring.open(PURPOSE_PROXY_SECRET, aad, sealed)?;
                    p.password = String::from_utf8_lossy(&b).into_owned();
                }
                Ok(Some(p))
            }
            _ => {
                let def = self.settings.string(SETTING_PROXY_DEFAULT);
                if def.is_empty() {
                    return Ok(None);
                }
                let mut p = netx::parse_proxy_url(&def).map_err(ManagerError::from)?;
                p.password = self.settings.secret(SETTING_PROXY_DEFAULT_PASSWORD)?;
                Ok(Some(p))
            }
        }
    }

    async fn user_public_id(&self, id: i64) -> Result<Option<String>, sqlx::Error> {
        sqlx::query_scalar("SELECT public_id FROM users WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.db)
            .await
    }

    /// Stores a status and ends the user's streams when it changed.
    fn record(&self, account_id: &str, user_id: &str, st: Status) {
        let changed = {
            let mut s = lock(&self.state);
            let prev = s.statuses.insert(account_id.to_owned(), st.state.clone());
            prev.as_deref() != Some(st.state.as_str())
        };
        let _ = self.status_tx.send(StatusWrite {
            account_id: account_id.to_owned(),
            status: st,
        });
        if changed {
            self.end_streams(user_id);
        }
    }

    fn end_streams(&self, user_id: &str) {
        let n = lock(&self.state).notifier.clone();
        if let Some(n) = n {
            n.end_user_streams(user_id);
        }
    }

    async fn save_caps(&self, account_id: &str, caps: &upstream::Capabilities) {
        let Ok(b) = serde_json::to_string(caps) else {
            return;
        };
        let res =
            sqlx::query("UPDATE upstreams SET server_caps = ?, updated_at = ? WHERE public_id = ?")
                .bind(b)
                .bind(GoTime::now())
                .bind(account_id)
                .execute(&self.db)
                .await;
        if let Err(err) = res {
            tracing::warn!(account = %account_id, err = %err, "save upstream capabilities");
        }
    }

    /// Sends an upstream's new states to the user's push connections.
    fn publish_states(&self, user_id: &str, account_id: &str, states: States) {
        if states.is_empty() {
            return;
        }
        let n = lock(&self.state).notifier.clone();
        if let Some(n) = n {
            n.publish(user_id, changes(account_id, states));
        }
    }

    /// Pushes new states of types the gateway keeps outside the mail index
    /// (EmailSubmission, Identity). Index commits push themselves. Unknown or
    /// stopped accounts are ignored.
    pub async fn publish(&self, account_id: &str, states: States) {
        if states.is_empty() {
            return;
        }
        let (r, n) = {
            let st = lock(&self.state);
            (st.running.get(account_id).cloned(), st.notifier.clone())
        };
        let user_id = match r {
            Some(r) => r.user_id.clone(),
            None => {
                let owner: Result<Option<String>, _> = sqlx::query_scalar(
                    "SELECT users.public_id FROM upstreams JOIN users ON users.id = upstreams.user_id \
                     WHERE upstreams.public_id = ? LIMIT 1",
                )
                .bind(account_id)
                .fetch_optional(&self.db)
                .await;
                match owner {
                    Ok(Some(u)) => u,
                    _ => return,
                }
            }
        };
        if let Some(n) = n {
            n.publish(&user_id, changes(account_id, states));
        }
    }

    /// Hands an upstream failure a JMAP method met (an SMTP 535) to the account's
    /// runner, which then reports it like its own (authRequired).
    pub fn fail(&self, account_id: &str, err: upstream::Error) {
        let r = lock(&self.state).running.get(account_id).cloned();
        if let Some(r) = r {
            r.runner.fail(err);
        }
    }

    /// Finds the own address of a mailbox whose address is pending (a personal
    /// Microsoft account signed in with a Gmail address has an
    /// outlook_<hex>@outlook.com mailbox that no API reports) in the addresses of
    /// its newest mail, after its first sync. When found, the email (and so the
    /// primary identity) becomes that address, and a default name follows it.
    /// Without a match it stays pending; the next start looks again, and the
    /// admin may set it.
    async fn resolve_address(&self, account_id: &str, idx: &mailindex::Store) {
        let row: Option<UpstreamRow> =
            sqlx::query_as("SELECT * FROM upstreams WHERE public_id = ? ORDER BY id LIMIT 1")
                .bind(account_id)
                .fetch_optional(&self.db)
                .await
                .ok()
                .flatten();
        let Some(row) = row.filter(|r| r.address_pending) else {
            return;
        };
        let Some(o) = self.oauth() else {
            return;
        };
        let Some(p) = o.provider_for_kind(&row.kind) else {
            return;
        };
        let Some(own) = p.own_address else {
            return;
        };
        let mails: Vec<(String, String, String, String)> = match sqlx::query_as(
            "SELECT from_addr, to_addr, cc, bcc FROM emails WHERE orphaned_from = '' \
             ORDER BY received_at DESC LIMIT ?",
        )
        .bind(ADDRESS_SCAN_LIMIT)
        .fetch_all(idx.db())
        .await
        {
            Ok(m) => m,
            Err(err) => {
                tracing::warn!(account = %account_id, err = %err, "upstream address scan");
                return;
            }
        };
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut best = String::new();
        for (from, to, cc, bcc) in &mails {
            for col in [from, to, cc, bcc] {
                for a in mailindex::decode_addresses(col) {
                    let addr = a.email.to_lowercase();
                    if !own(&addr) {
                        continue;
                    }
                    let n = {
                        let c = counts.entry(addr.clone()).or_default();
                        *c += 1;
                        *c
                    };
                    if n > counts.get(&best).copied().unwrap_or(0) {
                        best = addr;
                    }
                }
            }
        }
        if best.is_empty() {
            tracing::info!(account = %account_id, scanned = mails.len(), "upstream address still pending");
            return;
        }
        let mut name = None;
        if row.name == format!("{} ({})", row.email, p.label) {
            match default_name(&self.db, row.user_id, &p.label, &best, true).await {
                Ok(n) => name = Some(n),
                Err(_) => return,
            }
        }
        // Only while still pending: an address the admin set meanwhile wins.
        let res = sqlx::query(
            "UPDATE upstreams SET email = ?, address_pending = ?, name = COALESCE(?, name), updated_at = ? \
             WHERE id = ? AND address_pending = ?",
        )
        .bind(&best)
        .bind(false)
        .bind(name)
        .bind(GoTime::now())
        .bind(row.id)
        .bind(true)
        .execute(&self.db)
        .await;
        match res {
            Ok(r) if r.rows_affected() > 0 => {}
            _ => return,
        }
        tracing::info!(account = %account_id, email = %best, "upstream address found");
        self.renamed(&row).await;
    }
}

fn changes(account_id: &str, states: States) -> Changes {
    let mut c = Changes::new();
    c.insert(
        account_id.to_owned(),
        states.into_iter().collect::<BTreeMap<_, _>>(),
    );
    c
}

/// Writes recorded statuses to the upstream rows, in order, until `stop`; what
/// is queued then is still written.
async fn write_statuses(
    db: SqlitePool,
    mut rx: mpsc::UnboundedReceiver<StatusWrite>,
    stop: CancellationToken,
) {
    loop {
        let w = tokio::select! {
            w = rx.recv() => w,
            () = stop.cancelled() => break,
        };
        let Some(w) = w else { return };
        write_status(&db, w).await;
    }
    while let Ok(w) = rx.try_recv() {
        write_status(&db, w).await;
    }
}

async fn write_status(db: &SqlitePool, w: StatusWrite) {
    let since = w.status.since.map_or_else(GoTime::zero, GoTime);
    let res = sqlx::query(
        "UPDATE upstreams SET status = ?, status_code = ?, status_since = ?, last_error = ?, updated_at = ? \
         WHERE public_id = ?",
    )
    .bind(&w.status.state)
    .bind(w.status.code)
    .bind(since)
    .bind(&w.status.error)
    .bind(GoTime::now())
    .bind(&w.account_id)
    .execute(db)
    .await;
    if let Err(err) = res {
        tracing::error!(account = %w.account_id, err = %err, "save upstream status");
    }
}

/// Connects one runner to the manager.
struct RunnerEvents {
    m: Weak<UpstreamManager>,
    user_id: String,
    probed: AtomicBool,
}

impl Events for RunnerEvents {
    fn status_changed(&self, account_id: &str, st: Status) {
        let Some(m) = self.m.upgrade() else {
            return;
        };
        tracing::info!(account = %account_id, status = %st.state, code = st.code, "upstream status");
        let ok = st.state == UPSTREAM_OK;
        m.record(account_id, &self.user_id, st);
        if ok && !self.probed.swap(true, Ordering::Relaxed) {
            let account = account_id.to_owned();
            let m2 = Arc::clone(&m);
            let shutdown = m.shutdown.clone();
            m.background(async move {
                tokio::select! {
                    () = shutdown.cancelled() => {}
                    () = m2.after_first_ok(&account) => {}
                }
            });
        }
    }

    fn progress(&self, _: &str, _: usize, _: usize) {}

    /// Needs no work: the index's commit hook already published the states.
    fn changed(&self, _: &str, _: &States) {}
}

impl UpstreamManager {
    /// Saves the server's capabilities and looks for a pending address once an
    /// upstream first reached ok.
    async fn after_first_ok(&self, account_id: &str) {
        let r = lock(&self.state).running.get(account_id).cloned();
        let Some(r) = r else {
            return;
        };
        if let Ok(Ok(caps)) = tokio::time::timeout(PROBE_TIMEOUT, r.up.probe()).await {
            self.save_caps(account_id, &caps).await;
        }
        self.resolve_address(account_id, &r.idx).await;
    }
}

/// Resolves names with the private-network guard of direct connections.
struct GuardedResolver {
    allow_private: bool,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow = self.allow_private;
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if !allow && addrs.iter().any(|a| netx::is_private(a.ip())) {
                return Err(Box::new(netx::Error::PrivateAddress(host))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// An HTTP client whose connections go through `proxy` (SOCKS5, names resolved by
/// the proxy) or directly; the guard applies to direct names and to the proxy.
fn http_client_for(
    proxy: Option<netx::Proxy>,
    allow_private: bool,
    timeout: Duration,
) -> Result<reqwest::Client, ManagerError> {
    let tls = netx::tls::default_client_config()?;
    let mut b = reqwest::Client::builder()
        .tls_backend_preconfigured((*tls).clone())
        .no_proxy()
        .dns_resolver(Arc::new(GuardedResolver { allow_private }))
        .connect_timeout(Duration::from_secs(20))
        .timeout(timeout)
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(4);
    if let Some(p) = proxy {
        let mut u = url::Url::parse(&format!(
            "socks5h://{}",
            netx::join_host_port(&p.host, &p.port.to_string())
        ))?;
        if !p.username.is_empty() || !p.password.is_empty() {
            // The url crate percent-encodes both.
            let _ = u.set_username(&p.username);
            let _ = u.set_password(Some(&p.password));
        }
        b = b.proxy(reqwest::Proxy::all(u.as_str())?);
    }
    Ok(b.build()?)
}

impl UpstreamRunner for UpstreamManager {
    fn http_client(&self, row: &UpstreamRow, timeout: Duration) -> Result<reqwest::Client, Error> {
        UpstreamManager::http_client(self, row, timeout)
    }

    fn start<'a>(&'a self, row: &'a UpstreamRow) -> BoxFuture<'a, ()> {
        Box::pin(UpstreamManager::start(self, row))
    }

    fn restart<'a>(&'a self, row: &'a UpstreamRow) -> BoxFuture<'a, ()> {
        Box::pin(UpstreamManager::restart(self, row))
    }

    fn restart_in_background(&self, row: UpstreamRow) {
        let Some(m) = self.me.upgrade() else {
            return;
        };
        self.background(async move { m.restart(&row).await });
    }
}

impl super::mail::Upstreams for UpstreamManager {
    fn lookup(&self, account_id: &str) -> (Option<super::mail::Handle>, Option<UpstreamError>) {
        let (h, err) = UpstreamManager::lookup(self, account_id);
        (
            h.map(|h| super::mail::Handle {
                upstream: h.upstream,
            }),
            err,
        )
    }
}

#[async_trait::async_trait]
impl super::submission::Manager for UpstreamManager {
    fn lookup(&self, account_id: &str) -> (Option<Arc<dyn Upstream>>, Option<UpstreamError>) {
        let (h, err) = UpstreamManager::lookup(self, account_id);
        (h.map(|h| h.upstream), err)
    }

    async fn publish(&self, account_id: &str, states: States) {
        UpstreamManager::publish(self, account_id, states).await;
    }

    fn fail(&self, account_id: &str, err: upstream::Error) {
        UpstreamManager::fail(self, account_id, err);
    }
}
