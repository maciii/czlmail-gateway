use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{Error, ErrorKind, Hint, Metrics, SyncRequest, Upstream, classify};
use crate::pkg::jmapserver::{InitialSync, UPSTREAM_OK, UPSTREAM_SYNCING};
use crate::service::mailindex::States;

/// An upstream's state as the Session shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// `jmapserver::UPSTREAM_*`; "" before the first round.
    pub state: String,
    /// 0 when ok or syncing without error.
    pub code: i64,
    pub since: Option<DateTime<Utc>>,
    /// The last failure, for logs and the admin only.
    pub error: String,
    /// The first import, `None` once it finished.
    pub progress: Option<InitialSync>,
    /// When the last sync round completed; `None` before the first.
    pub last_sync: Option<DateTime<Utc>>,
}

/// Receives what a [`Runner`] does. Calls are made from the runner's task and
/// must not block for long.
pub trait Events: Send + Sync {
    /// A new state / code (not every progress tick).
    fn status_changed(&self, account_id: &str, st: Status);
    /// First-import progress.
    fn progress(&self, account_id: &str, done: usize, total: usize);
    /// New states after an index commit.
    fn changed(&self, account_id: &str, states: &States);
}

/// Timing of a [`Runner`]; zero fields use the defaults.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timing {
    /// 5 s
    pub backoff_min: Duration,
    /// 5 min
    pub backoff_max: Duration,
    /// 1 min
    pub throttled_min: Duration,
    /// 30 s: how often due folders are looked for.
    pub poll_tick: Duration,
    /// 300 ms
    pub hint_debounce: Duration,
    /// 30 min without push connections.
    pub idle_after: Duration,
    /// 24 h
    pub deep_sync_interval: Duration,
}

impl Timing {
    fn fill(mut self) -> Self {
        let def = |d: &mut Duration, v: Duration| {
            if d.is_zero() {
                *d = v;
            }
        };
        def(&mut self.backoff_min, Duration::from_secs(5));
        def(&mut self.backoff_max, Duration::from_secs(5 * 60));
        def(&mut self.throttled_min, Duration::from_secs(60));
        def(&mut self.poll_tick, Duration::from_secs(30));
        def(&mut self.hint_debounce, Duration::from_millis(300));
        def(&mut self.idle_after, Duration::from_secs(30 * 60));
        def(&mut self.deep_sync_interval, Duration::from_secs(24 * 3600));
        self
    }
}

/// How long a stopped watcher gets to log out before it is dropped.
const WATCH_STOP_GRACE: Duration = Duration::from_secs(10);

struct State {
    status: Status,
    clients: usize,
    last_client: Instant,
}

/// What the progress callback of a round needs.
struct Shared {
    id: String,
    events: Arc<dyn Events>,
    mu: Mutex<State>,
}

/// Keeps one upstream in sync until it is stopped.
pub struct Runner {
    shared: Arc<Shared>,
    up: Arc<dyn Upstream>,
    timing: Timing,
    metrics: Option<Arc<dyn Metrics>>,
    /// A client connected: sync everything now.
    wake: Notify,
    /// A JMAP method's upstream failure ([`Runner::fail`]).
    fail: Mutex<Option<Error>>,
    fail_wake: Notify,
}

/// The watcher returned without error while the session went on.
#[derive(Debug, thiserror::Error)]
#[error("upstream: watcher stopped")]
struct WatchEnded;

impl Runner {
    /// A runner for `up`. The caller owns `up` and closes it after
    /// [`Runner::run`] returns.
    pub fn new(
        account_id: &str,
        up: Arc<dyn Upstream>,
        events: Arc<dyn Events>,
        timing: Timing,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                id: account_id.to_owned(),
                events,
                mu: Mutex::new(State {
                    status: Status::default(),
                    clients: 0,
                    last_client: Instant::now(),
                }),
            }),
            up,
            timing: timing.fill(),
            metrics: None,
            wake: Notify::new(),
            fail: Mutex::new(None),
            fail_wake: Notify::new(),
        }
    }

    /// Records throttling and push latency; call it before [`Runner::run`].
    pub fn set_metrics(&mut self, m: Arc<dyn Metrics>) {
        self.metrics = Some(m);
    }

    /// The running upstream (for reads and writes by JMAP methods).
    pub fn upstream(&self) -> &Arc<dyn Upstream> {
        &self.up
    }

    /// The current status.
    pub fn status(&self) -> Status {
        self.shared.lock().status.clone()
    }

    /// Reports a failure a JMAP method met outside the runner's own connections
    /// (an SMTP 535 while sending): the current session ends with `err`, which
    /// is then handled like a sync failure (authRequired stops the runner).
    pub fn fail(&self, err: Error) {
        let mut slot = self.fail.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(err);
            drop(slot);
            self.fail_wake.notify_one();
        }
    }

    /// Tells the runner how many push connections the user has. A new
    /// connection triggers a full round; none for `idle_after` slows polling.
    pub fn set_clients(&self, n: usize) {
        let grew = {
            let mut st = self.shared.lock();
            let grew = n > st.clients;
            st.clients = n;
            st.last_client = Instant::now();
            grew
        };
        if grew {
            self.wake.notify_one();
        }
    }

    fn idle(&self) -> bool {
        let st = self.shared.lock();
        st.clients == 0 && st.last_client.elapsed() > self.timing.idle_after
    }

    /// Syncs and watches until `stop` is cancelled. Authentication failures
    /// stop it: the upstream waits in authRequired until the owner changes its
    /// credentials, which restarts the runner.
    pub async fn run(&self, stop: CancellationToken) {
        let mut backoff = Duration::ZERO;
        while !stop.is_cancelled() {
            let res = self.session(&stop, &mut backoff).await;
            if stop.is_cancelled() {
                return;
            }
            let ue = match res {
                Ok(()) => classify("sync", WatchEnded),
                Err(e) => e,
            };
            if ue.kind == ErrorKind::Throttled
                && let Some(m) = &self.metrics
            {
                m.rate_limited(&self.shared.id);
            }
            let (state, code) = ue.status();
            tracing::warn!(account = %self.shared.id, status = state, code, err = %ue, "upstream failed");
            self.shared.set_status(state, code, Some(&ue));
            if ue.kind == ErrorKind::Auth {
                stop.cancelled().await;
                return;
            }
            backoff = next_backoff(backoff, ue.kind, &self.timing);
            tokio::select! {
                () = stop.cancelled() => return,
                () = tokio::time::sleep(backoff) => {}
            }
        }
    }

    /// One connected period: a full round, then watching and polling until
    /// something fails. `Ok` only when `stop` was cancelled.
    async fn session(&self, stop: &CancellationToken, backoff: &mut Duration) -> Result<(), Error> {
        // The first attempt says syncing; a retry keeps its error status until
        // it imports something (progress) or completes, so the Session does not
        // flap.
        if !self.up.index().ready() && self.status().state.is_empty() {
            self.shared.set_status(UPSTREAM_SYNCING, 0, None);
        }
        let shared = Arc::clone(&self.shared);
        let first = SyncRequest {
            full: true,
            progress: Some(Arc::new(move |done, total| shared.progress(done, total))),
            ..SyncRequest::default()
        };
        let Some(res) = until(stop, self.sync(first)).await else {
            return Ok(());
        };
        res?;
        self.shared.set_status(UPSTREAM_OK, 0, None);
        *backoff = Duration::ZERO;

        let sess = stop.child_token();
        let (htx, mut hints) = mpsc::channel::<Hint>(64);
        let mut watcher = {
            let up = Arc::clone(&self.up);
            let sess = sess.clone();
            tokio::spawn(async move {
                let hint = move |h: Hint| {
                    // Full: a sync is coming anyway.
                    let _ = htx.try_send(h);
                };
                let res = up.watch(&sess, &hint).await;
                match res {
                    Ok(()) if !sess.is_cancelled() => Err(classify("watch", WatchEnded)),
                    other => other,
                }
            })
        };
        let res = self.watch_loop(stop, &mut hints, &mut watcher).await;
        sess.cancel();
        if !watcher.is_finished()
            && tokio::time::timeout(WATCH_STOP_GRACE, &mut watcher)
                .await
                .is_err()
        {
            watcher.abort();
        }
        res
    }

    async fn watch_loop(
        &self,
        stop: &CancellationToken,
        hints: &mut mpsc::Receiver<Hint>,
        watcher: &mut tokio::task::JoinHandle<Result<(), Error>>,
    ) -> Result<(), Error> {
        let tick = self.timing.poll_tick;
        let mut poll = tokio::time::interval_at(Instant::now() + tick, tick);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_deep = self
            .up
            .index()
            .meta()
            .last_full_sync
            .unwrap_or_else(Utc::now);
        loop {
            tokio::select! {
                () = stop.cancelled() => return Ok(()),
                res = &mut *watcher => {
                    return match res {
                        Ok(r) => r,
                        Err(e) => Err(classify("watch", e)),
                    };
                }
                () = self.fail_wake.notified() => {
                    let err = self.fail.lock().unwrap_or_else(PoisonError::into_inner).take();
                    if let Some(err) = err {
                        return Err(err);
                    }
                }
                () = self.wake.notified() => {
                    let req = SyncRequest { full: true, ..SyncRequest::default() };
                    match until(stop, self.sync(req)).await {
                        None => return Ok(()),
                        Some(r) => r?,
                    }
                }
                Some(h) = hints.recv() => {
                    // Push latency: from the upstream's hint to the change being published.
                    let hinted = Instant::now();
                    let Some(req) = until(stop, self.collect_hints(h, hints)).await else {
                        return Ok(());
                    };
                    let Some((states, res)) = until(stop, self.sync_states(req)).await else {
                        return Ok(());
                    };
                    if !states.is_empty() && let Some(m) = &self.metrics {
                        m.push_latency(&self.shared.id, hinted.elapsed());
                    }
                    res?;
                }
                _ = poll.tick() => {
                    let mut req = SyncRequest { idle: self.idle(), ..SyncRequest::default() };
                    let since = Utc::now().signed_duration_since(last_deep);
                    if since.to_std().unwrap_or_default() >= self.timing.deep_sync_interval {
                        req.deep = true;
                        req.full = true;
                        last_deep = Utc::now();
                    }
                    match until(stop, self.sync(req)).await {
                        None => return Ok(()),
                        Some(r) => r?,
                    }
                }
            }
        }
    }

    /// Waits `hint_debounce` for more hints and merges them into one request.
    async fn collect_hints(&self, first: Hint, more: &mut mpsc::Receiver<Hint>) -> SyncRequest {
        let mut names = BTreeSet::new();
        let mut all = false;
        let mut add = |h: Hint| {
            if h.mailbox.is_empty() {
                all = true;
            } else {
                names.insert(h.mailbox);
            }
        };
        add(first);
        let deadline = tokio::time::sleep(self.timing.hint_debounce);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                () = &mut deadline => break,
                h = more.recv() => match h {
                    Some(h) => add(h),
                    None => {
                        // The watcher is gone; its result ends the session next.
                        deadline.as_mut().await;
                        break;
                    }
                },
            }
        }
        SyncRequest {
            mailboxes: names.into_iter().collect(),
            full: all,
            idle: self.idle(),
            ..SyncRequest::default()
        }
    }

    async fn sync(&self, req: SyncRequest) -> Result<(), Error> {
        self.sync_states(req).await.1
    }

    /// Runs one round, publishes the changed states and returns them.
    async fn sync_states(&self, req: SyncRequest) -> (States, Result<(), Error>) {
        let (states, res) = self.up.sync(req).await;
        if !states.is_empty() {
            self.shared.events.changed(&self.shared.id, &states);
        }
        if res.is_ok() {
            self.shared.lock().status.last_sync = Some(Utc::now());
        }
        (states, res)
    }
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.mu.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_status(&self, state: &str, code: i64, err: Option<&Error>) {
        let (changed, st) = {
            let mut g = self.lock();
            let s = &mut g.status;
            let changed = s.state != state || s.code != code;
            if changed {
                s.state = state.to_owned();
                s.code = code;
                s.since = Some(Utc::now());
            }
            if let Some(e) = err {
                s.error = e.to_string();
            } else if state == UPSTREAM_OK {
                s.error.clear();
            }
            if state != UPSTREAM_SYNCING {
                s.progress = None;
            }
            (changed, s.clone())
        };
        if changed {
            self.events.status_changed(&self.id, st);
        }
    }

    fn progress(&self, done: usize, total: usize) {
        let state = self.lock().status.state.clone();
        if state != UPSTREAM_SYNCING {
            // A retry of the first sync got through: it is importing again.
            self.set_status(UPSTREAM_SYNCING, 0, None);
        }
        self.lock().status.progress = Some(InitialSync {
            done: i64::try_from(done).unwrap_or(i64::MAX),
            total: i64::try_from(total).unwrap_or(i64::MAX),
        });
        self.events.progress(&self.id, done, total);
    }
}

/// Runs `fut` until `stop` is cancelled; `None` when it was.
async fn until<T>(stop: &CancellationToken, fut: impl Future<Output = T>) -> Option<T> {
    tokio::select! {
        () = stop.cancelled() => None,
        v = fut => Some(v),
    }
}

fn next_backoff(cur: Duration, kind: ErrorKind, t: &Timing) -> Duration {
    let min = if kind == ErrorKind::Throttled {
        t.throttled_min
    } else {
        t.backoff_min
    };
    if cur < min {
        return min;
    }
    (cur * 2).min(t.backoff_max)
}

#[cfg(test)]
#[path = "runner_test.rs"]
mod runner_test;
