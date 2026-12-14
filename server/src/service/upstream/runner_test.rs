#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::io::AsyncWrite;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::pkg::imapc;
use crate::pkg::jmapserver::{
    CODE_UPSTREAM_AUTH_REQUIRED, CODE_UPSTREAM_RATE_LIMITED, CODE_UPSTREAM_UNREACHABLE,
    UPSTREAM_AUTH_REQUIRED, UPSTREAM_UNREACHABLE,
};
use crate::service::mailindex::{self, Store};
use crate::service::upstream::NotFound;
use crate::service::upstream::{Capabilities, SearchQuery};

/// An upstream whose sync results are scripted.
struct Fake {
    idx: Arc<Store>,
    errs: Mutex<VecDeque<Option<Error>>>,
    syncs: Mutex<Vec<SyncRequest>>,
    watch_err: Mutex<Option<tokio::sync::oneshot::Receiver<Error>>>,
    /// Sends one hint after the first sync; the hinted round changes Email.
    hinting: bool,
}

impl Fake {
    fn sync_count(&self) -> usize {
        self.syncs.lock().unwrap().len()
    }
}

#[async_trait]
impl Upstream for Fake {
    async fn probe(&self) -> Result<Capabilities, Error> {
        unimplemented!()
    }

    async fn sync(&self, req: SyncRequest) -> (States, Result<(), Error>) {
        let hinted = !req.mailboxes.is_empty();
        self.syncs.lock().unwrap().push(req);
        let err = self.errs.lock().unwrap().pop_front().flatten();
        let mut out = (States::new(), Ok(()));
        match err {
            Some(e) => out.1 = Err(e),
            None if !self.idx.ready() => {
                self.idx
                    .write(async |tx: &mut mailindex::Tx| {
                        tx.set_ready();
                        Ok::<_, mailindex::Error>(())
                    })
                    .await
                    .unwrap();
                out.0.insert("Email".into(), "x".into());
            }
            None => {}
        }
        if self.hinting && hinted {
            out = (
                States::from([("Email".into(), "after-hint".into())]),
                Ok(()),
            );
        }
        out
    }

    async fn watch(
        &self,
        stop: &CancellationToken,
        hint: &(dyn Fn(Hint) + Send + Sync),
    ) -> Result<(), Error> {
        if self.hinting {
            let first = self.watch_err.lock().unwrap().take().is_some();
            if first {
                hint(Hint {
                    mailbox: "INBOX".into(),
                });
            }
            stop.cancelled().await;
            return Ok(());
        }
        let rx = self.watch_err.lock().unwrap().take();
        match rx {
            Some(rx) => tokio::select! {
                () = stop.cancelled() => Ok(()),
                r = rx => match r {
                    Ok(e) => Err(e),
                    Err(_) => { stop.cancelled().await; Ok(()) }
                },
            },
            None => {
                stop.cancelled().await;
                Ok(())
            }
        }
    }

    fn index(&self) -> &Arc<Store> {
        &self.idx
    }

    async fn fetch_raw(
        &self,
        _: &str,
        _: &mut (dyn AsyncWrite + Unpin + Send),
    ) -> Result<(), Error> {
        unimplemented!()
    }
    async fn fetch_section(
        &self,
        _: &str,
        _: &str,
        _: &mut (dyn AsyncWrite + Unpin + Send),
    ) -> Result<(), Error> {
        unimplemented!()
    }
    async fn search(&self, _: &str, _: &SearchQuery) -> Result<Vec<String>, Error> {
        unimplemented!()
    }
    async fn set_keywords(
        &self,
        _: &[String],
        _: &[String],
        _: &[String],
    ) -> Result<States, Error> {
        unimplemented!()
    }
    async fn move_emails(&self, _: &[String], _: &str) -> Result<States, Error> {
        unimplemented!()
    }
    async fn copy_emails(&self, _: &[String], _: &str) -> Result<(Vec<String>, States), Error> {
        unimplemented!()
    }
    async fn append(
        &self,
        _: &str,
        _: &[u8],
        _: &[String],
        _: Option<DateTime<Utc>>,
    ) -> Result<(String, States), Error> {
        unimplemented!()
    }
    async fn destroy(&self, _: &[String]) -> Result<States, Error> {
        unimplemented!()
    }
    async fn create_mailbox(&self, _: &str, _: &str) -> Result<(String, States), Error> {
        unimplemented!()
    }
    async fn rename_mailbox(&self, _: &str, _: &str, _: &str) -> Result<States, Error> {
        unimplemented!()
    }
    async fn delete_mailbox(&self, _: &str) -> Result<States, Error> {
        unimplemented!()
    }
    fn close(&self) {}
}

#[derive(Default)]
struct Events {
    statuses: Mutex<Vec<Status>>,
    changed: Mutex<usize>,
}

impl super::Events for Events {
    fn status_changed(&self, _: &str, st: Status) {
        self.statuses.lock().unwrap().push(st);
    }
    fn progress(&self, _: &str, _: usize, _: usize) {}
    fn changed(&self, _: &str, _: &States) {
        *self.changed.lock().unwrap() += 1;
    }
}

impl Events {
    fn states(&self) -> Vec<String> {
        self.statuses
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.state.clone())
            .collect()
    }
}

async fn wait_for(cond: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "condition not reached"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

struct Harness {
    fake: Arc<Fake>,
    ev: Arc<Events>,
    runner: Arc<Runner>,
    stop: CancellationToken,
    task: Option<tokio::task::JoinHandle<()>>,
    watch_tx: Option<tokio::sync::oneshot::Sender<Error>>,
    _dir: tempfile::TempDir,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

const FAST: Timing = Timing {
    backoff_min: Duration::from_millis(10),
    backoff_max: Duration::from_millis(40),
    throttled_min: Duration::from_millis(20),
    poll_tick: Duration::from_secs(3600),
    hint_debounce: Duration::ZERO,
    idle_after: Duration::ZERO,
    deep_sync_interval: Duration::ZERO,
};

async fn start(
    errs: Vec<Option<Error>>,
    hinting: bool,
    metrics: Option<Arc<dyn Metrics>>,
) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let idx = Arc::new(Store::open(dir.path(), "acc").await.unwrap());
    let (tx, rx) = tokio::sync::oneshot::channel();
    let fake = Arc::new(Fake {
        idx,
        errs: Mutex::new(errs.into()),
        syncs: Mutex::new(Vec::new()),
        watch_err: Mutex::new(Some(rx)),
        hinting,
    });
    let ev = Arc::new(Events::default());
    let mut runner = Runner::new("acc", fake.clone(), ev.clone(), FAST);
    if let Some(m) = metrics {
        runner.set_metrics(m);
    }
    let runner = Arc::new(runner);
    let stop = CancellationToken::new();
    let task = {
        let (r, s) = (runner.clone(), stop.clone());
        tokio::spawn(async move { r.run(s).await })
    };
    Harness {
        fake,
        ev,
        runner,
        stop,
        task: Some(task),
        watch_tx: Some(tx),
        _dir: dir,
    }
}

fn status_err(command: &str, status: &str, code: &str, text: &str) -> imapc::Error {
    imapc::Error::Status(imapc::StatusError {
        command: command.into(),
        status: status.into(),
        code: code.into(),
        text: text.into(),
    })
}

#[tokio::test]
async fn test_runner_first_sync_then_ok() {
    let h = start(vec![], false, None).await;
    wait_for(|| h.runner.status().state == UPSTREAM_OK).await;
    assert_eq!(h.ev.states(), vec![UPSTREAM_SYNCING, UPSTREAM_OK]);
    // A client connecting triggers a full round.
    h.runner.set_clients(1);
    wait_for(|| {
        let s = h.fake.syncs.lock().unwrap();
        s.len() >= 2 && s[1].full
    })
    .await;
}

#[tokio::test]
async fn test_runner_auth_stops() {
    let auth = classify(
        "login",
        status_err("LOGIN", "NO", "AUTHENTICATIONFAILED", ""),
    );
    let h = start(vec![Some(auth)], false, None).await;
    wait_for(|| h.runner.status().state == UPSTREAM_AUTH_REQUIRED).await;
    assert_eq!(h.runner.status().code, CODE_UPSTREAM_AUTH_REQUIRED);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(h.fake.sync_count(), 1, "retried after auth failure");
}

#[tokio::test]
async fn test_runner_unreachable_backs_off() {
    let net = || {
        classify(
            "dial",
            std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
        )
    };
    let throttled = classify("select", status_err("SELECT", "NO", "LIMIT", ""));
    let mut h = start(vec![Some(net()), Some(throttled), None], false, None).await;
    wait_for(|| h.runner.status().state == UPSTREAM_OK).await;
    // The retry keeps the error status (no flapping back to syncing); the code
    // follows the failure: network 50210, then throttled 42910.
    assert_eq!(
        h.ev.states(),
        vec![
            UPSTREAM_SYNCING,
            UPSTREAM_UNREACHABLE,
            UPSTREAM_UNREACHABLE,
            UPSTREAM_OK
        ]
    );
    let codes: Vec<i64> = h.ev.statuses.lock().unwrap()[1..3]
        .iter()
        .map(|s| s.code)
        .collect();
    assert_eq!(
        codes,
        vec![CODE_UPSTREAM_UNREACHABLE, CODE_UPSTREAM_RATE_LIMITED]
    );

    // The watcher failing restarts the session.
    let before = h.fake.sync_count();
    h.watch_tx.take().unwrap().send(net()).ok();
    wait_for(|| h.fake.sync_count() > before).await;
    wait_for(|| h.runner.status().state == UPSTREAM_OK).await;
}

#[tokio::test]
async fn runner_fail_ends_session() {
    let h = start(vec![], false, None).await;
    wait_for(|| h.runner.status().state == UPSTREAM_OK).await;
    h.runner
        .fail(Error::new(ErrorKind::Auth, "smtp auth", NotFound));
    wait_for(|| h.runner.status().state == UPSTREAM_AUTH_REQUIRED).await;
}

#[derive(Default)]
struct RecMetrics {
    limited: Mutex<usize>,
    latencies: Mutex<Vec<Duration>>,
}

impl Metrics for RecMetrics {
    fn rate_limited(&self, _: &str) {
        *self.limited.lock().unwrap() += 1;
    }
    fn push_latency(&self, _: &str, d: Duration) {
        self.latencies.lock().unwrap().push(d);
    }
}

#[tokio::test]
async fn test_runner_metrics() {
    // A throttled first attempt counts one rate-limit hit, then a hint is pushed.
    let throttled = classify("select", status_err("SELECT", "NO", "LIMIT", ""));
    let m = Arc::new(RecMetrics::default());
    let mut timing = FAST;
    timing.hint_debounce = Duration::from_millis(300);
    let dir = tempfile::tempdir().unwrap();
    let idx = Arc::new(Store::open(dir.path(), "acc").await.unwrap());
    let (_tx, rx) = tokio::sync::oneshot::channel();
    let fake = Arc::new(Fake {
        idx,
        errs: Mutex::new(vec![Some(throttled)].into()),
        syncs: Mutex::new(Vec::new()),
        watch_err: Mutex::new(Some(rx)),
        hinting: true,
    });
    let mut runner = Runner::new("acc", fake, Arc::new(Events::default()), timing);
    runner.set_metrics(m.clone());
    let runner = Arc::new(runner);
    let stop = CancellationToken::new();
    let task = {
        let (r, s) = (runner.clone(), stop.clone());
        tokio::spawn(async move { r.run(s).await })
    };
    wait_for(|| m.latencies.lock().unwrap().len() == 1).await;
    assert_eq!(*m.limited.lock().unwrap(), 1, "rate-limit hits");
    // The hint is debounced before the round starts.
    let lat = m.latencies.lock().unwrap()[0];
    assert!(
        lat >= Duration::from_millis(300),
        "latency {lat:?} shorter than the hint debounce"
    );
    assert!(
        runner.status().last_sync.is_some(),
        "last_sync not set after a completed round"
    );
    stop.cancel();
    task.await.unwrap();
}
