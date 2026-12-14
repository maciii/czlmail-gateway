use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rust_web_utils::cronutil::TickGuard;
use serde::Serialize;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use crate::handler::admin_errors::{ApiError, PublicError};
use crate::service::system::{go_opt_time_json, go_time_json};

/// How many runs of each task are kept in memory.
const HISTORY_SIZE: usize = 20;

/// The error a task run returns; its text is shown to the admin.
pub type TaskError = Box<dyn std::error::Error + Send + Sync>;

/// A run's short summary for the admin ("deleted 12") and its error, if any. A failed
/// run may still have a summary.
pub type TaskOutput = (String, Option<TaskError>);

/// What a task run resolves to.
pub type TaskFuture = Pin<Box<dyn Future<Output = TaskOutput> + Send>>;

/// The work of a task. The token is cancelled on shutdown.
pub type RunFn = Arc<dyn Fn(CancellationToken) -> TaskFuture + Send + Sync>;

/// A job run every `interval`, first right after [`Scheduler::start`].
#[derive(Clone)]
pub struct Task {
    pub name: String,
    pub interval: Duration,
    pub run: RunFn,
}

impl Task {
    /// A task from an async function returning the summary or an error.
    pub fn new<F, Fut>(name: impl Into<String>, interval: Duration, run: F) -> Self
    where
        F: Fn(CancellationToken) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<String, TaskError>> + Send + 'static,
    {
        let run = Arc::new(run);
        Self {
            name: name.into(),
            interval,
            run: Arc::new(move |ctx| {
                let fut = run(ctx);
                Box::pin(async move {
                    match fut.await {
                        Ok(s) => (s, None),
                        Err(e) => (String::new(), Some(e)),
                    }
                })
            }),
        }
    }
}

/// Wraps a pruner (deletes rows past their retention and returns how many) as a task.
pub fn prune_task<F, Fut, E>(name: impl Into<String>, every: Duration, prune: F) -> Task
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<i64, E>> + Send + 'static,
    E: Into<TaskError>,
{
    let prune = Arc::new(prune);
    Task {
        name: name.into(),
        interval: every,
        run: Arc::new(move |_ctx| {
            let fut = prune();
            Box::pin(async move {
                let (n, err) = match fut.await {
                    Ok(n) => (n, None),
                    Err(e) => (0, Some(e.into())),
                };
                (format!("deleted {n}"), err)
            })
        }),
    }
}

/// One execution of a task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Run {
    #[serde(rename = "startedAt", serialize_with = "go_time_json")]
    pub started_at: DateTime<Utc>,
    #[serde(rename = "finishedAt", serialize_with = "go_time_json")]
    pub finished_at: DateTime<Utc>,
    pub ok: bool,
    pub result: String,
    pub error: String,
    pub manual: bool,
}

/// A task as the task center shows it. `history` is newest first.
#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub name: String,
    #[serde(rename = "intervalSeconds")]
    pub interval_seconds: i64,
    pub running: bool,
    #[serde(rename = "nextRunAt", serialize_with = "go_opt_time_json")]
    pub next_run_at: Option<DateTime<Utc>>,
    #[serde(rename = "lastRun")]
    pub last_run: Option<Run>,
    pub history: Vec<Run>,
}

/// Errors of [`Scheduler::run_now`].
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("unknown task")]
    UnknownTask,
    #[error("task is running")]
    TaskRunning,
}

impl PublicError for Error {
    fn api_error(&self) -> Option<ApiError> {
        Some(match self {
            Error::UnknownTask => ApiError::TASK_NOT_FOUND,
            Error::TaskRunning => ApiError::TASK_RUNNING,
        })
    }
}

struct Entry {
    def: Task,
    guard: TickGuard,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    next: Option<DateTime<Utc>>,
    /// Oldest first.
    history: VecDeque<Run>,
}

impl Entry {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        // State is replaced in single assignments, so a poisoned lock still holds a
        // consistent value.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Runs tasks on their intervals; a run never overlaps the previous run of the same
/// task.
#[derive(Default)]
pub struct Scheduler {
    tasks: Vec<Arc<Entry>>,
    ctx: OnceLock<CancellationToken>,
    loops: Mutex<Vec<JoinHandle<()>>>,
}

impl Scheduler {
    /// An empty scheduler.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a task; call it before [`Scheduler::start`].
    pub fn add(&mut self, t: Task) {
        self.tasks.push(Arc::new(Entry {
            def: t,
            guard: TickGuard::new(),
            state: Mutex::new(State::default()),
        }));
    }

    /// Runs every task once and then on its interval until `ctx` is cancelled.
    pub fn start(&self, ctx: CancellationToken) {
        let _ = self.ctx.set(ctx.clone());
        let mut loops = self.loops.lock().unwrap_or_else(PoisonError::into_inner);
        for t in &self.tasks {
            loops.push(tokio::spawn(run_loop(Arc::clone(t), ctx.clone())));
        }
    }

    /// Waits until every task loop has returned, including a run in progress. Cancel
    /// the token given to [`Scheduler::start`] first.
    pub async fn wait(&self) {
        let loops = std::mem::take(&mut *self.loops.lock().unwrap_or_else(PoisonError::into_inner));
        for h in loops {
            if let Err(e) = h.await {
                tracing::error!(err = %e, "task loop ended abnormally");
            }
        }
    }

    /// Runs a task immediately and waits for it.
    pub async fn run_now(&self, name: &str) -> Result<Run, Error> {
        let t = self
            .tasks
            .iter()
            .find(|t| t.def.name == name)
            .ok_or(Error::UnknownTask)?;
        // Before start there is no shutdown token; such a run is never cancelled.
        let ctx = self.ctx.get().cloned().unwrap_or_default();
        run(t, true, ctx).await.ok_or(Error::TaskRunning)
    }

    /// Every task's status in registration order.
    pub fn list(&self) -> Vec<Status> {
        self.tasks
            .iter()
            .map(|t| {
                let st = t.state();
                let history: Vec<Run> = st.history.iter().rev().cloned().collect();
                Status {
                    name: t.def.name.clone(),
                    interval_seconds: i64::try_from(t.def.interval.as_secs()).unwrap_or(i64::MAX),
                    running: t.guard.is_running(),
                    next_run_at: st.next,
                    last_run: history.first().cloned(),
                    history,
                }
            })
            .collect()
    }
}

async fn run_loop(t: Arc<Entry>, ctx: CancellationToken) {
    let every = t.def.interval;
    let mut tick = tokio::time::interval_at(Instant::now() + every, every);
    // Like a Go ticker: a tick missed during a long run fires once, the rest are dropped.
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        let next = chrono::Duration::from_std(every)
            .ok()
            .map(|d| Utc::now() + d);
        t.state().next = next;
        run(&t, false, ctx.clone()).await;
        tokio::select! {
            () = ctx.cancelled() => return,
            _ = tick.tick() => {}
        }
    }
}

/// Executes `t` unless it is already running; `None` if it was.
async fn run(t: &Entry, manual: bool, ctx: CancellationToken) -> Option<Run> {
    let _permit = t.guard.try_acquire()?;
    let started_at = Utc::now();
    let (result, err) = (t.def.run)(ctx).await;
    let mut r = Run {
        started_at,
        finished_at: Utc::now(),
        ok: err.is_none(),
        result,
        error: String::new(),
        manual,
    };
    if let Some(e) = err {
        tracing::error!(task = %t.def.name, err = %e, "task failed");
        r.error = e.to_string();
    }
    let mut st = t.state();
    st.history.push_back(r.clone());
    while st.history.len() > HISTORY_SIZE {
        st.history.pop_front();
    }
    Some(r)
}
