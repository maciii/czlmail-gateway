//! Detached catalogue retention tasks, with the old task-centre shape.
//! No worker, timer, filesystem cleanup, external callback, or HTTP run-now
//! route starts by default. The owner holds the only writable snapshot handle.
use crate::protocol::legacy_time;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use rusqlite::{Connection, TransactionBehavior, params};
use serde_json::{Value, json};
use std::{collections::{BTreeMap, VecDeque}, sync::Mutex};

const INTERVAL_SECONDS: i64 = 6 * 60 * 60;
const HISTORY: usize = 20;
const MAX_ROWS: usize = 10_000;
pub(crate) const TASKS:[Task;5]=[Task::AdminSessions,Task::AuditLogs,Task::UpstreamMetrics,
    Task::PushSubscriptions,Task::Submissions];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Task {
    AdminSessions,
    AuditLogs,
    UpstreamMetrics,
    PushSubscriptions,
    Submissions,
}
impl Task {
    pub fn named(name:&str)->Option<Self>{TASKS.into_iter().find(|s|s.name()==name)}
    pub fn name(self) -> &'static str {
        match self {
            Task::AdminSessions => "admin_sessions",
            Task::AuditLogs => "audit_logs",
            Task::UpstreamMetrics=>"upstream_metrics",
            Task::PushSubscriptions=>"push_subscriptions",
            Task::Submissions => "submissions",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum MaintenanceError {
    #[error("task is running")]
    Running,
    #[error("detached maintenance is stopped or unavailable")]
    Stopped,
    #[error("catalogue cleanup failed")]
    Storage,
}

#[derive(Default)]
struct Slot {
    running: bool,
    next: Option<DateTime<Utc>>,
    history: VecDeque<Value>,
}

pub struct DetachedMaintenance {
    catalogue: Mutex<Connection>,
    scheduler: Mutex<(bool, BTreeMap<Task, Slot>)>,
}

impl DetachedMaintenance {
    /// This connection is writable only for the detached, explicitly owned
    /// Go catalogue copy. The constructor does not register a periodic job.
    pub fn from_owned_catalogue(catalogue: Connection) -> Self {
        Self {
            catalogue: Mutex::new(catalogue),
            scheduler: Mutex::new((false,TASKS.into_iter().map(|task| (task,Slot::default())).collect())),
        }
    }

    pub fn status(&self) -> Result<Value, MaintenanceError> {
        let g = self.scheduler.lock().map_err(|_| MaintenanceError::Stopped)?;
        Ok(json!(TASKS.iter().map(|kind| {
            let slot = &g.1[kind];
            json!({"name":kind.name(),"intervalSeconds":INTERVAL_SECONDS,
                "running":slot.running,"nextRunAt":slot.next.as_ref().map(format_time),
                "lastRun":slot.history.front(),"history":slot.history})
        }).collect::<Vec<_>>()))
    }

    /// Prevent new starts, while permitting an already-started transaction to
    /// finish. A host may release the snapshot only when the return value is true.
    pub fn stop(&self) -> Result<bool, MaintenanceError> {
        let mut g = self.scheduler.lock().map_err(|_| MaintenanceError::Stopped)?;
        g.0 = true;
        Ok(g.1.values().all(|slot| !slot.running))
    }

    /// Coalesce missed ticks into the single due run. A trusted host supplies
    /// the time; no task chooses the wall clock or starts itself.
    pub fn run(
        &self, kind: Task, manual: bool, now: DateTime<Utc>,
        finish_clock: impl FnOnce() -> DateTime<Utc>,
    ) -> Result<Option<Value>, MaintenanceError> {
        {
            let mut g = self.scheduler.lock().map_err(|_| MaintenanceError::Stopped)?;
            if g.0 { return Err(MaintenanceError::Stopped); }
            let slot = g.1.get_mut(&kind).ok_or(MaintenanceError::Stopped)?;
            if slot.running { return Err(MaintenanceError::Running); }
            if !manual {
                if slot.next.as_ref().is_some_and(|next| &now < next) { return Ok(None); }
                slot.next = Some(now.checked_add_signed(Duration::seconds(INTERVAL_SECONDS))
                    .ok_or(MaintenanceError::Stopped)?);
            }
            slot.running = true;
        }
        let permit = Permit { task: kind, scheduler: &self.scheduler };
        let outcome = self.catalogue.lock().map_err(|_| MaintenanceError::Storage)
            .and_then(|mut db| prune(&mut db, kind, now.clone()).map_err(|_| MaintenanceError::Storage));
        let done = finish_clock().max(now);
        let row = json!({"startedAt":format_time(&now),"finishedAt":format_time(&done),
            "ok":outcome.is_ok(),"result":outcome.as_ref().map(|n|format!("deleted {n}")).unwrap_or_default(),
            "error":outcome.err().map(|e|e.to_string()).unwrap_or_default(),"manual":manual});
        let mut g = self.scheduler.lock().map_err(|_| MaintenanceError::Stopped)?;
        let slot = g.1.get_mut(&kind).ok_or(MaintenanceError::Stopped)?;
        slot.history.push_front(row.clone());
        slot.history.truncate(HISTORY);
        drop(g);
        drop(permit);
        Ok(Some(row))
    }
}

struct Permit<'a> {
    task: Task,
    scheduler: &'a Mutex<(bool,BTreeMap<Task,Slot>)>,
}
impl Drop for Permit<'_> {
    fn drop(&mut self) {
        if let Ok(mut g) = self.scheduler.lock() {
            if let Some(slot) = g.1.get_mut(&self.task) { slot.running = false; }
        }
    }
}

fn format_time(t: &DateTime<Utc>) -> String { t.to_rfc3339_opts(SecondsFormat::AutoSi, true) }

fn decode_time(s: &str) -> rusqlite::Result<DateTime<Utc>> {
    let canonical = legacy_time(s).ok_or(rusqlite::Error::InvalidQuery)?;
    DateTime::parse_from_rfc3339(&canonical).map(|v|v.with_timezone(&Utc))
        .map_err(|_|rusqlite::Error::InvalidQuery)
}

fn cutoff(now: &DateTime<Utc>, days: i64) -> rusqlite::Result<DateTime<Utc>> {
    now.checked_sub_signed(Duration::days(days)).ok_or(rusqlite::Error::InvalidQuery)
}

fn prune(db: &mut Connection, kind: Task, now: DateTime<Utc>) -> rusqlite::Result<usize> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut deleted = 0;
    match kind {
        Task::AdminSessions => {
            let cut = cutoff(&now,7)?;
            let stale = {
                let mut q = tx.prepare("SELECT id,expires_at,last_seen_at FROM admin_sessions ORDER BY id LIMIT 10001")?;
                let mut rows = q.query([])?;
                let (mut scanned,mut out) = (0,Vec::new());
                while let Some(r) = rows.next()? {
                    scanned += 1;
                    if scanned > MAX_ROWS { return Err(rusqlite::Error::InvalidQuery); }
                    let absolute: String = r.get(1)?;
                    let idle: String = r.get(2)?;
                    if decode_time(&absolute)? <= now || decode_time(&idle)? <= cut {
                        out.push(r.get::<_,i64>(0)?);
                    }
                }
                out
            };
            for id in stale {
                deleted += tx.execute("DELETE FROM admin_sessions WHERE id=?", [id])?;
            }
        }
        Task::AuditLogs => {
            let cut = cutoff(&now,180)?;
            let stale = {
                let mut q = tx.prepare("SELECT id,created_at FROM audit_logs ORDER BY id LIMIT 10001")?;
                let mut rows=q.query([])?;
                let (mut scanned,mut out)=(0,Vec::new());
                while let Some(r)=rows.next()? {
                    scanned+=1;
                    if scanned>MAX_ROWS {return Err(rusqlite::Error::InvalidQuery);}
                    let created: String=r.get(1)?;
                    if decode_time(&created)?<cut {out.push(r.get::<_,i64>(0)?);}
                }
                out
            };
            for id in stale { deleted += tx.execute("DELETE FROM audit_logs WHERE id=?", [id])?; }
        }
        Task::UpstreamMetrics => {
            let cut=cutoff(&now,30)?;
            let stale={
                let mut q=tx.prepare("SELECT account_id,hour FROM upstream_metric_hours
                    ORDER BY account_id,hour LIMIT 10001")?;
                let mut rows=q.query([])?;
                let (mut scanned,mut out)=(0,Vec::new());
                while let Some(row)=rows.next()? {
                    scanned+=1;
                    if scanned>MAX_ROWS{return Err(rusqlite::Error::InvalidQuery);}
                    let hour:String=row.get(1)?;
                    if decode_time(&hour)?<cut{out.push((row.get::<_,String>(0)?,hour));}
                }
                out
            };
            for (id,hour) in stale{
                deleted+=tx.execute("DELETE FROM upstream_metric_hours WHERE account_id=? AND hour=?",params![id,hour])?;
            }
        }
        Task::PushSubscriptions => {
            // Never select endpoint, unsealed values, or verification fields.
            let stale={
                let mut q=tx.prepare("SELECT id,expires FROM push_subscriptions ORDER BY id LIMIT 10001")?;
                let mut rows=q.query([])?;
                let (mut scanned,mut out)=(0,Vec::new());
                while let Some(row)=rows.next()? {
                    scanned+=1;
                    if scanned>MAX_ROWS{return Err(rusqlite::Error::InvalidQuery);}
                    let expires:String=row.get(1)?;
                    if decode_time(&expires)?<now{out.push(row.get::<_,i64>(0)?);}
                }
                out
            };
            for id in stale{deleted+=tx.execute("DELETE FROM push_subscriptions WHERE id=?",[id])?;}
        }
        Task::Submissions => {
            let cut = cutoff(&now,7)?;
            let stale = {
                let mut q = tx.prepare("SELECT id,account_id,public_id,created_at
                    FROM email_submissions ORDER BY id LIMIT 10001")?;
                let mut rows=q.query([])?;
                let (mut scanned,mut out)=(0,Vec::new());
                while let Some(r)=rows.next()? {
                    scanned+=1;
                    if scanned>MAX_ROWS {return Err(rusqlite::Error::InvalidQuery);}
                    let created: String=r.get(3)?;
                    if decode_time(&created)?<cut {
                        out.push((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?));
                    }
                }
                out
            };
            let mark = now.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
            for (id,account,public) in stale {
                deleted += tx.execute("DELETE FROM email_submissions WHERE id=?", [id])?;
                tx.execute("INSERT INTO object_changes(account_id,type,object_id,kind,created_at)
                    VALUES(?,'EmailSubmission',?,'destroyed',?)",params![account,public,mark])?;
            }
            let trim = cutoff(&now,30)?;
            let stale = {
                let mut q = tx.prepare("SELECT seq,account_id,type,created_at FROM object_changes ORDER BY seq LIMIT 10001")?;
                let mut rows=q.query([])?;
                let (mut scanned,mut out)=(0,Vec::new());
                while let Some(r)=rows.next()? {
                    scanned+=1;
                    if scanned>MAX_ROWS {return Err(rusqlite::Error::InvalidQuery);}
                    let created: String=r.get(3)?;
                    if decode_time(&created)?<trim {
                        out.push((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?));
                    }
                }
                out
            };
            for (seq,account,kind) in stale {
                tx.execute("INSERT INTO object_change_floors(account_id,type,min_seq) VALUES(?,?,?)
                    ON CONFLICT(account_id,type) DO UPDATE SET min_seq=max(min_seq,excluded.min_seq)",
                    params![account,kind,seq])?;
                deleted += tx.execute("DELETE FROM object_changes WHERE seq=?", [seq])?;
            }
        }
    }
    tx.commit()?;
    Ok(deleted)
}
