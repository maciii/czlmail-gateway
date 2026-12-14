//! Application-owned observations. Auth does not decide provider reachability.
use crate::mailindex::Error;
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    sync::{Arc, atomic::{AtomicBool, Ordering}},
};

#[derive(Clone)]
pub struct Status {
    pub state: String,
    pub since_utc: String,
    pub code: i64,
    pub progress: Option<(i64, i64)>,
}

#[derive(Clone)]
pub struct RunnerLease {
    id: String,
    token: Arc<AtomicBool>,
}
impl RunnerLease {
    pub(super) fn live(&self) -> bool { self.token.load(Ordering::Acquire) }
}

struct Run {
    token: Arc<AtomicBool>,
    status: Status,
    retiring: bool,
}
#[derive(Default)]
pub(super) struct Registry {
    running: BTreeMap<String, Run>,
    stopped: BTreeMap<String, String>,
}
impl Registry {
    pub fn start(&mut self, id: &str, status: Status) -> Result<RunnerLease, Error> {
        if self.running.contains_key(id) {
            return Err(Error::RunnerActive);
        }
        let status = checked(status)?;
        let token = Arc::new(AtomicBool::new(true));
        self.stopped.remove(id);
        self.running.insert(
            id.into(),
            Run {
                token: token.clone(),
                status,
                retiring: false,
            },
        );
        Ok(RunnerLease {
            id: id.into(),
            token,
        })
    }

    pub(super) fn owns_active(&self, account: &str, lease: &RunnerLease) -> bool {
        lease.id == account && self.running.get(account)
            .is_some_and(|run| !run.retiring && Arc::ptr_eq(&run.token, &lease.token))
    }

    pub fn update(&mut self, lease: &RunnerLease, status: Status) -> Result<bool, Error> {
        let Some(run) = self
            .running
            .get_mut(&lease.id)
            .filter(|run| !run.retiring && Arc::ptr_eq(&run.token, &lease.token))
        else {
            return Ok(false);
        };
        run.status = checked(status)?;
        Ok(true)
    }

    pub fn complete(&mut self, lease: &RunnerLease) -> bool {
        let Entry::Occupied(run) = self.running.entry(lease.id.clone()) else {
            return false;
        };
        if !Arc::ptr_eq(&run.get().token, &lease.token) {
            return false;
        }
        let last = run.remove();
        last.token.store(false, Ordering::Release);
        if !last.retiring {
            self.stopped.insert(lease.id.clone(), last.status.state);
        }
        true
    }

    pub fn retire(&mut self, id: &str) {
        if let Some(run) = self.running.get_mut(id) {
            run.retiring = true;
            run.token.store(false, Ordering::Release);
        }
        self.stopped.remove(id);
    }

    pub fn project(&self, id: &str, stored: Status, paused: bool) -> (Status, Availability) {
        if paused {
            return (
                Status {
                    state: "paused".into(),
                    ..stored
                },
                Availability::Stopped(Stopped::Paused),
            );
        }
        if let Some(live) = self.running.get(id).filter(|run| !run.retiring) {
            let view = if live.status.state.is_empty() {
                stored
            } else {
                live.status.clone()
            };
            return (view, Availability::Running);
        }
        let reason = match self.stopped.get(id).unwrap_or(&stored.state).as_str() {
            "authRequired" => Stopped::AuthRequired,
            "paused" => Stopped::Paused,
            _ => Stopped::Unreachable,
        };
        (stored, Availability::Stopped(reason))
    }
}
impl Drop for Registry {
    fn drop(&mut self) {
        for run in self.running.values() {
            run.token.store(false, Ordering::Release);
        }
    }
}

fn checked(mut status: Status) -> Result<Status, Error> {
    status.since_utc = canonical(Some(&status.since_utc)).ok_or(Error::BadTimestamp)?;
    Ok(status)
}
pub(super) enum Availability {
    Running,
    Stopped(Stopped),
}
pub(super) enum Stopped {
    Paused,
    AuthRequired,
    Unreachable,
}

// The original Go driver persists offsets and up to 9 fractional digits.
// Canonicalize to Go time.Time.UTC().MarshalJSON(), preserving nanoseconds
// and valid old SQLite layouts with omitted UTC offset.
pub(super) fn canonical(value: Option<&str>) -> Option<String> {
    let Some(raw) = value else {
        return Some("0001-01-01T00:00:00Z".into());
    };
    let raw = raw.trim();
    let numeric = raw.replace(' ', "T");
    let parsed = DateTime::parse_from_rfc3339(&numeric)
        .or_else(|_| DateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S%.f %z %Z"))
        .or_else(|_| DateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S%.f%:z"))
        .or_else(|_| DateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S%.f%:z"));
    let to_utc = |n: NaiveDateTime| n.and_utc();
    let dt: DateTime<Utc> = match parsed {
        Ok(dt) => dt.with_timezone(&Utc),
        Err(_) => [
            "%Y-%m-%d %H:%M:%S%.f",
            "%Y-%m-%dT%H:%M:%S%.f",
            "%Y-%m-%d %H:%M",
            "%Y-%m-%dT%H:%M",
        ]
        .iter()
        .find_map(|fmt| NaiveDateTime::parse_from_str(raw.trim_end_matches('Z'), fmt).ok())
        .map(to_utc)
        .or_else(|| {
            NaiveDate::parse_from_str(raw, "%Y-%m-%d")
                .ok()?
                .and_hms_opt(0, 0, 0)
                .map(to_utc)
        })?,
    };
    use chrono::{Datelike, Timelike};
    if !(0..=9999).contains(&dt.year()) || dt.nanosecond() >= 1_000_000_000 {
        return None;
    }
    let base = dt.format("%Y-%m-%dT%H:%M:%S");
    let ns = dt.nanosecond();
    Some(if ns == 0 {
        format!("{base}Z")
    } else {
        let frac = format!("{ns:09}");
        format!("{base}.{}Z", frac.trim_end_matches('0'))
    })
}
