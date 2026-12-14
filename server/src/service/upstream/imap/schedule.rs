use std::collections::HashMap;

use chrono::{DateTime, TimeDelta, Utc};

use super::Upstream;

// Polling intervals per folder.
/// The folder changed at its last check.
const POLL_CHANGED: TimeDelta = TimeDelta::minutes(1);
/// Other folders.
const POLL_NORMAL: TimeDelta = TimeDelta::minutes(3);
/// Junk and trash.
const POLL_COLD_ROLES: TimeDelta = TimeDelta::minutes(10);
/// No push client for a while, or NOTIFY covers changes.
const POLL_IDLE: TimeDelta = TimeDelta::minutes(15);
/// LIST for created / deleted folders without LIST-STATUS.
const LIST_EVERY: TimeDelta = TimeDelta::minutes(15);

/// When each folder is due for a check. Guarded by `Upstream::mu`.
#[derive(Debug, Default)]
pub(super) struct Schedule {
    /// mailbox id → next check
    due: HashMap<String, DateTime<Utc>>,
    next_list: Option<DateTime<Utc>>,
}

/// How long until a folder is checked again.
fn interval(role: &str, changed: bool, idle: bool, notify: bool) -> TimeDelta {
    if idle || notify {
        POLL_IDLE
    } else if role == "junk" || role == "trash" {
        POLL_COLD_ROLES
    } else if changed {
        POLL_CHANGED
    } else {
        POLL_NORMAL
    }
}

impl Upstream {
    pub(super) fn is_due(&self, id: &str, now: DateTime<Utc>) -> bool {
        self.shared().sched.due.get(id).is_none_or(|t| now >= *t)
    }

    pub(super) fn checked(
        &self,
        id: &str,
        role: &str,
        changed: bool,
        idle: bool,
        now: DateTime<Utc>,
    ) {
        let mut g = self.shared();
        let next = now + interval(role, changed, idle, g.caps.notify);
        g.sched.due.insert(id.to_owned(), next);
    }

    pub(super) fn list_due(&self, now: DateTime<Utc>) -> bool {
        self.shared().sched.next_list.is_none_or(|t| now >= t)
    }

    pub(super) fn listed(&self, now: DateTime<Utc>, idle: bool) {
        let mut g = self.shared();
        let every = if !idle && g.caps.list_status && !g.caps.notify {
            POLL_NORMAL // LIST-STATUS is the folder check itself
        } else {
            LIST_EVERY
        };
        g.sched.next_list = Some(now + every);
    }

    pub(super) fn forget(&self, id: &str) {
        self.shared().sched.due.remove(id);
    }
}
