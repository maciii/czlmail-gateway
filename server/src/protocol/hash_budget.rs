//! Process-owned Argon2 workspace gate. No user identifiers or hashes in it.
use std::{
    num::NonZeroUsize,
    sync::{Arc, Condvar, Mutex, OnceLock},
};

/// Go-generated profile allocates 19 MiB per verification. Keep an absolute
/// process cap even on machines whose reported parallelism is very high.
pub const MAX_HASH_SLOTS: usize = 4;

#[derive(Clone)]
pub struct HashBudget {
    global: Arc<Slots>,
    group: Option<Arc<Slots>>,
}
struct Slots {
    capacity: usize,
    in_flight: Mutex<usize>,
    available: Condvar,
}

#[derive(Debug, thiserror::Error)]
#[error("password verifier unavailable")]
pub(super) struct BudgetError;
struct Slot<'a>(&'a Slots);

pub(super) struct Permit<'a> {
    _global: Slot<'a>,
    _group: Option<Slot<'a>>,
}

impl Slots {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            in_flight: Mutex::new(0),
            available: Condvar::new(),
        }
    }
    fn acquire(&self) -> Result<Slot<'_>, BudgetError> {
        let guard = self.in_flight.lock().map_err(|_| BudgetError)?;
        // Like Go's hashSlots channel, wait before allocating workspace.
        let mut guard = self
            .available
            .wait_while(guard, |count| *count >= self.capacity)
            .map_err(|_| BudgetError)?;
        *guard += 1;
        Ok(Slot(self))
    }
}

impl HashBudget {
    /// An additional shared per-application quota. The process ceiling still
    /// applies to every group, including separately constructed gateways.
    pub fn new(slots: NonZeroUsize) -> Self {
        let global = global();
        let capacity = slots.get().min(global.capacity);
        Self {
            global,
            group: Some(Arc::new(Slots::new(capacity))),
        }
    }
    pub fn slots(&self) -> usize {
        self.group
            .as_ref()
            .map_or(self.global.capacity, |group| group.capacity)
    }
    pub(super) fn acquire(&self) -> Result<Permit<'_>, BudgetError> {
        // One order across all groups. A caller waiting for its group does
        // not tie up a process-wide permit.
        let group = self
            .group
            .as_ref()
            .map(|group| group.acquire())
            .transpose()?;
        let global = self.global.acquire()?;
        Ok(Permit {
            _global: global,
            _group: group,
        })
    }
}
fn global() -> Arc<Slots> {
    static PROCESS: OnceLock<Arc<Slots>> = OnceLock::new();
    PROCESS
        .get_or_init(|| {
            let count = std::thread::available_parallelism()
                .map_or(2, NonZeroUsize::get)
                .max(2)
                .min(MAX_HASH_SLOTS);
            Arc::new(Slots::new(count))
        })
        .clone()
}
impl Default for HashBudget {
    fn default() -> Self {
        Self {
            global: global(),
            group: None,
        }
    }
}
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut active = self
            .0
            .in_flight
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *active -= 1;
        self.0.available.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, thread, time::Duration};

    #[test]
    fn different_owned_groups_and_defaults_share_the_process_gate() {
        let first = HashBudget::new(NonZeroUsize::MIN);
        let second = HashBudget::new(NonZeroUsize::new(200).unwrap());
        let default = HashBudget::default();
        assert!(Arc::ptr_eq(&first.global, &second.global));
        assert!(Arc::ptr_eq(&second.global, &default.global));
        assert!(!Arc::ptr_eq(
            first.group.as_ref().unwrap(),
            second.group.as_ref().unwrap()
        ));
        assert_eq!(first.slots(), 1);
        assert_eq!(second.slots(), default.slots());
        assert!(default.slots() <= MAX_HASH_SLOTS);
    }

    #[test]
    fn one_slot_serializes_mock_derivations_and_releases_on_drop() {
        // Mock critical sections only. This test never invokes Argon2.
        let gate = HashBudget::new(NonZeroUsize::MIN);
        let current = gate.acquire().unwrap();
        let (starting, started) = mpsc::channel();
        let (result, done) = mpsc::channel();
        let shared = gate.clone();
        let worker = thread::spawn(move || {
            starting.send(()).unwrap();
            let permit = shared.acquire().unwrap();
            result
                .send(*shared.group.as_ref().unwrap().in_flight.lock().unwrap())
                .unwrap();
            drop(permit);
        });
        let signalled = started.recv_timeout(Duration::from_secs(3));
        let while_current = done.try_recv();
        drop(current);
        let afterward = done.recv_timeout(Duration::from_secs(3));
        assert!(signalled.is_ok());
        assert!(matches!(while_current, Err(mpsc::TryRecvError::Empty)));
        assert_eq!(afterward, Ok(1));
        worker.join().unwrap();
        assert_eq!(*gate.group.as_ref().unwrap().in_flight.lock().unwrap(), 0);
    }
}
