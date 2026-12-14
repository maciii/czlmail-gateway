use std::collections::HashMap;
use std::sync::Mutex;

/// Caps concurrent operations per user; over the cap it refuses rather than
/// queues, as RFC 8620 expects for maxConcurrentRequests.
pub(crate) struct UserLimiter {
    max: usize,
    active: Mutex<HashMap<String, usize>>,
}

/// A taken slot; dropping it releases the slot.
pub(crate) struct Slot<'a> {
    limiter: &'a UserLimiter,
    user_id: String,
}

impl UserLimiter {
    pub(crate) fn new(max: usize) -> Self {
        UserLimiter {
            max,
            active: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn acquire(&self, user_id: &str) -> Option<Slot<'_>> {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        let n = active.entry(user_id.to_string()).or_insert(0);
        if *n >= self.max {
            return None;
        }
        *n += 1;
        Some(Slot {
            limiter: self,
            user_id: user_id.to_string(),
        })
    }

    fn release(&self, user_id: &str) {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        match active.get_mut(user_id) {
            Some(n) if *n > 1 => *n -= 1,
            _ => {
                active.remove(user_id);
            }
        }
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.limiter.release(&self.user_id);
    }
}
