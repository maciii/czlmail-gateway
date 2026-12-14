use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::errors::RateLimitError;

/// A token bucket: `burst` attempts at once, then one more every `every`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    pub burst: u32,
    pub every: Duration,
}

// Limits for credential checks. Only failures keep their token; a success refunds it,
// so signed-in users and correct passwords never run into them.

/// Per email, admin sign-in.
pub const LIMIT_LOGIN_USER: Limit = Limit {
    burst: 10,
    every: Duration::from_secs(60),
};
/// Per client IP, admin sign-in.
pub const LIMIT_LOGIN_IP: Limit = Limit {
    burst: 30,
    every: Duration::from_secs(10),
};
/// Per username, JMAP Basic.
pub const LIMIT_BASIC_USER: Limit = Limit {
    burst: 10,
    every: Duration::from_secs(60),
};
/// Per client IP, JMAP Basic.
pub const LIMIT_BASIC_IP: Limit = Limit {
    burst: 30,
    every: Duration::from_secs(10),
};
/// Per client IP, setup link.
pub const LIMIT_SETUP_IP: Limit = Limit {
    burst: 10,
    every: Duration::from_secs(60),
};
/// Per client IP, open registration (successes count too).
pub const LIMIT_SIGNUP_IP: Limit = Limit {
    burst: 5,
    every: Duration::from_secs(600),
};

/// One bucket to take from: a key (dimension and value) and its limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitKey {
    pub key: String,
    pub limit: Limit,
}

impl LimitKey {
    pub fn new(key: impl Into<String>, limit: Limit) -> Self {
        Self {
            key: key.into(),
            limit,
        }
    }
}

struct Bucket {
    tokens: f64,
    last: Instant,
    limit: Limit,
}

#[derive(Default)]
struct State {
    buckets: HashMap<String, Bucket>,
    last_sweep: Option<Instant>,
}

type Clock = Box<dyn Fn() -> Instant + Send + Sync>;

/// Keeps token buckets in memory, keyed by dimension and value.
pub struct RateLimiter {
    state: Mutex<State>,
    now: Clock,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

/// The tokens taken for one attempt, given back with [`Reservation::refund`] if the
/// attempt succeeds.
#[must_use = "refund the reservation when the attempt succeeds"]
pub struct Reservation<'a> {
    limiter: &'a RateLimiter,
    keys: Vec<String>,
}

impl RateLimiter {
    /// An empty limiter.
    pub fn new() -> Self {
        Self::with_clock(Instant::now)
    }

    /// An empty limiter reading time from `now`, for tests that move the clock.
    pub fn with_clock(now: impl Fn() -> Instant + Send + Sync + 'static) -> Self {
        Self {
            state: Mutex::new(State::default()),
            now: Box::new(now),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // The state stays consistent between statements, so a poisoned lock is usable.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes one token from each bucket, or none and a [`RateLimitError`] when any is
    /// empty.
    pub fn take(&self, keys: &[LimitKey]) -> Result<Reservation<'_>, RateLimitError> {
        let now = (self.now)();
        let mut st = self.lock();
        sweep(&mut st, now);
        let mut wait = Duration::ZERO;
        for k in keys {
            let b = refill(&mut st, k, now);
            if b.tokens < 1.0 {
                wait = wait.max(k.limit.every.mul_f64(1.0 - b.tokens));
            }
        }
        if !wait.is_zero() {
            return Err(RateLimitError { retry_after: wait });
        }
        let mut res = Reservation {
            limiter: self,
            keys: Vec::with_capacity(keys.len()),
        };
        for k in keys {
            if let Some(b) = st.buckets.get_mut(&k.key) {
                b.tokens -= 1.0;
            }
            res.keys.push(k.key.clone());
        }
        Ok(res)
    }
}

impl Reservation<'_> {
    /// Gives the tokens back: the attempt succeeded.
    pub fn refund(self) {
        let mut st = self.limiter.lock();
        for k in &self.keys {
            if let Some(b) = st.buckets.get_mut(k) {
                b.tokens = (b.tokens + 1.0).min(f64::from(b.limit.burst));
            }
        }
    }
}

fn refill<'a>(st: &'a mut State, k: &LimitKey, now: Instant) -> &'a Bucket {
    let b = st.buckets.entry(k.key.clone()).or_insert_with(|| Bucket {
        tokens: f64::from(k.limit.burst),
        last: now,
        limit: k.limit,
    });
    let elapsed = now.saturating_duration_since(b.last);
    if !elapsed.is_zero() {
        b.tokens = f64::from(k.limit.burst)
            .min(b.tokens + elapsed.as_secs_f64() / k.limit.every.as_secs_f64());
        b.last = now;
    }
    b
}

/// Drops buckets that have refilled completely, at most once a minute.
fn sweep(st: &mut State, now: Instant) {
    if st
        .last_sweep
        .is_some_and(|last| now.saturating_duration_since(last) < Duration::from_secs(60))
    {
        return;
    }
    st.last_sweep = Some(now);
    st.buckets.retain(|_, b| {
        let refilled = b.tokens
            + now.saturating_duration_since(b.last).as_secs_f64() / b.limit.every.as_secs_f64();
        refilled < f64::from(b.limit.burst)
    });
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    struct FakeClock {
        base: Instant,
        offset: Mutex<Duration>,
    }

    impl FakeClock {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                base: Instant::now(),
                offset: Mutex::new(Duration::ZERO),
            })
        }
        fn now(&self) -> Instant {
            self.base + *self.offset.lock().unwrap()
        }
        fn add(&self, d: Duration) {
            *self.offset.lock().unwrap() += d;
        }
    }

    fn limiter(clock: &Arc<FakeClock>) -> RateLimiter {
        let c = clock.clone();
        RateLimiter::with_clock(move || c.now())
    }

    // The limiter half of TestLoginWrongPasswordAndRateLimit: failures use up the
    // per-user bucket, the wait is one interval, successes refund their token.
    #[test]
    fn login_failures_then_wait_then_successes() {
        let clock = FakeClock::new();
        let lim = limiter(&clock);
        let user = |ip: &str| {
            [
                LimitKey::new("login_user:owner@example.com", LIMIT_LOGIN_USER),
                LimitKey::new(format!("login_ip:{ip}"), LIMIT_LOGIN_IP),
            ]
        };
        for i in 0..LIMIT_LOGIN_USER.burst {
            // Wrong password: the reservation is kept.
            assert!(lim.take(&user("203.0.113.1")).is_ok(), "attempt {i}");
        }
        let err = lim.take(&user("203.0.113.2")).err().unwrap();
        assert_eq!(err.retry_after_seconds(), 60);
        clock.add(Duration::from_secs(60));
        lim.take(&user("203.0.113.2")).unwrap().refund();
        for _ in 0..LIMIT_LOGIN_USER.burst + 5 {
            lim.take(&user("203.0.113.2")).unwrap().refund();
        }
    }

    #[test]
    fn empty_bucket_takes_nothing_from_others() {
        let clock = FakeClock::new();
        let lim = limiter(&clock);
        let tight = Limit {
            burst: 1,
            every: Duration::from_secs(10),
        };
        let _kept = lim.take(&[LimitKey::new("a", tight)]).unwrap();
        assert!(
            lim.take(&[LimitKey::new("b", tight), LimitKey::new("a", tight)])
                .is_err()
        );
        // "b" was not charged by the refused attempt.
        assert!(lim.take(&[LimitKey::new("b", tight)]).is_ok());
    }

    #[test]
    fn sweep_drops_full_buckets() {
        let clock = FakeClock::new();
        let lim = limiter(&clock);
        let _ = lim.take(&[LimitKey::new("a", LIMIT_SETUP_IP)]).unwrap();
        clock.add(Duration::from_secs(120));
        let _ = lim.take(&[LimitKey::new("b", LIMIT_SETUP_IP)]).unwrap();
        let st = lim.lock();
        assert!(!st.buckets.contains_key("a") && st.buckets.contains_key("b"));
    }
}
