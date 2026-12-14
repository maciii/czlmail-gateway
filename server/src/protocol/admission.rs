//! Offline dual token buckets matching the Go Basic credential check.
//! A transport must explicitly install a verified peer in its extensions.
use super::basic::{Admission, BasicAdmission, VerificationOutcome};
use http::Extensions;
use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const SECOND: Duration = Duration::from_secs(1);
const SWEEP: Duration = Duration::from_secs(60);
const MAX_BUCKETS: usize = 10_000;
const MAX_NORMALIZED_EMAIL: usize = 3 * 254;
const FULL_RETRY_SECONDS: u32 = 60;

pub trait AdmissionClock {
    fn now(&self) -> Duration;
}
/// Explicit process clock for an owned limiter; never reads wall-clock time.
pub struct ProcessClock(Instant);
impl Default for ProcessClock {
    fn default() -> Self {
        Self(Instant::now())
    }
}
impl AdmissionClock for ProcessClock {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}

/// Construct from trusted transport metadata, never a raw forwarding header.
#[derive(Clone, Copy)]
pub struct TrustedPeer(IpAddr);
impl TrustedPeer {
    #[cfg(feature="legacy-keyring")]
    pub(super) fn ip(&self)->IpAddr{self.0}
    pub fn from_transport(ip: IpAddr) -> Self {
        Self(ip)
    }
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
enum Key {
    User(String),
    Client(IpAddr),
}
impl Key {
    fn limits(&self) -> (f64, Duration) {
        match self {
            Self::User(_) => (10.0, SWEEP),
            Self::Client(_) => (30.0, Duration::from_secs(10)),
        }
    }
}

struct Bucket {
    tokens: f64,
    last: Duration,
    identity: Arc<()>,
}
impl Bucket {
    fn tokens_at(&self, key: &Key, now: Duration) -> f64 {
        let (burst, every) = key.limits();
        (self.tokens
            + (now.saturating_sub(self.last).as_nanos() as f64) / (every.as_nanos() as f64))
            .min(burst)
    }
}
#[derive(Default)]
struct State {
    buckets: BTreeMap<Key, Bucket>,
    last_sweep: Option<Duration>,
}
pub struct Reservation([(Key, Arc<()>); 2]);

pub struct BasicLimiter<C> {
    clock: C,
    state: Mutex<State>,
    max_buckets: usize,
}
impl<C: AdmissionClock> BasicLimiter<C> {
    /// The clock is injected; no production singleton or transport is installed.
    pub fn new(clock: C) -> Self {
        Self {
            clock,
            state: Mutex::default(),
            max_buckets: MAX_BUCKETS,
        }
    }

    fn reserve(&self, username: &str, peer: IpAddr) -> Admission<Reservation> {
        if username.len() > MAX_NORMALIZED_EMAIL {
            return Admission::Reject;
        }
        let Ok(mut state) = self.state.lock() else {
            return Admission::Reject;
        };
        let now = self.clock.now();
        if state
            .last_sweep
            .is_none_or(|last| now.saturating_sub(last) >= SWEEP)
        {
            state
                .buckets
                .retain(|key, bucket| bucket.tokens_at(key, now) < key.limits().0);
            state.last_sweep = Some(now);
        }
        let keys = [Key::User(username.to_owned()), Key::Client(peer)];
        let missing = keys
            .iter()
            .filter(|key| !state.buckets.contains_key(key))
            .count();
        if state.buckets.len() + missing > self.max_buckets {
            // Fail closed rather than evict another active key; this overload
            // behavior is deliberately stricter than the unbounded Go map.
            return Admission::RetryAfter(FULL_RETRY_SECONDS);
        }
        let mut wait_ns = 0u64;
        for key in &keys {
            let (burst, every) = key.limits();
            let bucket = state.buckets.entry(key.clone()).or_insert_with(|| Bucket {
                tokens: burst,
                last: now,
                identity: Arc::new(()),
            });
            if now > bucket.last {
                bucket.tokens = bucket.tokens_at(key, now);
                bucket.last = now;
            }
            if bucket.tokens < 1.0 {
                // Go first truncates positive fractional nanoseconds into
                // time.Duration, then the header rounds upward to seconds.
                let wait = ((1.0 - bucket.tokens) * (every.as_nanos() as f64)) as u64;
                wait_ns = wait_ns.max(wait);
            }
        }
        if wait_ns > 0 {
            return Admission::RetryAfter(wait_ns.div_ceil(SECOND.as_nanos() as u64) as u32);
        }
        Admission::Allow(Reservation(keys.map(|key| {
            let bucket = state
                .buckets
                .get_mut(&key)
                .expect("both reserved buckets exist");
            bucket.tokens -= 1.0;
            (key, bucket.identity.clone())
        })))
    }
}
impl<C: AdmissionClock> BasicAdmission for BasicLimiter<C> {
    type Permit = Reservation;
    fn admit(&self, verifiable_context: &Extensions, username: &str) -> Admission<Self::Permit> {
        let Some(peer) = verifiable_context.get::<TrustedPeer>() else {
            return Admission::Reject;
        };
        self.reserve(username, peer.0)
    }

    fn settle(&self, permit: Reservation, outcome: VerificationOutcome) {
        if !matches!(
            outcome,
            VerificationOutcome::Accepted
                | VerificationOutcome::StoreFailure
                | VerificationOutcome::VerifierFailure
        ) {
            return;
        }
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        for (key, identity) in permit.0 {
            let Some(bucket) = state.buckets.get_mut(&key) else {
                continue;
            };
            // A late refund cannot affect a replacement bucket (e.g. after a
            // sweep). The one-use reservation is consumed by this hook.
            if Arc::ptr_eq(&identity, &bucket.identity) {
                bucket.tokens = (bucket.tokens + 1.0).min(key.limits().0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    struct Clock(Cell<Duration>);
    impl AdmissionClock for Clock {
        fn now(&self) -> Duration {
            self.0.get()
        }
    }
    #[test]
    fn cap_rejects_new_keys_without_evicting_active_and_sweep_reopens_capacity() {
        let mut limiter = BasicLimiter::new(Clock(Cell::new(Duration::ZERO)));
        limiter.max_buckets = 2;
        let peer = "192.0.2.1".parse().unwrap();
        let Admission::Allow(old) = limiter.reserve("old@example.invalid", peer) else {
            panic!("expect initial reservation")
        };
        limiter.settle(old, VerificationOutcome::Denied);
        assert!(matches!(
            limiter.reserve("new@example.invalid", peer),
            Admission::RetryAfter(60)
        ));
        assert!(matches!(
            limiter.reserve("old@example.invalid", peer),
            Admission::Allow(_)
        ));
        limiter.clock.0.set(Duration::from_secs(120));
        assert!(matches!(
            limiter.reserve("new@example.invalid", peer),
            Admission::Allow(_)
        ));
    }

    #[test]
    fn late_settlement_cannot_replenish_recreated_bucket() {
        let limiter = BasicLimiter::new(Clock(Cell::new(Duration::ZERO)));
        let peer = "192.0.2.1".parse().unwrap();
        let Admission::Allow(pending) = limiter.reserve("one@example.invalid", peer) else {
            panic!("expect pending reservation")
        };
        limiter.clock.0.set(SWEEP);
        assert!(matches!(
            limiter.reserve("one@example.invalid", peer),
            Admission::Allow(_)
        ));
        limiter.settle(pending, VerificationOutcome::Accepted);
        let state = limiter.state.lock().unwrap();
        assert_eq!(
            state.buckets[&Key::User("one@example.invalid".into())].tokens,
            9.0
        );
        assert_eq!(state.buckets[&Key::Client(peer)].tokens, 29.0);
    }
}
