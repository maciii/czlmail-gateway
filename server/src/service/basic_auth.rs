use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, TimeDelta, Utc};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

use super::accounts::{Clock, normalize_email, system_clock, user_by_id};
use super::app_passwords::parse_app_password;
use super::errors::Error;
use super::invalidation::{Invalidations, UserInvalidation};
use super::password::check_password;
use super::ratelimit::{LIMIT_BASIC_IP, LIMIT_BASIC_USER, LimitKey, RateLimiter};
use crate::model::{AppPassword, GoTime};
use crate::pkg::crypto;
use crate::pkg::jmapserver::{AuthError, Authenticated, Authenticator, BoxFuture};

// Basic credential cache: a verified username + app password skips argon2id for
// BASIC_CACHE_TTL; a failed one is answered without argon2id and without counting
// against the rate limit for the same time, so a device left with a revoked password
// does not lock its user out. Revocation, disabling and deleting clear entries at once.
const BASIC_CACHE_TTL: TimeDelta = TimeDelta::minutes(5);
const BASIC_CACHE_MAX: usize = 10_000;
/// LastUsedAt is written at most this often per app password.
const LAST_USED_WRITES: TimeDelta = TimeDelta::minutes(1);

/// Who a Basic request authenticated as.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Credential {
    pub user_public_id: String,
    /// Public id of the app password used.
    pub app_password_id: String,
}

/// Returns the client IP of a request (trusted proxies applied).
pub type ClientIpFn = Arc<dyn Fn(&http::request::Parts) -> String + Send + Sync>;

type Key = [u8; 32];

struct GoodEntry {
    cred: Credential,
    app_pass_id: i64,
    expires: DateTime<Utc>,
    touched_at: DateTime<Utc>,
    touched_ip: String,
}

struct BadEntry {
    expires: DateTime<Utc>,
}

enum Cached {
    Good {
        cred: Credential,
        touch: Option<i64>,
    },
    Bad,
    Miss {
        generation: u64,
    },
}

#[derive(Default)]
struct Cache {
    /// Bumped by every invalidation; a check started before one is not cached.
    generation: u64,
    good: HashMap<Key, GoodEntry>,
    bad: HashMap<Key, BadEntry>,
}

/// Checks JMAP Basic credentials: the user's email and an app password. The admin
/// password is never accepted.
pub struct BasicAuthenticator {
    db: SqlitePool,
    limiter: Arc<RateLimiter>,
    client_ip: ClientIpFn,
    pub(super) now: Clock,
    cache: Arc<Mutex<Cache>>,
}

fn lock(c: &Mutex<Cache>) -> MutexGuard<'_, Cache> {
    // Every update leaves the maps consistent, so a poisoned lock is still usable.
    c.lock().unwrap_or_else(PoisonError::into_inner)
}

impl BasicAuthenticator {
    /// An authenticator that forgets credentials as soon as `inval` reports them
    /// revoked.
    pub fn new(
        db: SqlitePool,
        limiter: Arc<RateLimiter>,
        inval: &Invalidations,
        client_ip: ClientIpFn,
    ) -> Self {
        Self::with_clock(db, limiter, inval, client_ip, system_clock())
    }

    /// [`BasicAuthenticator::new`] reading time from `now`.
    pub fn with_clock(
        db: SqlitePool,
        limiter: Arc<RateLimiter>,
        inval: &Invalidations,
        client_ip: ClientIpFn,
        now: Clock,
    ) -> Self {
        let cache = Arc::new(Mutex::new(Cache::default()));
        let c = cache.clone();
        inval.subscribe(move |ev| forget(&c, ev));
        let c = cache.clone();
        // Drops cached failures, so a re-enabled user's devices get through at once.
        inval.on_user_changed(move |_| {
            let mut st = lock(&c);
            st.generation += 1;
            st.bad.clear();
        });
        Self {
            db,
            limiter,
            client_ip,
            now,
            cache,
        }
    }

    /// The public id of the user the request's Basic credentials belong to. Errors are
    /// `Unauthenticated` (answer 401) or `RateLimited` (answer 429).
    pub async fn authenticate_user(&self, req: &http::request::Parts) -> Result<String, Error> {
        Ok(self.authenticate_credential(req).await?.user_public_id)
    }

    /// [`Self::authenticate_user`] that also names the app password used.
    pub async fn authenticate_credential(
        &self,
        req: &http::request::Parts,
    ) -> Result<Credential, Error> {
        let Some((username, password)) = basic_auth(req) else {
            return Err(Error::Unauthenticated);
        };
        if username.is_empty()
            || password.is_empty()
            || username.len() > 254
            || password.len() > 256
        {
            return Err(Error::Unauthenticated);
        }
        let username = normalize_email(&username);
        let key: Key = Sha256::digest(format!("{username}\x00{password}").as_bytes()).into();
        let ip = (self.client_ip)(req);
        let now = (self.now)();

        let generation = match self.cached(&key, &ip, now) {
            Cached::Good { cred, touch } => {
                if let Some(id) = touch {
                    self.touch(id, &ip, now).await;
                }
                return Ok(cred);
            }
            Cached::Bad => return Err(Error::Unauthenticated),
            Cached::Miss { generation } => generation,
        };

        let res = self.limiter.take(&[
            LimitKey::new(format!("basic:user:{username}"), LIMIT_BASIC_USER),
            LimitKey::new(format!("basic:ip:{ip}"), LIMIT_BASIC_IP),
        ])?;
        let (cred, app_pass_id) = match self.verify(&username, &password).await {
            Ok(v) => v,
            Err(Error::Unauthenticated) => {
                self.remember(
                    key,
                    generation,
                    Err(BadEntry {
                        expires: now + BASIC_CACHE_TTL,
                    }),
                );
                return Err(Error::Unauthenticated);
            }
            Err(e) => {
                res.refund();
                return Err(e);
            }
        };
        res.refund();
        self.remember(
            key,
            generation,
            Ok(GoodEntry {
                cred: cred.clone(),
                app_pass_id,
                expires: now + BASIC_CACHE_TTL,
                touched_at: now,
                touched_ip: ip.clone(),
            }),
        );
        self.touch(app_pass_id, &ip, now).await;
        Ok(cred)
    }

    /// Looks the credential up in the cache; a hit returns the app password to record
    /// as used when its last record is old or from another IP.
    fn cached(&self, key: &Key, ip: &str, now: DateTime<Utc>) -> Cached {
        let mut st = lock(&self.cache);
        if let Some(e) = st.good.get_mut(key).filter(|e| now < e.expires) {
            let touch = now - e.touched_at >= LAST_USED_WRITES || e.touched_ip != ip;
            if touch {
                e.touched_at = now;
                ip.clone_into(&mut e.touched_ip);
            }
            return Cached::Good {
                cred: e.cred.clone(),
                touch: touch.then_some(e.app_pass_id),
            };
        }
        if st.bad.get(key).is_some_and(|e| now < e.expires) {
            return Cached::Bad;
        }
        Cached::Miss {
            generation: st.generation,
        }
    }

    async fn verify(&self, username: &str, password: &str) -> Result<(Credential, i64), Error> {
        let Some(prefix) = parse_app_password(password) else {
            return Err(Error::Unauthenticated);
        };
        let ap: Option<AppPassword> =
            sqlx::query_as("SELECT * FROM app_passwords WHERE prefix = ? ORDER BY id LIMIT 1")
                .bind(prefix)
                .fetch_optional(&self.db)
                .await?;
        let Some(ap) = ap else {
            crypto::burn_password_check(password).await;
            return Err(Error::Unauthenticated);
        };
        let Some(u) = user_by_id(&self.db, ap.user_id).await? else {
            return Err(Error::Unauthenticated);
        };
        if !check_password(password, &ap.hash).await || u.email != username || u.disabled {
            return Err(Error::Unauthenticated);
        }
        Ok((
            Credential {
                user_public_id: u.public_id,
                app_password_id: ap.public_id,
            },
            ap.id,
        ))
    }

    /// Stores a result unless an invalidation happened since the check began.
    fn remember(&self, key: Key, generation: u64, result: Result<GoodEntry, BadEntry>) {
        let mut st = lock(&self.cache);
        if generation != st.generation {
            return;
        }
        let now = (self.now)();
        let bad = match result {
            Ok(good) => {
                if st.good.len() >= BASIC_CACHE_MAX {
                    st.good.retain(|_, e| now < e.expires);
                }
                if st.good.len() < BASIC_CACHE_MAX {
                    st.good.insert(key, good);
                }
                st.bad.remove(&key);
                return;
            }
            Err(bad) => bad,
        };
        if st.bad.len() >= BASIC_CACHE_MAX {
            st.bad.retain(|_, e| now < e.expires);
        }
        if st.bad.len() < BASIC_CACHE_MAX {
            st.bad.insert(key, bad);
        }
    }

    async fn touch(&self, app_pass_id: i64, ip: &str, now: DateTime<Utc>) {
        let res =
            sqlx::query("UPDATE app_passwords SET last_used_at = ?, last_used_ip = ? WHERE id = ?")
                .bind(GoTime(now))
                .bind(ip)
                .bind(app_pass_id)
                .execute(&self.db)
                .await;
        if let Err(err) = res {
            tracing::warn!(err = %err, "record app password use");
        }
    }
}

fn forget(cache: &Mutex<Cache>, ev: &UserInvalidation) {
    let mut st = lock(cache);
    st.generation += 1;
    st.good.retain(|_, e| {
        !(e.cred.user_public_id == ev.user_public_id
            && (ev.app_password_id.is_empty() || e.cred.app_password_id == ev.app_password_id))
    });
}

/// The username and password of an `Authorization: Basic` header, as Go's
/// `Request.BasicAuth` reads it.
fn basic_auth(req: &http::request::Parts) -> Option<(String, String)> {
    const PREFIX: &str = "Basic ";
    let auth = req
        .headers
        .get(http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let head = auth.get(..PREFIX.len())?;
    if !head.eq_ignore_ascii_case(PREFIX) {
        return None;
    }
    let raw = STANDARD.decode(auth.get(PREFIX.len()..)?).ok()?;
    let s = String::from_utf8(raw).ok()?;
    let (user, pass) = s.split_once(':')?;
    Some((user.to_owned(), pass.to_owned()))
}

/// Serves JMAP: names the app password a request used so push subscriptions can be
/// tied to it. Database failures answer 401, as in the Go gateway.
impl Authenticator for BasicAuthenticator {
    fn authenticate<'a>(
        &'a self,
        req: &'a http::request::Parts,
    ) -> BoxFuture<'a, Result<Authenticated, AuthError>> {
        Box::pin(async move {
            match self.authenticate_credential(req).await {
                Ok(c) => Ok(Authenticated {
                    user_id: c.user_public_id,
                    credential_id: c.app_password_id,
                }),
                Err(Error::RateLimited(rl)) => Err(AuthError::RetryAfter(rl.retry_after_seconds())),
                Err(Error::Unauthenticated) => Err(AuthError::Unauthenticated),
                Err(err) => {
                    tracing::warn!(err = %err, "basic authentication failed");
                    Err(AuthError::Unauthenticated)
                }
            }
        })
    }
}
