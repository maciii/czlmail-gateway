use std::sync::Arc;

use chrono::{DateTime, Utc};
use sqlx::{SqliteConnection, SqliteExecutor, SqlitePool};

use super::accounts_setup::SetupToken;
use super::errors::Error;
use super::invalidation::Invalidations;
use super::password::hash_password;
use super::publicid::new_public_id;
use super::ratelimit::RateLimiter;
use super::settings::Settings;
use crate::model::{GoTime, ROLE_ADMIN, ROLE_OWNER, User};

/// Reads the current time; tests replace it to move the clock.
pub type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// The system clock.
pub fn system_clock() -> Clock {
    Arc::new(Utc::now)
}

/// Manages users, admin sessions, the first-run setup link and app passwords.
pub struct Accounts {
    pub(super) db: SqlitePool,
    pub(super) settings: Arc<Settings>,
    pub(super) limiter: Arc<RateLimiter>,
    pub(super) inval: Arc<Invalidations>,
    pub(super) now: Clock,
    pub(super) setup: tokio::sync::Mutex<SetupToken>,
}

/// A validated request to create a user.
#[derive(Debug, Clone, Default)]
pub struct NewUser {
    /// Lower-case.
    pub email: String,
    pub name: String,
    pub password: String,
    /// admin or user.
    pub role: String,
}

/// The form emails are stored and compared in.
pub fn normalize_email(s: &str) -> String {
    s.trim().to_lowercase()
}

/// Whether `u` may manage users and settings.
pub fn is_admin(u: Option<&User>) -> bool {
    u.is_some_and(|u| u.role == ROLE_OWNER || u.role == ROLE_ADMIN)
}

impl Accounts {
    /// Wires the account service.
    pub fn new(
        db: SqlitePool,
        settings: Arc<Settings>,
        limiter: Arc<RateLimiter>,
        inval: Arc<Invalidations>,
    ) -> Self {
        Self::with_clock(db, settings, limiter, inval, system_clock())
    }

    /// The account service reading time from `now`.
    pub fn with_clock(
        db: SqlitePool,
        settings: Arc<Settings>,
        limiter: Arc<RateLimiter>,
        inval: Arc<Invalidations>,
        now: Clock,
    ) -> Self {
        Self {
            db,
            settings,
            limiter,
            inval,
            now,
            setup: tokio::sync::Mutex::new(SetupToken::default()),
        }
    }

    pub(super) fn now(&self) -> DateTime<Utc> {
        (self.now)()
    }
}

pub(super) async fn user_by_public_id<'c>(
    ex: impl SqliteExecutor<'c>,
    id: &str,
) -> Result<User, Error> {
    sqlx::query_as("SELECT * FROM users WHERE public_id = ? ORDER BY id LIMIT 1")
        .bind(id)
        .fetch_optional(ex)
        .await?
        .ok_or(Error::UserNotFound)
}

pub(super) async fn user_by_email<'c>(
    ex: impl SqliteExecutor<'c>,
    email: &str,
) -> Result<User, Error> {
    sqlx::query_as("SELECT * FROM users WHERE email = ? ORDER BY id LIMIT 1")
        .bind(email)
        .fetch_optional(ex)
        .await?
        .ok_or(Error::UserNotFound)
}

/// The user with row id `id`, if any.
pub(super) async fn user_by_id<'c>(
    ex: impl SqliteExecutor<'c>,
    id: i64,
) -> Result<Option<User>, Error> {
    Ok(sqlx::query_as("SELECT * FROM users WHERE id = ?")
        .bind(id)
        .fetch_optional(ex)
        .await?)
}

pub(super) async fn email_taken<'c>(
    ex: impl SqliteExecutor<'c>,
    email: &str,
    except_id: i64,
) -> Result<bool, Error> {
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE email = ? AND id <> ?")
        .bind(email)
        .bind(except_id)
        .fetch_one(ex)
        .await?;
    Ok(n > 0)
}

/// A new user's password hash, computed before the write transaction so argon2id does
/// not hold the database write lock. Refuses a taken email without hashing.
pub(super) async fn hash_new_user(db: &SqlitePool, in_: &NewUser) -> Result<String, Error> {
    if email_taken(db, &in_.email, 0).await? {
        return Err(Error::EmailTaken);
    }
    Ok(hash_password(&in_.password).await?)
}

/// Stores a new user with a hash from [`hash_new_user`].
pub(super) async fn insert_user(
    tx: &mut SqliteConnection,
    in_: &NewUser,
    hash: String,
    role: &str,
) -> Result<User, Error> {
    if email_taken(&mut *tx, &in_.email, 0).await? {
        return Err(Error::EmailTaken);
    }
    let now = GoTime::now();
    let mut u = User {
        id: 0,
        public_id: new_public_id(),
        email: in_.email.clone(),
        name: in_.name.clone(),
        password_hash: hash,
        role: role.to_owned(),
        disabled: false,
        last_login_at: None,
        created_at: Some(now),
        updated_at: Some(now),
    };
    u.id = sqlx::query_scalar(
        "INSERT INTO users (public_id, email, name, password_hash, role, disabled, last_login_at, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?) RETURNING id",
    )
    .bind(&u.public_id)
    .bind(&u.email)
    .bind(&u.name)
    .bind(&u.password_hash)
    .bind(&u.role)
    .bind(u.disabled)
    .bind(now)
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;
    Ok(u)
}

pub(super) async fn user_count<'c>(ex: impl SqliteExecutor<'c>) -> Result<i64, Error> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(ex)
        .await?)
}
