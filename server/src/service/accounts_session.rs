use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::{SqliteConnection, SqliteExecutor};

use super::accounts::{Accounts, user_by_id};
use super::errors::Error;
use super::publicid::{new_token, token_hash};
use crate::model::{AdminSession, GoTime, User};

// Admin session lifetime: signed out after SESSION_IDLE without requests, and after
// SESSION_MAX_AGE in any case.
pub const SESSION_IDLE: Duration = Duration::from_secs(7 * 24 * 3600);
pub const SESSION_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 3600);
/// LastSeenAt is written at most this often.
const SESSION_TOUCH: TimeDelta = TimeDelta::minutes(1);

fn delta(d: Duration) -> TimeDelta {
    TimeDelta::from_std(d).unwrap_or(TimeDelta::MAX)
}

/// The signed-in user of an admin request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminPrincipal {
    pub user: User,
    pub session_id: i64,
}

/// Opens a session for `u` and records the sign-in time; returns the cookie value.
pub(super) async fn create_session(
    tx: &mut SqliteConnection,
    u: &mut User,
    ip: &str,
    user_agent: &str,
    now: DateTime<Utc>,
) -> Result<String, Error> {
    let token = new_token(32);
    let now = GoTime(now);
    sqlx::query(
        "INSERT INTO admin_sessions (token_hash, user_id, ip, user_agent, created_at, last_seen_at, expires_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(token_hash(&token))
    .bind(u.id)
    .bind(ip)
    .bind(truncate(user_agent, 256))
    .bind(GoTime::now())
    .bind(now)
    .bind(GoTime(now.0 + delta(SESSION_MAX_AGE)))
    .execute(&mut *tx)
    .await?;
    let updated = GoTime::now();
    sqlx::query("UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?")
        .bind(now)
        .bind(updated)
        .bind(u.id)
        .execute(&mut *tx)
        .await?;
    u.last_login_at = Some(now);
    u.updated_at = Some(updated);
    Ok(token)
}

impl Accounts {
    /// The user signed in with the session cookie value, or `Unauthenticated` when the
    /// session is unknown, expired, idle or its user is disabled.
    pub async fn resolve_session(&self, token: &str) -> Result<AdminPrincipal, Error> {
        if token.is_empty() {
            return Err(Error::Unauthenticated);
        }
        let s: AdminSession =
            sqlx::query_as("SELECT * FROM admin_sessions WHERE token_hash = ? ORDER BY id LIMIT 1")
                .bind(token_hash(token))
                .fetch_optional(&self.db)
                .await?
                .ok_or(Error::Unauthenticated)?;
        let now = self.now();
        if now >= s.expires_at.0 || now - s.last_seen_at.0 >= delta(SESSION_IDLE) {
            let _ = sqlx::query("DELETE FROM admin_sessions WHERE id = ?")
                .bind(s.id)
                .execute(&self.db)
                .await;
            return Err(Error::Unauthenticated);
        }
        let Some(user) = user_by_id(&self.db, s.user_id).await? else {
            return Err(Error::Unauthenticated);
        };
        if user.disabled {
            return Err(Error::Unauthenticated);
        }
        if now - s.last_seen_at.0 >= SESSION_TOUCH {
            let _ = sqlx::query("UPDATE admin_sessions SET last_seen_at = ? WHERE id = ?")
                .bind(GoTime(now))
                .bind(s.id)
                .execute(&self.db)
                .await;
        }
        Ok(AdminPrincipal {
            user,
            session_id: s.id,
        })
    }

    /// Ends one admin session.
    pub async fn logout(&self, p: &AdminPrincipal) -> Result<(), Error> {
        sqlx::query("DELETE FROM admin_sessions WHERE id = ?")
            .bind(p.session_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    /// Deletes expired and idle sessions; returns how many.
    pub async fn prune_sessions(&self) -> Result<u64, Error> {
        let now = self.now();
        let res =
            sqlx::query("DELETE FROM admin_sessions WHERE expires_at <= ? OR last_seen_at <= ?")
                .bind(GoTime(now))
                .bind(GoTime(now - delta(SESSION_IDLE)))
                .execute(&self.db)
                .await?;
        Ok(res.rows_affected())
    }
}

/// Signs out every session of a user except one (0: all).
pub(super) async fn end_sessions<'c>(
    ex: impl SqliteExecutor<'c>,
    user_id: i64,
    except_session_id: i64,
) -> Result<(), Error> {
    sqlx::query("DELETE FROM admin_sessions WHERE user_id = ? AND id <> ?")
        .bind(user_id)
        .bind(except_session_id)
        .execute(ex)
        .await?;
    Ok(())
}

/// The first `n` bytes of `s`, cut back to a character boundary.
fn truncate(s: &str, n: usize) -> &str {
    s.get(..s.floor_char_boundary(n)).unwrap_or(s)
}
