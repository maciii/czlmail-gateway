use chrono::{DateTime, Utc};
use sqlx::SqlitePool;

use super::errors::Error;
use super::publicid::new_public_id;
use crate::model::{AuditLog, GoTime, User};

/// How long admin write records are kept.
pub const AUDIT_RETENTION: chrono::TimeDelta = chrono::TimeDelta::days(180);

/// Stores and lists the admin write log.
pub struct Audit {
    db: SqlitePool,
    now: fn() -> DateTime<Utc>,
}

impl Audit {
    /// The audit log service.
    pub fn new(db: SqlitePool) -> Self {
        Self { db, now: Utc::now }
    }

    /// Stores one entry, giving it a public id (and `created_at` if unset); `params`
    /// must already be masked (see `audit_mask::mask_params`).
    pub async fn record(&self, e: &mut AuditLog) -> Result<(), Error> {
        e.public_id = new_public_id();
        if e.created_at.is_none() {
            e.created_at = Some(GoTime((self.now)()));
        }
        let res = sqlx::query(
            "INSERT INTO audit_logs (public_id, actor_id, actor_email, method, path, params, status, code, msg, ip, trace_id, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&e.public_id)
        .bind(&e.actor_id)
        .bind(&e.actor_email)
        .bind(&e.method)
        .bind(&e.path)
        .bind(&e.params)
        .bind(e.status)
        .bind(e.code)
        .bind(&e.msg)
        .bind(&e.ip)
        .bind(&e.trace_id)
        .bind(e.created_at)
        .execute(&self.db)
        .await?;
        e.id = res.last_insert_rowid();
        Ok(())
    }

    /// Up to `limit` entries older than the cursor (an entry's public id, or "" for the
    /// newest), newest first, and the cursor of the next page ("" at the end).
    pub async fn list(
        &self,
        actor: Option<&User>,
        cursor: &str,
        limit: u32,
    ) -> Result<(Vec<AuditLog>, String), Error> {
        if !actor.is_some_and(User::is_admin) {
            return Err(Error::Forbidden);
        }
        let fetch = i64::from(limit) + 1;
        let mut rows: Vec<AuditLog> = if cursor.is_empty() {
            sqlx::query_as("SELECT * FROM audit_logs ORDER BY public_id DESC LIMIT ?")
                .bind(fetch)
                .fetch_all(&self.db)
                .await?
        } else {
            sqlx::query_as(
                "SELECT * FROM audit_logs WHERE public_id < ? ORDER BY public_id DESC LIMIT ?",
            )
            .bind(cursor)
            .bind(fetch)
            .fetch_all(&self.db)
            .await?
        };
        let mut next = String::new();
        let limit = limit as usize;
        if rows.len() > limit {
            rows.truncate(limit);
            next = rows.last().map(|r| r.public_id.clone()).unwrap_or_default();
        }
        Ok((rows, next))
    }

    /// Deletes entries older than [`AUDIT_RETENTION`].
    pub async fn prune(&self) -> Result<u64, Error> {
        let cutoff = GoTime((self.now)() - AUDIT_RETENTION);
        let res = sqlx::query("DELETE FROM audit_logs WHERE created_at < ?")
            .bind(cutoff)
            .execute(&self.db)
            .await?;
        Ok(res.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database;
    use crate::model::{ROLE_ADMIN, ROLE_USER};

    fn user(role: &str) -> User {
        User {
            id: 1,
            public_id: "u1".into(),
            email: "user@example.com".into(),
            name: "U".into(),
            password_hash: String::new(),
            role: role.into(),
            disabled: false,
            last_login_at: None,
            created_at: None,
            updated_at: None,
        }
    }

    fn entry() -> AuditLog {
        AuditLog {
            id: 0,
            public_id: String::new(),
            actor_id: Some("u1".into()),
            actor_email: Some("user@example.com".into()),
            method: "PATCH".into(),
            path: "/api/admin/settings".into(),
            params: Some("{}".into()),
            status: 200,
            code: 200,
            msg: Some("success".into()),
            ip: Some("203.0.113.9".into()),
            trace_id: Some("t".into()),
            created_at: None,
        }
    }

    #[tokio::test]
    async fn record_list_prune() {
        let dir = tempfile::tempdir().unwrap();
        let db = database::open(dir.path()).await.unwrap();
        let audit = Audit::new(db.clone());
        let mut ids = Vec::new();
        for _ in 0..5 {
            let mut e = entry();
            audit.record(&mut e).await.unwrap();
            assert!(e.id > 0 && e.created_at.is_some());
            ids.push(e.public_id);
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let admin = user(ROLE_ADMIN);
        assert!(matches!(
            audit.list(Some(&user(ROLE_USER)), "", 10).await,
            Err(Error::Forbidden)
        ));
        let (page, next) = audit.list(Some(&admin), "", 2).await.unwrap();
        assert_eq!(
            page.iter().map(|r| &r.public_id).collect::<Vec<_>>(),
            [&ids[4], &ids[3]]
        );
        assert_eq!(next, ids[3]);
        let (page, next) = audit.list(Some(&admin), &next, 3).await.unwrap();
        assert_eq!(page.len(), 3);
        assert_eq!(next, "");

        let mut old = entry();
        old.created_at = Some(GoTime(
            Utc::now() - AUDIT_RETENTION - chrono::TimeDelta::days(1),
        ));
        audit.record(&mut old).await.unwrap();
        assert_eq!(audit.prune().await.unwrap(), 1);
    }
}
