use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use sqlx::{AssertSqlSafe, SqlitePool};

use super::errors::Error;
use crate::model::{GoTime, PushSubscription as PushRow};
use crate::pkg::crypto::{Aad, Keyring, PURPOSE_PUSH_KEY};
use crate::pkg::jmapserver::{self, BoxError, BoxFuture, PushSubscription};

const PUSH_TABLE: &str = "push_subscriptions";

/// Keeps JMAP push subscriptions in gateway.sqlite (`jmapserver::PushStore`). The
/// url and auth columns are sealed with purpose push-key; their sealed columns are
/// registered in `masterkey`.
pub struct PushStore {
    db: SqlitePool,
    ring: Arc<Keyring>,
}

fn push_aad<'a>(public_id: &'a str, column: &'a str) -> Aad<'a> {
    Aad {
        table: PUSH_TABLE,
        row_id: public_id,
        column,
    }
}

impl PushStore {
    /// The store; `ring` seals the url and auth columns.
    pub fn new(db: SqlitePool, ring: Arc<Keyring>) -> Self {
        Self { db, ring }
    }

    async fn list(&self, user_id: &str) -> Result<Vec<PushSubscription>, Error> {
        let rows: Vec<PushRow> =
            sqlx::query_as("SELECT * FROM push_subscriptions WHERE user_public_id = ? ORDER BY id")
                .bind(user_id)
                .fetch_all(&self.db)
                .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            match self.decode(row) {
                Ok(sub) => out.push(sub),
                // One unreadable row must not lock the user out of push; it is pruned
                // when it expires.
                Err(err) => tracing::error!(
                    subscription = %row.public_id, err = %err,
                    "push: skip unreadable subscription"
                ),
            }
        }
        Ok(out)
    }

    async fn create(&self, sub: &PushSubscription) -> Result<(), Error> {
        let url = self.ring.seal(
            PURPOSE_PUSH_KEY,
            push_aad(&sub.id, "url"),
            sub.url.as_bytes(),
        )?;
        let (p256dh, auth) = match &sub.p256dh {
            Some(p256dh) => (
                URL_SAFE_NO_PAD.encode(p256dh),
                self.ring.seal(
                    PURPOSE_PUSH_KEY,
                    push_aad(&sub.id, "auth"),
                    sub.auth.as_deref().unwrap_or_default(),
                )?,
            ),
            None => (String::new(), String::new()),
        };
        let (types, email_push) = json_columns(sub)?;
        sqlx::query(
            "INSERT INTO push_subscriptions (public_id, user_public_id, credential_id, device_client_id, url, p256dh, auth, \
             verification_code, verified, expires, types, email_push, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&sub.id)
        .bind(&sub.user_id)
        .bind(&sub.credential_id)
        .bind(&sub.device_client_id)
        .bind(url)
        .bind(p256dh)
        .bind(auth)
        .bind(&sub.verification_code)
        .bind(sub.verified)
        .bind(GoTime(sub.expires))
        .bind(types)
        .bind(email_push)
        .bind(GoTime(sub.created_at))
        .bind(GoTime::now())
        .execute(&self.db)
        .await?;
        Ok(())
    }

    /// The url and keys never change.
    async fn update(&self, sub: &PushSubscription) -> Result<(), Error> {
        let (types, email_push) = json_columns(sub)?;
        sqlx::query(
            "UPDATE push_subscriptions SET verification_code = ?, verified = ?, expires = ?, types = ?, email_push = ?, updated_at = ? \
             WHERE public_id = ? AND user_public_id = ?",
        )
        .bind(&sub.verification_code)
        .bind(sub.verified)
        .bind(GoTime(sub.expires))
        .bind(types)
        .bind(email_push)
        .bind(GoTime::now())
        .bind(&sub.id)
        .bind(&sub.user_id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn delete(&self, user_id: &str, ids: &[String]) -> Result<(), Error> {
        if ids.is_empty() {
            return Ok(());
        }
        let marks = vec!["?"; ids.len()].join(", ");
        // Only placeholders are formatted in; the ids are bound.
        let sql = format!(
            "DELETE FROM push_subscriptions WHERE user_public_id = ? AND public_id IN ({marks})"
        );
        let mut q = sqlx::query(AssertSqlSafe(sql)).bind(user_id);
        for id in ids {
            q = q.bind(id);
        }
        q.execute(&self.db).await?;
        Ok(())
    }

    async fn users(&self) -> Result<Vec<String>, Error> {
        Ok(
            sqlx::query_scalar("SELECT DISTINCT user_public_id FROM push_subscriptions")
                .fetch_all(&self.db)
                .await?,
        )
    }

    /// Deletes subscriptions that expired before `now`; clients renew theirs long
    /// before (czlmail every 12 hours).
    pub async fn prune_expired(&self, now: DateTime<Utc>) -> Result<u64, Error> {
        let res = sqlx::query("DELETE FROM push_subscriptions WHERE expires < ?")
            .bind(GoTime(now))
            .execute(&self.db)
            .await?;
        Ok(res.rows_affected())
    }

    fn decode(&self, row: &PushRow) -> Result<PushSubscription, Error> {
        let url = self
            .ring
            .open(PURPOSE_PUSH_KEY, push_aad(&row.public_id, "url"), &row.url)?;
        let mut sub = PushSubscription {
            id: row.public_id.clone(),
            user_id: row.user_public_id.clone(),
            credential_id: row.credential_id.clone(),
            device_client_id: row.device_client_id.clone(),
            url: String::from_utf8(url)
                .map_err(|_| Error::Internal("push url is not UTF-8".to_owned()))?,
            p256dh: None,
            auth: None,
            verification_code: row.verification_code.clone(),
            verified: row.verified,
            expires: row.expires.0,
            types: None,
            email_push: None,
            created_at: row.created_at.unwrap_or_else(GoTime::zero).0,
        };
        if let Some(p256dh) = row.p256dh.as_deref().filter(|s| !s.is_empty()) {
            sub.p256dh = Some(
                URL_SAFE_NO_PAD
                    .decode(p256dh)
                    .map_err(|e| Error::Internal(format!("push p256dh: {e}")))?,
            );
            sub.auth = Some(self.ring.open(
                PURPOSE_PUSH_KEY,
                push_aad(&row.public_id, "auth"),
                row.auth.as_deref().unwrap_or_default(),
            )?);
        }
        sub.types = serde_json::from_str(&row.types)
            .map_err(|e| Error::Internal(format!("push types: {e}")))?;
        sub.email_push = serde_json::from_str(&row.email_push)
            .map_err(|e| Error::Internal(format!("push email_push: {e}")))?;
        Ok(sub)
    }
}

/// The types and email_push columns: JSON, `null` when unset.
fn json_columns(sub: &PushSubscription) -> Result<(String, String), Error> {
    let enc = |r: serde_json::Result<String>| r.map_err(|e| Error::Internal(e.to_string()));
    Ok((
        enc(serde_json::to_string(&sub.types))?,
        enc(serde_json::to_string(&sub.email_push))?,
    ))
}

fn boxed(e: Error) -> BoxError {
    Box::new(e)
}

impl jmapserver::PushStore for PushStore {
    fn list_push<'a>(
        &'a self,
        user_id: &'a str,
    ) -> BoxFuture<'a, Result<Vec<PushSubscription>, BoxError>> {
        Box::pin(async move { self.list(user_id).await.map_err(boxed) })
    }

    fn create_push<'a>(&'a self, sub: &'a PushSubscription) -> BoxFuture<'a, Result<(), BoxError>> {
        Box::pin(async move { self.create(sub).await.map_err(boxed) })
    }

    fn update_push<'a>(&'a self, sub: &'a PushSubscription) -> BoxFuture<'a, Result<(), BoxError>> {
        Box::pin(async move { self.update(sub).await.map_err(boxed) })
    }

    fn delete_push<'a>(
        &'a self,
        user_id: &'a str,
        ids: &'a [String],
    ) -> BoxFuture<'a, Result<(), BoxError>> {
        Box::pin(async move { self.delete(user_id, ids).await.map_err(boxed) })
    }

    fn push_users(&self) -> BoxFuture<'_, Result<Vec<String>, BoxError>> {
        Box::pin(async move { self.users().await.map_err(boxed) })
    }
}
