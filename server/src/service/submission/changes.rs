use std::collections::HashMap;
use std::time::Duration;

use chrono::Utc;
use sqlx::{SqliteConnection, SqlitePool};

use super::chrono_duration;
use crate::database;
use crate::model::GoTime;

/// Types with a gateway-kept changelog.
pub const TYPE_EMAIL_SUBMISSION: &str = "EmailSubmission";
pub const TYPE_IDENTITY: &str = "Identity";

/// Change kinds.
pub(super) const KIND_CREATED: &str = "created";
pub(super) const KIND_UPDATED: &str = "updated";
pub(super) const KIND_DESTROYED: &str = "destroyed";

#[derive(Debug, thiserror::Error)]
pub(super) enum ChangesError {
    #[error("cannot calculate changes")]
    CannotCalculate,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// Keeps object_changes; a state is the account's last seq of the type.
#[derive(Clone)]
pub(super) struct ChangeLog {
    db: SqlitePool,
}

/// Records one change inside a write transaction.
pub(super) async fn record(
    tx: &mut SqliteConnection,
    account_id: &str,
    typ: &str,
    id: &str,
    kind: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO object_changes (account_id, type, object_id, kind, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(account_id)
    .bind(typ)
    .bind(id)
    .bind(kind)
    .bind(GoTime::now())
    .execute(tx)
    .await?;
    Ok(())
}

/// The answer to /changes.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct ChangeSet {
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub destroyed: Vec<String>,
    pub new_state: String,
    pub has_more: bool,
}

impl ChangeLog {
    pub(super) fn new(db: SqlitePool) -> Self {
        Self { db }
    }

    async fn floor(&self, account_id: &str, typ: &str) -> Result<Option<i64>, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT min_seq FROM object_change_floors WHERE account_id = ? AND type = ? LIMIT 1",
        )
        .bind(account_id)
        .bind(typ)
        .fetch_optional(&self.db)
        .await
    }

    pub(super) async fn state(&self, account_id: &str, typ: &str) -> Result<String, sqlx::Error> {
        let mut seq: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(seq), 0) FROM object_changes WHERE account_id = ? AND type = ?",
        )
        .bind(account_id)
        .bind(typ)
        .fetch_one(&self.db)
        .await?;
        if seq == 0
            && let Ok(Some(min)) = self.floor(account_id, typ).await
        {
            seq = min;
        }
        Ok(seq.to_string())
    }

    pub(super) async fn changes(
        &self,
        account_id: &str,
        typ: &str,
        since: &str,
        max: usize,
    ) -> Result<ChangeSet, ChangesError> {
        let from = parse_go_int(since)
            .filter(|n| *n >= 0)
            .ok_or(ChangesError::CannotCalculate)?;
        if let Some(min) = self.floor(account_id, typ).await?
            && from < min
        {
            return Err(ChangesError::CannotCalculate);
        }
        let cur = self.state(account_id, typ).await?;
        if from > cur.parse::<i64>().unwrap_or(0) {
            return Err(ChangesError::CannotCalculate);
        }
        let limit = if max > 0 {
            i64::try_from(max).unwrap_or(i64::MAX - 1) + 1
        } else {
            -1
        };
        let mut rows: Vec<(i64, String, String)> = sqlx::query_as(
            "SELECT seq, object_id, kind FROM object_changes \
             WHERE account_id = ? AND type = ? AND seq > ? ORDER BY seq LIMIT ?",
        )
        .bind(account_id)
        .bind(typ)
        .bind(from)
        .bind(limit)
        .fetch_all(&self.db)
        .await?;
        let mut out = ChangeSet {
            new_state: cur,
            ..ChangeSet::default()
        };
        if max > 0 && rows.len() > max {
            rows.truncate(max);
            out.has_more = true;
            if let Some(last) = rows.last() {
                out.new_state = last.0.to_string();
            }
        }
        // Collapse each object's entries to one: created wins over updated, and
        // an object created and destroyed in the window is not reported at all.
        let mut first: HashMap<&str, &str> = HashMap::new();
        let mut last: HashMap<&str, &str> = HashMap::new();
        let mut order: Vec<&str> = Vec::new();
        for (_, id, kind) in &rows {
            if !first.contains_key(id.as_str()) {
                first.insert(id, kind);
                order.push(id);
            }
            last.insert(id, kind);
        }
        for id in order {
            let f = first.get(id).copied().unwrap_or_default();
            let l = last.get(id).copied().unwrap_or_default();
            if f == KIND_CREATED && l == KIND_DESTROYED {
                continue;
            }
            if l == KIND_DESTROYED {
                out.destroyed.push(id.to_owned());
            } else if f == KIND_CREATED {
                out.created.push(id.to_owned());
            } else {
                out.updated.push(id.to_owned());
            }
        }
        Ok(out)
    }

    /// Drops entries older than max_age and raises the floors accordingly.
    pub(super) async fn prune(&self, max_age: Duration) -> Result<i64, super::Error> {
        let cut = GoTime(Utc::now() - chrono_duration(max_age));
        let floors: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT account_id, type, MAX(seq) AS seq FROM object_changes \
             WHERE created_at < ? GROUP BY account_id, type",
        )
        .bind(cut)
        .fetch_all(&self.db)
        .await?;
        let mut tx = database::begin_immediate(&self.db).await?;
        for (account_id, typ, seq) in &floors {
            sqlx::query(
                "INSERT INTO object_change_floors (account_id, type, min_seq) VALUES (?, ?, ?) \
                 ON CONFLICT (account_id, type) DO UPDATE SET min_seq = excluded.min_seq",
            )
            .bind(account_id)
            .bind(typ)
            .bind(seq)
            .execute(&mut *tx)
            .await?;
        }
        let res = sqlx::query("DELETE FROM object_changes WHERE created_at < ?")
            .bind(cut)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(i64::try_from(res.rows_affected()).unwrap_or(i64::MAX))
    }
}

/// strconv.ParseInt base 10: optional sign, digits only.
fn parse_go_int(s: &str) -> Option<i64> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}
