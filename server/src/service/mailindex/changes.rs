use std::collections::HashMap;

use chrono::{Duration, Utc};

use super::model::{int, text};
use super::values::format_time;
use super::{
    Error, KIND_CREATED, KIND_DESTROYED, KIND_UPDATED, Store, format_state, parse_state, type_seq,
};

/// The result of a /changes computation (RFC 8620 §5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changes {
    pub old_state: String,
    pub new_state: String,
    pub has_more_changes: bool,
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub destroyed: Vec<String>,
    /// True when every updated Mailbox only changed its counts, so
    /// Mailbox/changes can report updatedProperties (RFC 8621 §2.2).
    pub counts_only: bool,
}

/// One id's entries in the window. Ids are never reused, so once destroyed an
/// object stays destroyed whatever follows.
struct Agg {
    first: String,
    destroyed: bool,
}

const PAGE: i64 = 1000;

impl Store {
    /// Lists what changed for `typ` since `since_state`, at most `max` ids (0: no limit).
    pub async fn changes(
        &self,
        typ: &str,
        since_state: &str,
        max: usize,
    ) -> Result<Changes, Error> {
        let meta = self.meta();
        if !meta.ready {
            return Err(Error::NotReady);
        }
        let cur_seq = type_seq(&meta, typ);
        // The current state stays valid however much was trimmed: nothing changed since.
        let Some((generation, since)) = parse_state(since_state) else {
            return Err(Error::CannotCalculateChanges);
        };
        if generation != meta.generation
            || since > cur_seq
            || (since < meta.min_seq && since != cur_seq)
        {
            return Err(Error::CannotCalculateChanges);
        }
        let mut out = Changes {
            old_state: since_state.to_owned(),
            new_state: format_state(generation, cur_seq),
            has_more_changes: false,
            created: Vec::new(),
            updated: Vec::new(),
            destroyed: Vec::new(),
            counts_only: true,
        };
        let mut by_id: HashMap<String, Agg> = HashMap::new();
        let mut order: Vec<String> = Vec::new();
        // One read transaction: a concurrent trim cannot delete entries between
        // the min_seq check and the pages.
        let mut db = self.begin_read().await?;
        let min_seq: i64 =
            sqlx::query_scalar("SELECT min_seq FROM index_meta WHERE id = 1 ORDER BY id LIMIT 1")
                .fetch_optional(&mut *db)
                .await?
                .ok_or(Error::NotFound)?;
        if since < min_seq && since != cur_seq {
            return Err(Error::CannotCalculateChanges);
        }
        let mut cursor = since;
        'pages: loop {
            let rows = sqlx::query(
                "SELECT seq, object_id, kind FROM changelog WHERE type = ? AND seq > ? AND seq <= ? ORDER BY seq LIMIT ?",
            )
            .bind(typ)
            .bind(cursor)
            .bind(cur_seq)
            .bind(PAGE)
            .fetch_all(&mut *db)
            .await?;
            for r in &rows {
                let id = text(r, "object_id")?;
                let kind = text(r, "kind")?;
                if !by_id.contains_key(&id) {
                    if max > 0 && order.len() >= max {
                        out.has_more_changes = true;
                        out.new_state = format_state(generation, cursor);
                        break 'pages;
                    }
                    by_id.insert(
                        id.clone(),
                        Agg {
                            first: kind.clone(),
                            destroyed: false,
                        },
                    );
                    order.push(id.clone());
                }
                if let Some(a) = by_id.get_mut(&id)
                    && kind == KIND_DESTROYED
                {
                    a.destroyed = true;
                }
                if kind == KIND_UPDATED {
                    out.counts_only = false;
                }
                cursor = int(r, "seq")?;
            }
            if (rows.len() as i64) < PAGE {
                break;
            }
        }
        db.commit().await?;
        Ok(finish(out, &by_id, &order))
    }

    /// Deletes changelog entries older than `max_age` and beyond the newest
    /// `max_entries`, and moves min_seq so states before the cut get
    /// cannotCalculateChanges.
    pub async fn trim(&self, max_age: Duration, max_entries: i64) -> Result<u64, Error> {
        let _w = self.wmu.lock().await;
        let meta = self.meta();
        let oldest: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(seq), 0) AS seq FROM changelog WHERE created_at < ?",
        )
        .bind(format_time(&(Utc::now() - max_age)))
        .fetch_one(&self.pool)
        .await?;
        // Delete seq <= cut.
        let cut = (meta.seq - max_entries).max(oldest);
        if cut <= meta.min_seq {
            return Ok(0);
        }
        let mut db = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let deleted = sqlx::query("DELETE FROM changelog WHERE seq <= ?")
            .bind(cut)
            .execute(&mut *db)
            .await?
            .rows_affected();
        sqlx::query("UPDATE index_meta SET min_seq = ? WHERE id = 1")
            .bind(cut)
            .execute(&mut *db)
            .await?;
        db.commit().await?;
        let mut m = self.meta();
        m.min_seq = cut;
        self.set_meta(m);
        Ok(deleted)
    }
}

fn finish(mut out: Changes, by_id: &HashMap<String, Agg>, order: &[String]) -> Changes {
    for id in order {
        let Some(a) = by_id.get(id) else { continue };
        if a.first == KIND_CREATED && a.destroyed {
            // created and destroyed within the window: never seen
        } else if a.first == KIND_CREATED {
            out.created.push(id.clone());
        } else if a.destroyed {
            out.destroyed.push(id.clone());
        } else {
            out.updated.push(id.clone());
        }
    }
    if out.updated.is_empty() {
        out.counts_only = false;
    }
    out
}
