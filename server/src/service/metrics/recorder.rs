use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use chrono::{DateTime, DurationRound, NaiveDate, NaiveDateTime, TimeDelta, Utc};
use sqlx::SqlitePool;
use tokio_util::sync::CancellationToken;

use super::Error;
use super::histogram::{Histogram, decode_histogram};

/// How long hourly rows are kept.
pub const RETENTION: TimeDelta = TimeDelta::days(30);

/// How often [`Recorder::run`] writes the in-memory counts to the database.
pub const FLUSH_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// One upstream's counts for one UTC hour.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hour {
    pub account_id: String,
    pub hour: DateTime<Utc>,
    pub requests: i64,
    pub rate_limited: i64,
    pub push: Histogram,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct HourKey {
    account: String,
    /// Unix seconds of the hour start.
    hour: i64,
}

type NowFn = Box<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Collects upstream events. All methods are safe for concurrent use and
/// recording never touches the database; a recorder made with
/// [`Recorder::disabled`] ignores every call.
pub struct Recorder {
    db: Option<SqlitePool>,
    now: NowFn,
    /// Held by flush, query and forget, so a query never sees a flush half done.
    flush_mu: tokio::sync::Mutex<()>,
    pending: Mutex<HashMap<HourKey, Hour>>,
}

impl Recorder {
    /// A recorder writing to db (the main database, table
    /// upstream_metric_hours).
    pub fn new(db: SqlitePool) -> Recorder {
        Recorder {
            db: Some(db),
            now: Box::new(Utc::now),
            flush_mu: tokio::sync::Mutex::new(()),
            pending: Mutex::new(HashMap::new()),
        }
    }

    /// A recorder that records nothing and finds nothing.
    pub fn disabled() -> Recorder {
        Recorder {
            db: None,
            now: Box::new(Utc::now),
            flush_mu: tokio::sync::Mutex::new(()),
            pending: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_now(&mut self, now: impl Fn() -> DateTime<Utc> + Send + Sync + 'static) {
        self.now = Box::new(now);
    }

    pub(crate) fn now(&self) -> DateTime<Utc> {
        (self.now)()
    }

    pub(crate) fn enabled(&self) -> bool {
        self.db.is_some()
    }

    fn pending(&self) -> MutexGuard<'_, HashMap<HourKey, Hour>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts one request sent to the upstream account_id (an IMAP command
    /// round trip, a Gmail or Graph HTTP request). Long-lived IDLE / NOTIFY
    /// connections are not requests; reconnecting them is.
    pub fn upstream_request(&self, account_id: &str) {
        self.update(account_id, |h| h.requests += 1);
    }

    /// Counts one request the upstream throttled (HTTP 429, Gmail
    /// rateLimitExceeded, IMAP [THROTTLED] / [LIMIT] and the like).
    pub fn rate_limited(&self, account_id: &str) {
        self.update(account_id, |h| h.rate_limited += 1);
    }

    /// Records the time from the upstream reporting a change (IDLE, NOTIFY, a
    /// provider push or a poll that found it) to publishing the change to
    /// clients. Call it only when a change was actually published.
    pub fn push_latency(&self, account_id: &str, d: TimeDelta) {
        let d = d.max(TimeDelta::zero());
        self.update(account_id, |h| h.push.observe(d));
    }

    fn update(&self, account_id: &str, f: impl FnOnce(&mut Hour)) {
        if !self.enabled() || account_id.is_empty() {
            return;
        }
        let hour = truncate_hour(self.now());
        let key = HourKey {
            account: account_id.to_string(),
            hour: hour.timestamp(),
        };
        let mut pending = self.pending();
        let h = pending.entry(key).or_insert_with(|| Hour {
            account_id: account_id.to_string(),
            hour,
            ..Default::default()
        });
        f(h);
    }

    /// Flushes every [`FLUSH_EVERY`] until cancel fires, then flushes once more.
    pub async fn run(&self, cancel: CancellationToken, on_error: impl Fn(&Error)) {
        let start = tokio::time::Instant::now() + FLUSH_EVERY;
        let mut ticker = tokio::time::interval_at(start, FLUSH_EVERY);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    if let Err(e) = self.flush().await {
                        on_error(&e);
                    }
                    return;
                }
                _ = ticker.tick() => {
                    if let Err(e) = self.flush().await {
                        on_error(&e);
                    }
                }
            }
        }
    }

    /// Adds the in-memory counts to the stored rows. On failure the counts go
    /// back into memory and the next flush retries them.
    pub async fn flush(&self) -> Result<(), Error> {
        let Some(db) = &self.db else {
            return Ok(());
        };
        let _guard = self.flush_mu.lock().await;
        let batch = std::mem::take(&mut *self.pending());
        if batch.is_empty() {
            return Ok(());
        }
        let res = write_batch(db, &batch).await;
        if res.is_err() {
            let mut pending = self.pending();
            for (k, mut h) in batch {
                if let Some(cur) = pending.get(&k) {
                    merge_hour(&mut h, cur);
                }
                pending.insert(k, h);
            }
        }
        res
    }

    /// The hours of the given accounts in [from, to), stored and not yet
    /// flushed, unordered.
    pub async fn query(
        &self,
        account_ids: &[String],
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Vec<Hour>, Error> {
        let Some(db) = &self.db else {
            return Ok(Vec::new());
        };
        if account_ids.is_empty() {
            return Ok(Vec::new());
        }
        let _guard = self.flush_mu.lock().await;
        let placeholders = vec!["?"; account_ids.len()].join(",");
        let sql = format!(
            "SELECT {ROW_COLUMNS} FROM upstream_metric_hours \
             WHERE account_id IN ({placeholders}) AND hour >= ? AND hour < ?"
        );
        let mut q = sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(sql));
        for id in account_ids {
            q = q.bind(id);
        }
        let rows = q
            .bind(gorm_time(from))
            .bind(gorm_time(to))
            .fetch_all(db)
            .await?;
        let mut by_key: HashMap<HourKey, Hour> = HashMap::with_capacity(rows.len());
        for row in rows {
            let h = row_hour(row);
            by_key.insert(
                HourKey {
                    account: h.account_id.clone(),
                    hour: h.hour.timestamp(),
                },
                h,
            );
        }
        let want: HashSet<&str> = account_ids.iter().map(String::as_str).collect();
        {
            let pending = self.pending();
            for (k, p) in pending.iter() {
                if !want.contains(k.account.as_str()) || p.hour < from || p.hour >= to {
                    continue;
                }
                match by_key.get_mut(k) {
                    Some(h) => merge_hour(h, p),
                    None => {
                        by_key.insert(k.clone(), p.clone());
                    }
                }
            }
        }
        Ok(by_key.into_values().collect())
    }

    /// Deletes everything recorded for an upstream; call it when the upstream
    /// is removed.
    pub async fn forget(&self, account_id: &str) -> Result<(), Error> {
        let Some(db) = &self.db else {
            return Ok(());
        };
        let _guard = self.flush_mu.lock().await;
        self.pending().retain(|k, _| k.account != account_id);
        sqlx::query("DELETE FROM upstream_metric_hours WHERE account_id = ?")
            .bind(account_id)
            .execute(db)
            .await?;
        Ok(())
    }

    /// Deletes rows older than [`RETENTION`]; returns how many.
    pub async fn prune(&self) -> Result<u64, Error> {
        let Some(db) = &self.db else {
            return Ok(0);
        };
        let res = sqlx::query("DELETE FROM upstream_metric_hours WHERE hour < ?")
            .bind(gorm_time(self.now() - RETENTION))
            .execute(db)
            .await?;
        Ok(res.rows_affected())
    }
}

/// account_id, hour, requests, rate_limited, push_buckets.
type Row = (String, String, i64, i64, String);

const ROW_COLUMNS: &str = "account_id, hour, requests, rate_limited, push_buckets";

fn row_hour(row: Row) -> Hour {
    let (account_id, hour, requests, rate_limited, push_buckets) = row;
    Hour {
        account_id,
        hour: parse_gorm_time(&hour).unwrap_or_default(),
        requests,
        rate_limited,
        push: decode_histogram(&push_buckets),
    }
}

async fn write_batch(db: &SqlitePool, batch: &HashMap<HourKey, Hour>) -> Result<(), Error> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    for h in batch.values() {
        merge_row(&mut tx, h).await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn merge_row(tx: &mut sqlx::SqliteConnection, h: &Hour) -> Result<(), Error> {
    let hour = gorm_time(h.hour);
    let sql = format!(
        "SELECT {ROW_COLUMNS} FROM upstream_metric_hours WHERE account_id = ? AND hour = ? LIMIT 1"
    );
    let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(&h.account_id)
        .bind(&hour)
        .fetch_optional(&mut *tx)
        .await?;
    let found = row.is_some();
    let mut stored = row.map(row_hour).unwrap_or_else(|| Hour {
        account_id: h.account_id.clone(),
        hour: h.hour,
        ..Default::default()
    });
    merge_hour(&mut stored, h);
    let sql = if found {
        "UPDATE upstream_metric_hours SET requests = ?, rate_limited = ?, push_count = ?, push_buckets = ? \
         WHERE account_id = ? AND hour = ?"
    } else {
        "INSERT INTO upstream_metric_hours (requests, rate_limited, push_count, push_buckets, account_id, hour) \
         VALUES (?, ?, ?, ?, ?, ?)"
    };
    sqlx::query(sql)
        .bind(stored.requests)
        .bind(stored.rate_limited)
        .bind(stored.push.count())
        .bind(stored.push.encode())
        .bind(&h.account_id)
        .bind(&hour)
        .execute(&mut *tx)
        .await?;
    Ok(())
}

/// Adds src's counts to dst.
pub(crate) fn merge_hour(dst: &mut Hour, src: &Hour) {
    dst.requests += src.requests;
    dst.rate_limited += src.rate_limited;
    dst.push.add(&src.push);
}

pub(crate) fn truncate_hour(t: DateTime<Utc>) -> DateTime<Utc> {
    t.duration_trunc(TimeDelta::hours(1)).unwrap_or(t)
}

/// A time as the Go gateway's SQLite driver writes it
/// ("2006-01-02 15:04:05.999999999-07:00", UTC): rows are compared as text.
pub(crate) fn gorm_time(t: DateTime<Utc>) -> String {
    let mut out = t.format("%Y-%m-%d %H:%M:%S").to_string();
    let nanos = t.timestamp_subsec_nanos();
    if nanos != 0 {
        let frac = format!("{nanos:09}");
        out.push('.');
        out.push_str(frac.trim_end_matches('0'));
    }
    out.push_str("+00:00");
    out
}

/// Reads a time in any of the layouts the Go SQLite driver accepts.
pub(crate) fn parse_gorm_time(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    for layout in ["%Y-%m-%d %H:%M:%S%.f%:z", "%Y-%m-%dT%H:%M:%S%.f%:z"] {
        if let Ok(t) = DateTime::parse_from_str(s, layout) {
            return Some(t.with_timezone(&Utc));
        }
    }
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    for layout in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%dT%H:%M",
    ] {
        if let Ok(t) = NaiveDateTime::parse_from_str(s, layout) {
            return Some(t.and_utc());
        }
    }
    NaiveDate::parse_from_str(s, "%Y-%m-%d")
        .ok()
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|t| t.and_utc())
}
