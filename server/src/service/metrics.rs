//! Counts upstream activity per upstream and per hour: requests sent,
//! rate-limit hits and push latency. The upstream code records events through
//! a [`Recorder`]; the admin overview reads hourly trends back.
//!
//! Events are merged in memory and flushed to upstream_metric_hours every
//! minute, so recording never touches the database. Rows are kept for
//! [`RETENTION`].

mod histogram;
mod recorder;
mod trend;

pub use histogram::{Histogram, LATENCY_BOUNDS};
pub use recorder::{FLUSH_EVERY, Hour, RETENTION, Recorder};
pub use trend::{OTHER_SERIES, Point, Series, Totals, Trend, range};

/// Errors of the metrics store.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A range name the admin does not offer.
    #[error("unknown range")]
    UnknownRange,
    #[error("metrics: {0}")]
    Db(#[from] sqlx::Error),
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chrono::{DateTime, TimeDelta, TimeZone, Utc};
    use sqlx::SqlitePool;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

    use super::recorder::{gorm_time, truncate_hour};
    use super::*;

    /// The table as GORM creates it from model.UpstreamMetricHour.
    const DDL: [&str; 2] = [
        "CREATE TABLE `upstream_metric_hours` (`account_id` text,`hour` datetime,`requests` integer NOT NULL DEFAULT 0,`rate_limited` integer NOT NULL DEFAULT 0,`push_count` integer NOT NULL DEFAULT 0,`push_buckets` text NOT NULL DEFAULT \"\",PRIMARY KEY (`account_id`,`hour`))",
        "CREATE INDEX `idx_upstream_metric_hours_hour` ON `upstream_metric_hours`(`hour`)",
    ];

    async fn new_recorder(now: DateTime<Utc>) -> (Recorder, SqlitePool, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let opts = SqliteConnectOptions::new()
            .filename(dir.path().join("gateway.db"))
            .create_if_missing(true);
        let db = SqlitePoolOptions::new().connect_with(opts).await.unwrap();
        for stmt in DDL {
            sqlx::query(stmt).execute(&db).await.unwrap();
        }
        let mut r = Recorder::new(db.clone());
        r.set_now(move || now);
        (r, db, dir)
    }

    /// Inserts a row the way Go's db.Create does.
    async fn create(
        db: &SqlitePool,
        account: &str,
        hour: DateTime<Utc>,
        requests: i64,
        rate_limited: i64,
    ) {
        sqlx::query(
            "INSERT INTO upstream_metric_hours (account_id, hour, requests, rate_limited, push_count, push_buckets) VALUES (?, ?, ?, ?, 0, '')",
        )
        .bind(account)
        .bind(gorm_time(hour))
        .bind(requests)
        .bind(rate_limited)
        .execute(db)
        .await
        .unwrap();
    }

    async fn count_rows(db: &SqlitePool) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM upstream_metric_hours")
            .fetch_one(db)
            .await
            .unwrap()
    }

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[tokio::test]
    async fn test_record_flush_query() {
        let now = Utc.with_ymd_and_hms(2026, 11, 26, 10, 30, 0).unwrap();
        let (r, db, _dir) = new_recorder(now).await;
        let r = Arc::new(r);

        let mut workers = Vec::new();
        for _ in 0..8 {
            let r = r.clone();
            workers.push(std::thread::spawn(move || {
                for _ in 0..25 {
                    r.upstream_request("a1");
                }
            }));
        }
        for w in workers {
            w.join().unwrap();
        }
        r.rate_limited("a1");
        r.push_latency("a1", TimeDelta::milliseconds(200));
        r.upstream_request("a2");
        r.upstream_request(""); // ignored

        // Unflushed counts are visible.
        let hours = r
            .query(
                &ids(&["a1"]),
                now - TimeDelta::hours(1),
                now + TimeDelta::hours(1),
            )
            .await
            .unwrap();
        assert!(
            hours.len() == 1 && hours[0].requests == 200 && hours[0].rate_limited == 1,
            "pending query: {hours:?}"
        );
        r.flush().await.unwrap();
        // A second flush adds to the stored row rather than replacing it.
        r.upstream_request("a1");
        r.push_latency("a1", TimeDelta::seconds(3));
        r.flush().await.unwrap();
        // And a pending count on top of stored ones is merged once.
        r.upstream_request("a1");
        let hours = r
            .query(
                &ids(&["a1", "a2"]),
                now - TimeDelta::hours(1),
                now + TimeDelta::hours(1),
            )
            .await
            .unwrap();
        let got: std::collections::HashMap<String, Hour> = hours
            .into_iter()
            .map(|h| (h.account_id.clone(), h))
            .collect();
        let a1 = &got["a1"];
        assert!(
            a1.requests == 202
                && a1.push.0.iter().sum::<i64>() == 2
                && a1.hour == truncate_hour(now),
            "a1: {a1:?}"
        );
        assert_eq!(got["a2"].requests, 1, "a2: {:?}", got["a2"]);

        assert_eq!(count_rows(&db).await, 2, "rows");
        r.forget("a2").await.unwrap();
        assert_eq!(count_rows(&db).await, 1, "rows after forget");

        // Stored the way the Go gateway stores it.
        let (hour, buckets): (String, String) =
            sqlx::query_as("SELECT hour, push_buckets FROM upstream_metric_hours")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(hour, "2026-11-26 10:00:00+00:00");
        assert_eq!(buckets, "0,1,0,0,0,1,0,0,0,0,0");
    }

    #[tokio::test]
    async fn test_nil_recorder() {
        let r = Recorder::disabled();
        r.upstream_request("a");
        r.rate_limited("a");
        r.push_latency("a", TimeDelta::seconds(1));
        r.flush().await.unwrap();
        let tr = r.trend(&ids(&["a"]), "24h", 5).await.unwrap();
        assert_eq!(tr.total.len(), 24, "nil trend: {tr:?}");
    }

    #[tokio::test]
    async fn test_prune() {
        let now = Utc.with_ymd_and_hms(2026, 11, 26, 10, 0, 0).unwrap();
        let (r, db, _dir) = new_recorder(now).await;
        let old = now - RETENTION - TimeDelta::hours(1);
        create(&db, "a", old, 1, 0).await;
        create(&db, "a", now - TimeDelta::hours(1), 1, 0).await;
        assert_eq!(r.prune().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn test_trend() {
        let now = Utc.with_ymd_and_hms(2026, 11, 26, 10, 30, 0).unwrap();
        let (r, db, _dir) = new_recorder(now).await;
        let cur = truncate_hour(now);
        // Seven upstreams; a<i> sends i+1 requests per hour in the last 3 hours.
        let mut all = Vec::new();
        for i in 0..7i64 {
            let id = format!("a{i}");
            for h in 0..3 {
                create(&db, &id, cur - TimeDelta::hours(h), i + 1, 0).await;
            }
            all.push(id);
        }
        // Previous window: 30 hours ago.
        create(&db, "a0", cur - TimeDelta::hours(30), 9, 2).await;
        r.push_latency("a6", TimeDelta::milliseconds(400));
        // Not asked for: excluded.
        create(&db, "zz", cur, 1000, 0).await;

        let tr = r.trend(&all, "24h", 3).await.unwrap();
        assert!(
            tr.total.len() == 24 && tr.to == cur + TimeDelta::hours(1) && tr.total[23].t == cur,
            "window: {} points, to {}, last {}",
            tr.total.len(),
            tr.to,
            tr.total[23].t
        );
        // 3 hours × (1+…+7) = 84
        assert!(
            tr.summary.requests == 84 && tr.previous.requests == 9 && tr.previous.rate_limited == 2,
            "summary {:?} previous {:?}",
            tr.summary,
            tr.previous
        );
        assert!(
            tr.total[23].requests == 28 && tr.total[20].requests == 0,
            "total points: {:?} {:?}",
            tr.total[23],
            tr.total[20]
        );
        assert!(
            tr.total[23].push_p50_ms.is_some() && tr.total[22].push_p50_ms.is_none(),
            "latency should be set only where pushes happened"
        );
        assert!(
            tr.series.len() == 4
                && tr.series[0].account_id == "a6"
                && tr.series[3].account_id == OTHER_SERIES,
            "series: {:?}",
            tr.series
        );
        assert_eq!(tr.series[3].totals.requests, 3 * (1 + 2 + 3 + 4), "other");
        assert!(matches!(
            r.trend(&all, "1y", 3).await,
            Err(Error::UnknownRange)
        ));

        // The JSON the admin overview reads.
        let v = serde_json::to_value(&tr).unwrap();
        assert_eq!(v["to"], "2026-11-26T11:00:00Z");
        assert_eq!(v["series"][0]["accountId"], "a6");
        assert!(v["total"][0]["pushP50Ms"].is_null());
        assert_eq!(v["previous"]["rateLimited"], 2);
    }
}
