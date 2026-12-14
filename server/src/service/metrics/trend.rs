use std::collections::HashMap;

use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;

use super::Error;
use super::histogram::Histogram;
use super::recorder::{Hour, Recorder, merge_hour, truncate_hour};

/// The trend windows the admin offers.
pub fn range(name: &str) -> Option<TimeDelta> {
    match name {
        "24h" => Some(TimeDelta::hours(24)),
        "7d" => Some(TimeDelta::days(7)),
        "30d" => Some(TimeDelta::days(30)),
        _ => None,
    }
}

/// The account id of the series merging the upstreams beyond the top N.
pub const OTHER_SERIES: &str = "other";

/// One hour of a trend. Latencies are null for an hour without pushes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Point {
    pub t: DateTime<Utc>,
    pub requests: i64,
    #[serde(rename = "rateLimited")]
    pub rate_limited: i64,
    #[serde(rename = "pushCount")]
    pub push_count: i64,
    #[serde(rename = "pushP50Ms")]
    pub push_p50_ms: Option<i64>,
    #[serde(rename = "pushP95Ms")]
    pub push_p95_ms: Option<i64>,
}

/// Sums a window; latencies are quantiles over all pushes in it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Totals {
    pub requests: i64,
    #[serde(rename = "rateLimited")]
    pub rate_limited: i64,
    #[serde(rename = "pushCount")]
    pub push_count: i64,
    #[serde(rename = "pushP50Ms")]
    pub push_p50_ms: Option<i64>,
    #[serde(rename = "pushP95Ms")]
    pub push_p95_ms: Option<i64>,
}

/// One upstream's hourly points (or [`OTHER_SERIES`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Series {
    #[serde(rename = "accountId")]
    pub account_id: String,
    pub totals: Totals,
    pub points: Vec<Point>,
}

/// The hourly activity of a set of upstreams over a window ending with the
/// current hour. Every hour of the window has a point, zero when nothing
/// happened.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Trend {
    pub range: String,
    /// Inclusive, UTC hour.
    pub from: DateTime<Utc>,
    /// Exclusive: the end of the current hour.
    pub to: DateTime<Utc>,
    /// Merges all upstreams; series has the top upstreams by requests, then
    /// [`OTHER_SERIES`] for the rest.
    pub total: Vec<Point>,
    pub series: Vec<Series>,
    /// Sums the window; previous the window of equal length before it.
    pub summary: Totals,
    pub previous: Totals,
}

impl Recorder {
    /// The hourly trend of the accounts over range_name, keeping the top
    /// upstreams by requests as their own series.
    pub async fn trend(
        &self,
        account_ids: &[String],
        range_name: &str,
        top: usize,
    ) -> Result<Trend, Error> {
        let length = range(range_name).ok_or(Error::UnknownRange)?;
        let to = truncate_hour(self.now()) + TimeDelta::hours(1);
        let from = to - length;
        let hours = self.query(account_ids, from - length, to).await?;
        let n = usize::try_from(length.num_hours()).unwrap_or(0);

        let mut total = vec![Hour::default(); n];
        let mut prev = Hour::default();
        let mut per: HashMap<String, Vec<Hour>> = HashMap::new();
        for h in &hours {
            if h.hour < from {
                merge_hour(&mut prev, h);
                continue;
            }
            let Ok(i) = usize::try_from((h.hour - from).num_hours()) else {
                continue;
            };
            if let Some(slot) = total.get_mut(i) {
                merge_hour(slot, h);
            }
            let series = per
                .entry(h.account_id.clone())
                .or_insert_with(|| vec![Hour::default(); n]);
            if let Some(slot) = series.get_mut(i) {
                merge_hour(slot, h);
            }
        }

        struct Ranked {
            id: String,
            hours: Vec<Hour>,
            sum: Totals,
        }
        let mut all: Vec<Ranked> = per
            .into_iter()
            .map(|(id, hours)| {
                let sum = totals(&hours);
                Ranked { id, hours, sum }
            })
            .collect();
        all.sort_by(|a, b| {
            b.sum
                .requests
                .cmp(&a.sum.requests)
                .then_with(|| a.id.cmp(&b.id))
        });
        let count = all.len();
        let mut series = Vec::new();
        let mut other: Option<Vec<Hour>> = None;
        for (i, s) in all.into_iter().enumerate() {
            if top > 0 && i >= top && count > top + 1 {
                let other = other.get_or_insert_with(|| vec![Hour::default(); n]);
                for (dst, src) in other.iter_mut().zip(&s.hours) {
                    merge_hour(dst, src);
                }
                continue;
            }
            series.push(Series {
                account_id: s.id,
                points: points(&s.hours, from),
                totals: s.sum,
            });
        }
        if let Some(other) = other {
            series.push(Series {
                account_id: OTHER_SERIES.to_string(),
                totals: totals(&other),
                points: points(&other, from),
            });
        }

        Ok(Trend {
            range: range_name.to_string(),
            from,
            to,
            summary: totals(&total),
            total: points(&total, from),
            previous: totals(std::slice::from_ref(&prev)),
            series,
        })
    }
}

fn points(hours: &[Hour], from: DateTime<Utc>) -> Vec<Point> {
    hours
        .iter()
        .zip(0i64..)
        .map(|(h, i)| Point {
            t: from + TimeDelta::hours(i),
            requests: h.requests,
            rate_limited: h.rate_limited,
            push_count: h.push.count(),
            push_p50_ms: h.push.quantile(0.5),
            push_p95_ms: h.push.quantile(0.95),
        })
        .collect()
}

fn totals(hours: &[Hour]) -> Totals {
    let mut sum = Hour::default();
    for h in hours {
        merge_hour(&mut sum, h);
    }
    let push: &Histogram = &sum.push;
    Totals {
        requests: sum.requests,
        rate_limited: sum.rate_limited,
        push_count: push.count(),
        push_p50_ms: push.quantile(0.5),
        push_p95_ms: push.quantile(0.95),
    }
}
