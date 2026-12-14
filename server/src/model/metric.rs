use super::GoTime;

/// One upstream's activity over one UTC hour. Rows are written by `service::metrics`
/// (merged in memory, flushed every minute) and kept 30 days.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct UpstreamMetricHour {
    /// The upstream's JMAP account id.
    pub account_id: String,
    /// Start of the hour, UTC.
    pub hour: GoTime,
    /// Requests sent to the upstream.
    pub requests: i64,
    /// Requests the upstream throttled.
    pub rate_limited: i64,
    /// Changes pushed to clients.
    pub push_count: i64,
    /// The push latency histogram as comma-separated counts, one per latency bucket
    /// plus a final overflow bucket.
    pub push_buckets: String,
}

impl UpstreamMetricHour {
    pub const TABLE: &str = "upstream_metric_hours";
}
