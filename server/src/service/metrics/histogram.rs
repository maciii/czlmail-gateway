use chrono::TimeDelta;

/// The upper bounds of the push latency buckets in milliseconds. A final
/// overflow bucket counts everything above the last bound.
pub const LATENCY_BOUNDS: [i64; 10] = [
    100, 250, 500, 1_000, 2_000, 5_000, 10_000, 30_000, 60_000, 300_000,
];

pub(crate) const NUM_BUCKETS: usize = LATENCY_BOUNDS.len() + 1;

const LAST_BOUND: i64 = LATENCY_BOUNDS[LATENCY_BOUNDS.len() - 1];

/// Counts push latencies per bucket of [`LATENCY_BOUNDS`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Histogram(pub [i64; NUM_BUCKETS]);

impl Histogram {
    pub(crate) fn observe(&mut self, d: TimeDelta) {
        let ms = d.num_milliseconds();
        let i = LATENCY_BOUNDS
            .iter()
            .position(|b| ms <= *b)
            .unwrap_or(NUM_BUCKETS - 1);
        if let Some(c) = self.0.get_mut(i) {
            *c += 1;
        }
    }

    pub(crate) fn add(&mut self, o: &Histogram) {
        for (c, x) in self.0.iter_mut().zip(o.0) {
            *c += x;
        }
    }

    pub(crate) fn count(&self) -> i64 {
        self.0.iter().sum()
    }

    /// Estimates the q-quantile (0 < q ≤ 1) in milliseconds by linear
    /// interpolation inside the bucket that holds it; None without samples.
    /// Values in the overflow bucket are reported as the last bound.
    pub fn quantile(&self, q: f64) -> Option<i64> {
        let total = self.count();
        if total == 0 {
            return None;
        }
        let rank = q * total as f64;
        let mut cum = 0i64;
        for (i, &c) in self.0.iter().enumerate() {
            if c == 0 {
                continue;
            }
            if (cum + c) as f64 >= rank {
                let lower = if i > 0 {
                    LATENCY_BOUNDS.get(i - 1).copied().unwrap_or(0)
                } else {
                    0
                };
                let Some(&upper) = LATENCY_BOUNDS.get(i) else {
                    // The overflow bucket.
                    return Some(lower);
                };
                let frac = (rank - cum as f64) / c as f64;
                return Some(lower + (frac * (upper - lower) as f64) as i64);
            }
            cum += c;
        }
        Some(LAST_BOUND)
    }

    pub(crate) fn encode(&self) -> String {
        if self.count() == 0 {
            return String::new();
        }
        self.0
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// Reads push_buckets. Extra buckets (from a longer bound list) are folded into
/// the overflow bucket; unparsable values count as zero.
pub(crate) fn decode_histogram(s: &str) -> Histogram {
    let mut h = Histogram::default();
    if s.is_empty() {
        return h;
    }
    for (i, p) in s.split(',').enumerate() {
        let Ok(n) = p.parse::<i64>() else {
            continue;
        };
        if n < 0 {
            continue;
        }
        if let Some(c) = h.0.get_mut(i.min(NUM_BUCKETS - 1)) {
            *c += n;
        }
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_histogram_quantile() {
        let mut h = Histogram::default();
        assert!(h.quantile(0.5).is_none(), "empty histogram has a quantile");
        for _ in 0..90 {
            h.observe(TimeDelta::milliseconds(80)); // bucket ≤100
        }
        for _ in 0..10 {
            h.observe(TimeDelta::milliseconds(1500)); // bucket 1000–2000
        }
        let p50 = h.quantile(0.5).unwrap();
        assert!((0..=100).contains(&p50), "p50 = {p50}");
        let p95 = h.quantile(0.95).unwrap();
        assert!((1000..=2000).contains(&p95), "p95 = {p95}");
        let mut slow = Histogram::default();
        slow.observe(TimeDelta::hours(1));
        assert_eq!(slow.quantile(0.95), Some(LAST_BOUND), "overflow quantile");
        assert_eq!(decode_histogram(&h.encode()), h, "round trip");
        // A longer stored list folds into the overflow bucket.
        let got = decode_histogram("1,0,0,0,0,0,0,0,0,0,2,3");
        assert!(
            got.0[0] == 1 && got.0[NUM_BUCKETS - 1] == 5,
            "decode long: {got:?}"
        );
    }
}
