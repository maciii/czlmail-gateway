use std::ops::{Deref, DerefMut};

/// A list of UIDs (or sequence numbers). Ranges from the server are expanded;
/// "*" is not allowed in parsed sets.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct UidSet(pub Vec<u32>);

/// A UID set [`parse_uid_set`] refuses.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum UidSetError {
    #[error("imapc: bad uid set {0}")]
    Bad(String),
    #[error("imapc: uid range too large")]
    TooLarge,
}

/// Larger ranges are refused rather than expanded.
const MAX_RANGE: u64 = 10_000_000;

/// Parses "1:3,7,9:10".
pub fn parse_uid_set(s: &str) -> Result<UidSet, UidSetError> {
    let bad = || UidSetError::Bad(s.to_owned());
    let mut out = Vec::new();
    for part in s.split(',') {
        let (lo, hi) = part.split_once(':').unwrap_or((part, part));
        let mut a = parse_u32(lo).ok_or_else(bad)?;
        let mut b = parse_u32(hi).ok_or_else(bad)?;
        if a > b {
            (a, b) = (b, a);
        }
        if u64::from(b - a) > MAX_RANGE {
            return Err(UidSetError::TooLarge);
        }
        out.extend(a..=b);
    }
    Ok(UidSet(out))
}

fn parse_u32(s: &str) -> Option<u32> {
    u32::try_from(super::wire::parse_u64(s.as_bytes())?).ok()
}

impl UidSet {
    /// Renders the set with ranges, sorted: "1:3,7".
    pub fn compact(&self) -> String {
        let mut u = self.0.clone();
        u.sort_unstable();
        u.dedup();
        let mut out = String::new();
        let mut iter = u.into_iter();
        let Some(first) = iter.next() else {
            return out;
        };
        let (mut start, mut prev) = (first, first);
        let flush = |out: &mut String, start: u32, prev: u32| {
            if !out.is_empty() {
                out.push(',');
            }
            out.push_str(&start.to_string());
            if prev != start {
                out.push(':');
                out.push_str(&prev.to_string());
            }
        };
        for x in iter {
            if prev.checked_add(1) == Some(x) {
                prev = x;
                continue;
            }
            flush(&mut out, start, prev);
            (start, prev) = (x, x);
        }
        flush(&mut out, start, prev);
        out
    }
}

impl Deref for UidSet {
    type Target = Vec<u32>;

    fn deref(&self) -> &Vec<u32> {
        &self.0
    }
}

impl DerefMut for UidSet {
    fn deref_mut(&mut self) -> &mut Vec<u32> {
        &mut self.0
    }
}

impl From<Vec<u32>> for UidSet {
    fn from(v: Vec<u32>) -> Self {
        Self(v)
    }
}

impl FromIterator<u32> for UidSet {
    fn from_iter<I: IntoIterator<Item = u32>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

/// "lo:hi", or "lo:*" when `hi` is 0.
pub fn range(lo: u32, hi: u32) -> String {
    if hi == 0 {
        format!("{lo}:*")
    } else {
        format!("{lo}:{hi}")
    }
}
