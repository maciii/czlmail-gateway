use std::fmt;

use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, TimeZone, Timelike, Utc};
use sqlx::encode::IsNull;
use sqlx::error::BoxDynError;
use sqlx::sqlite::{SqliteArgumentsBuffer, SqliteTypeInfo, SqliteValueRef};
use sqlx::{Decode, Encode, Sqlite, Type};

/// A timestamp stored the way the Go gateway's SQLite driver writes `time.Time`:
/// `2006-01-02 15:04:05.999999999-07:00` (fraction without trailing zeros, numeric
/// offset). Columns are compared as text (`created_at < ?`), so every time written or
/// bound must use this exact form; bind [`GoTime`], never a bare chrono value.
///
/// Values are UTC inside; values Go wrote with another offset are converted on read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GoTime(pub DateTime<Utc>);

impl GoTime {
    /// Go's zero `time.Time` (0001-01-01 00:00:00 UTC), stored for time columns that
    /// were never set.
    pub fn zero() -> Self {
        // -62135596800 is 0001-01-01T00:00:00Z, always in chrono's range.
        Self(DateTime::from_timestamp(-62_135_596_800, 0).unwrap_or(DateTime::<Utc>::MIN_UTC))
    }

    /// The current time in UTC, as GORM's `NowFunc` returns it.
    pub fn now() -> Self {
        Self(Utc::now())
    }

    /// Whether this is Go's zero time.
    pub fn is_zero(&self) -> bool {
        *self == Self::zero()
    }

    /// Parses any form the Go driver accepts: with or without `T`, fraction and offset
    /// (no offset means UTC), or a bare date.
    pub fn parse(s: &str) -> Option<Self> {
        const WITH_OFFSET: [&str; 4] = [
            "%Y-%m-%d %H:%M:%S%.f%:z",
            "%Y-%m-%dT%H:%M:%S%.f%:z",
            "%Y-%m-%d %H:%M:%S%.fZ",
            "%Y-%m-%dT%H:%M:%S%.fZ",
        ];
        const NAIVE: [&str; 4] = [
            "%Y-%m-%d %H:%M:%S%.f",
            "%Y-%m-%dT%H:%M:%S%.f",
            "%Y-%m-%d %H:%M",
            "%Y-%m-%dT%H:%M",
        ];
        for f in WITH_OFFSET {
            if let Ok(t) = DateTime::<FixedOffset>::parse_from_str(s, f) {
                return Some(Self(t.with_timezone(&Utc)));
            }
            if f.ends_with('Z')
                && let Ok(t) = NaiveDateTime::parse_from_str(s, f)
            {
                return Some(Self(t.and_utc()));
            }
        }
        for f in NAIVE {
            if let Ok(t) = NaiveDateTime::parse_from_str(s, f) {
                return Some(Self(t.and_utc()));
            }
        }
        NaiveDate::parse_from_str(s, "%Y-%m-%d")
            .ok()
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .map(|t| Self(Utc.from_utc_datetime(&t)))
    }
}

impl From<DateTime<Utc>> for GoTime {
    fn from(t: DateTime<Utc>) -> Self {
        Self(t)
    }
}

impl fmt::Display for GoTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.format("%Y-%m-%d %H:%M:%S"))?;
        let nanos = self.0.nanosecond() % 1_000_000_000;
        if nanos != 0 {
            let frac = format!("{nanos:09}");
            write!(f, ".{}", frac.trim_end_matches('0'))?;
        }
        f.write_str("+00:00")
    }
}

impl Type<Sqlite> for GoTime {
    fn type_info() -> SqliteTypeInfo {
        <DateTime<Utc> as Type<Sqlite>>::type_info()
    }

    fn compatible(ty: &SqliteTypeInfo) -> bool {
        <DateTime<Utc> as Type<Sqlite>>::compatible(ty)
    }
}

impl Encode<'_, Sqlite> for GoTime {
    fn encode_by_ref(&self, buf: &mut SqliteArgumentsBuffer) -> Result<IsNull, BoxDynError> {
        Encode::<Sqlite>::encode(self.to_string(), buf)
    }
}

impl<'r> Decode<'r, Sqlite> for GoTime {
    fn decode(value: SqliteValueRef<'r>) -> Result<Self, BoxDynError> {
        let s = <&str as Decode<Sqlite>>::decode(value)?;
        Self::parse(s).ok_or_else(|| format!("invalid time {s:?}").into())
    }
}
