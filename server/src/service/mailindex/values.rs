use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, NaiveDate, NaiveDateTime, Timelike, Utc};
use serde::{Deserialize, Serialize};

/// Keywords is a JMAP keyword set; keys are lower-case.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Keywords(pub HashMap<String, bool>);

impl Keywords {
    /// Reports whether the keyword is set.
    pub fn has(&self, kw: &str) -> bool {
        self.0.get(kw).copied().unwrap_or(false)
    }

    /// Sets a keyword.
    pub fn set(&mut self, kw: impl Into<String>) {
        self.0.insert(kw.into(), true);
    }

    /// Encodes the set with sorted keys (stable, so equal sets compare equal).
    pub fn json(&self) -> String {
        let set: BTreeMap<&str, bool> = self
            .0
            .iter()
            .filter(|(_, on)| **on)
            .map(|(k, _)| (k.as_str(), true))
            .collect();
        encode_json(&set)
    }
}

/// Decodes the stored JSON.
pub fn parse_keywords(s: &str) -> Keywords {
    Keywords(serde_json::from_str(s).unwrap_or_default())
}

fn system_flag(lf: &str) -> Option<&'static str> {
    match lf {
        "\\seen" => Some("$seen"),
        "\\flagged" => Some("$flagged"),
        "\\answered" => Some("$answered"),
        "\\draft" => Some("$draft"),
        _ => None,
    }
}

/// Keywords servers set on their own (Dovecot's attachment detection) would show
/// up as spurious keyword changes; they are not exposed.
fn server_keyword(lf: &str) -> bool {
    matches!(lf, "$hasattachment" | "$hasnoattachment")
}

/// Maps IMAP flags to JMAP keywords (RFC 8621 §4.1.1): the four system flags
/// become $seen, $flagged, $answered, $draft; \Deleted and \Recent are dropped;
/// other keywords are lower-cased.
pub fn flags_to_keywords<S: AsRef<str>>(flags: &[S]) -> Keywords {
    let mut k = Keywords::default();
    for f in flags {
        let lf = f.as_ref().to_lowercase();
        if let Some(kw) = system_flag(&lf) {
            k.set(kw);
            continue;
        }
        if lf.starts_with('\\') || server_keyword(&lf) {
            continue;
        }
        k.set(lf);
    }
    k
}

/// Maps one JMAP keyword to its IMAP flag.
pub fn keyword_to_flag(kw: &str) -> String {
    match kw.to_lowercase().as_str() {
        "$seen" => "\\Seen".to_owned(),
        "$flagged" => "\\Flagged".to_owned(),
        "$answered" => "\\Answered".to_owned(),
        "$draft" => "\\Draft".to_owned(),
        _ => kw.to_owned(),
    }
}

/// Address is one address of an email header, as JSON in the index.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Address {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub email: String,
}

/// Marshals v for a JSON column; nil (None) becomes "[]". The text is the
/// same as Go's encoding/json writes (HTML characters escaped), so columns
/// compare equal whichever binary wrote them.
pub fn encode_json<T: Serialize + ?Sized>(v: &T) -> String {
    match serde_json::to_string(v) {
        Ok(s) if s != "null" => go_escape(&s),
        _ => "[]".to_owned(),
    }
}

/// Go's encoding/json escapes <, >, & and the JS line separators inside
/// strings; serde_json does not. Outside strings none of them can occur.
fn go_escape(s: &str) -> String {
    if !s.contains(['<', '>', '&', '\u{2028}', '\u{2029}']) {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(c),
        }
    }
    out
}

/// Reads an address column.
pub fn decode_addresses(s: &str) -> Vec<Address> {
    serde_json::from_str::<Option<Vec<Address>>>(s)
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Reads a JSON string-list column (in_reply_to, refs).
pub fn decode_strings(s: &str) -> Vec<String> {
    serde_json::from_str::<Option<Vec<String>>>(s)
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// The zero time.Time of Go (0001-01-01 UTC): what an unset time column holds.
pub fn zero_time() -> DateTime<Utc> {
    NaiveDate::from_ymd_opt(1, 1, 1)
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|n| n.and_utc())
        .unwrap_or(DateTime::<Utc>::MIN_UTC)
}

/// Formats a time the way the Go SQLite driver stores it
/// ("2006-01-02 15:04:05.999999999-07:00"). Time columns are compared as text
/// (deleted_at, created_at, received_at), so every writer must use this form.
pub(crate) fn format_time(t: &DateTime<Utc>) -> String {
    let mut s = t.format("%Y-%m-%d %H:%M:%S").to_string();
    let nanos = t.nanosecond() % 1_000_000_000;
    if nanos != 0 {
        let frac = format!("{nanos:09}");
        s.push('.');
        s.push_str(frac.trim_end_matches('0'));
    }
    s.push_str("+00:00");
    s
}

/// Parses a stored time column (the Go driver's form, RFC 3339, or a bare
/// "YYYY-MM-DD HH:MM:SS" taken as UTC).
pub(crate) fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    if let Ok(t) = DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f%:z") {
        return Some(t.with_timezone(&Utc));
    }
    for f in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M",
    ] {
        if let Ok(n) = NaiveDateTime::parse_from_str(s, f) {
            return Some(n.and_utc());
        }
    }
    NaiveDate::parse_from_str(s, "%Y-%m-%d")
        .ok()
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|n| n.and_utc())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn time_round_trip() {
        let t = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        assert_eq!(format_time(&t), "2026-01-02 03:04:05+00:00");
        let t2 = t + chrono::Duration::nanoseconds(123_456_789);
        assert_eq!(format_time(&t2), "2026-01-02 03:04:05.123456789+00:00");
        let t3 = t + chrono::Duration::microseconds(473_850);
        assert_eq!(format_time(&t3), "2026-01-02 03:04:05.47385+00:00");
        for x in [t, t2, t3, zero_time()] {
            assert_eq!(parse_time(&format_time(&x)), Some(x));
        }
        assert_eq!(format_time(&zero_time()), "0001-01-01 00:00:00+00:00");
    }

    #[test]
    fn json_like_go() {
        let mut k = flags_to_keywords(&["\\Seen", "Work", "$HasAttachment", "\\Deleted"]);
        assert_eq!(k.json(), r#"{"$seen":true,"work":true}"#);
        k.0.insert("x".into(), false);
        assert_eq!(k.json(), r#"{"$seen":true,"work":true}"#);
        assert_eq!(encode_json(&None::<Vec<String>>), "[]");
        assert_eq!(encode_json(&vec!["<a&b>"]), r#"["\u003ca\u0026b\u003e"]"#);
        assert_eq!(
            encode_json(&vec![Address {
                name: "A".into(),
                email: "a@example.com".into()
            }]),
            r#"[{"name":"A","email":"a@example.com"}]"#
        );
        assert_eq!(keyword_to_flag("$Seen"), "\\Seen");
        assert_eq!(keyword_to_flag("Work"), "Work");
    }
}
