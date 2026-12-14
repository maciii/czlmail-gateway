use std::collections::HashMap;

use chrono::{DateTime, TimeZone};

use super::address;

/// The message header cannot be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("message headers cannot be parsed")]
pub(super) struct InvalidMessage;

/// The part of a draft's header the submission needs: addresses only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Header {
    pub from: Vec<String>,
    pub sender: Vec<String>,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    /// Without angle brackets.
    pub message_id: String,
    pub has_date: bool,
}

pub(super) fn parse_header(raw: &[u8]) -> Result<Header, InvalidMessage> {
    let mh = read_mime_header(raw)?;
    let values = |name: &str| mh.get(name).map(Vec::as_slice).unwrap_or_default();
    let first = |name: &str| values(name).first().map(String::as_str).unwrap_or_default();
    let list = |name: &str| -> Result<Vec<String>, InvalidMessage> {
        let mut out = Vec::new();
        for v in values(name) {
            if v.trim().is_empty() {
                continue;
            }
            out.extend(address::parse_list(v.as_bytes()).map_err(|_| InvalidMessage)?);
        }
        Ok(out)
    };
    Ok(Header {
        has_date: !first("date").is_empty(),
        from: list("from")?,
        sender: list("sender")?,
        to: list("to")?,
        cc: list("cc")?,
        bcc: list("bcc")?,
        message_id: first("message-id")
            .trim()
            .trim_matches(['<', '>'])
            .to_owned(),
    })
}

/// Reads the header block as Go's textproto.Reader.ReadMIMEHeader does: keys
/// (lower-cased here) must be tokens, continuation lines are joined with one
/// space, and a header without the ending blank line is accepted when it has
/// at least one field.
fn read_mime_header(raw: &[u8]) -> Result<HashMap<String, Vec<String>>, InvalidMessage> {
    let mut lines = Lines { rest: raw };
    let mut m: HashMap<String, Vec<String>> = HashMap::new();
    if matches!(raw.first(), Some(b' ' | b'\t')) {
        return Err(InvalidMessage);
    }
    loop {
        let Some(first) = lines.next() else {
            // EOF before the blank line.
            return if m.is_empty() {
                Err(InvalidMessage)
            } else {
                Ok(m)
            };
        };
        if first.is_empty() {
            return Ok(m);
        }
        if !first.contains(&b':') {
            return Err(InvalidMessage);
        }
        let mut kv = trim(first).to_vec();
        while let Some(n) = lines.skip_space() {
            if n == 0 {
                break;
            }
            kv.push(b' ');
            match lines.next() {
                Some(l) => kv.extend_from_slice(trim(l)),
                None => break,
            }
        }
        let Some(colon) = kv.iter().position(|b| *b == b':') else {
            return Err(InvalidMessage);
        };
        let (k, v) = (&kv[..colon], &kv[colon + 1..]);
        if k.is_empty() || !k.iter().all(|b| valid_field_byte(*b)) {
            return Err(InvalidMessage);
        }
        if !v.iter().all(|b| valid_value_byte(*b)) {
            return Err(InvalidMessage);
        }
        let v = trim_left(v);
        let key = String::from_utf8_lossy(k).to_ascii_lowercase();
        m.entry(key)
            .or_default()
            .push(String::from_utf8_lossy(v).into_owned());
    }
}

struct Lines<'a> {
    rest: &'a [u8],
}

impl<'a> Lines<'a> {
    /// The next line without its "\n" or "\r\n"; None at the end.
    fn next(&mut self) -> Option<&'a [u8]> {
        if self.rest.is_empty() {
            return None;
        }
        let (line, rest) = match self.rest.iter().position(|b| *b == b'\n') {
            Some(i) => (&self.rest[..i], &self.rest[i + 1..]),
            None => (self.rest, &self.rest[self.rest.len()..]),
        };
        self.rest = rest;
        Some(line.strip_suffix(b"\r").unwrap_or(line))
    }

    /// Skips spaces and tabs at the start of the next line and returns how
    /// many; None at the end.
    fn skip_space(&mut self) -> Option<usize> {
        if self.rest.is_empty() {
            return None;
        }
        let n = self
            .rest
            .iter()
            .take_while(|b| **b == b' ' || **b == b'\t')
            .count();
        self.rest = &self.rest[n..];
        Some(n)
    }
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn trim(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|b| !is_space(*b)).unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|b| !is_space(*b))
        .map_or(start, |i| i + 1);
    &s[start..end.max(start)]
}

fn trim_left(s: &[u8]) -> &[u8] {
    let start = s
        .iter()
        .position(|b| *b != b' ' && *b != b'\t')
        .unwrap_or(s.len());
    &s[start..]
}

/// A header field name is an RFC 7230 token.
fn valid_field_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// VCHAR, obs-text, SP or HTAB.
fn valid_value_byte(b: u8) -> bool {
    b >= 0x80 || (0x20..0x7f).contains(&b) || b == b'\t'
}

/// The offset of the blank line ending the header, and its length.
pub(super) fn header_end(raw: &[u8]) -> (usize, usize) {
    if let Some(i) = find(raw, b"\r\n\r\n") {
        return (i + 2, 2);
    }
    if let Some(i) = find(raw, b"\n\n") {
        return (i + 1, 1);
    }
    (raw.len(), 0)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The draft's Message-ID, or a new one in the sender's domain.
pub(super) fn message_id(h: &Header, from_domain: &str) -> String {
    if !h.message_id.is_empty() {
        return h.message_id.clone();
    }
    let mut b = [0u8; 16];
    // The OS generator does not fail on supported platforms; a zeroed buffer
    // still gives a well-formed id.
    let _ = getrandom::fill(&mut b);
    let domain = if from_domain.is_empty() {
        "gateway.invalid"
    } else {
        from_domain
    };
    format!("{}@{domain}", hex::encode(b))
}

/// The message with msg_id and a Date when the draft has none, and without
/// Bcc (with its folded lines) when strip_bcc is set.
pub(super) fn outgoing<Tz: TimeZone>(
    raw: &[u8],
    h: &Header,
    msg_id: &str,
    now: &DateTime<Tz>,
    strip_bcc: bool,
) -> Vec<u8>
where
    Tz::Offset: std::fmt::Display,
{
    let (end, _) = header_end(raw);
    let (mut head, body) = raw.split_at(end);
    let mut out = Vec::with_capacity(raw.len() + 128);
    if h.message_id.is_empty() {
        out.extend_from_slice(format!("Message-ID: <{msg_id}>\r\n").as_bytes());
    }
    if !h.has_date {
        // RFC 1123 with a numeric zone.
        out.extend_from_slice(
            format!("Date: {}\r\n", now.format("%a, %d %b %Y %H:%M:%S %z")).as_bytes(),
        );
    }
    let mut skipping = false;
    while !head.is_empty() {
        let n = head
            .iter()
            .position(|b| *b == b'\n')
            .map_or(head.len(), |i| i + 1);
        let (line, rest) = head.split_at(n);
        head = rest;
        if matches!(line.first(), Some(b' ' | b'\t')) {
            if !skipping {
                out.extend_from_slice(line);
            }
            continue;
        }
        let name = line.split(|b| *b == b':').next().unwrap_or_default();
        skipping = strip_bcc
            && String::from_utf8_lossy(name)
                .trim()
                .eq_ignore_ascii_case("bcc");
        if !skipping {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(body);
    out
}

pub(super) fn domain_of(addr: &str) -> String {
    addr.split_once('@')
        .map(|(_, d)| d.to_lowercase())
        .unwrap_or_default()
}
