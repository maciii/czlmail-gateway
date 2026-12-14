//! RFC 5322 addresses and dates as the gateway reads them from header fields:
//! addresses follow RFC 5322 / RFC 6532 without obsolete forms and with RFC
//! 2047 words in display names; dates accept the RFC 5322 forms with an
//! optional day of week, one- or two-digit days, two- or four-digit years,
//! optional seconds and a numeric or named zone.

use chrono::NaiveDate;

use super::gomime::{WordError, b_encode, decode_word, q_encode, to_valid_utf8};

/// One parsed address. The display name keeps the bytes decoded words
/// produced; invalid UTF-8 is replaced by the caller.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Address {
    pub(super) name: Vec<u8>,
    pub(super) address: String,
}

/// Why an address list did not parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AddrError;

type Result<T> = std::result::Result<T, AddrError>;

/// Parses a comma-separated address list (groups are flattened).
pub(super) fn parse_list(s: &str) -> Result<Vec<Address>> {
    Parser { s }.parse_address_list()
}

/// Parses exactly one address.
pub(super) fn parse_single(s: &str) -> Result<Address> {
    Parser { s }.parse_single_address()
}

fn is_vchar(r: char) -> bool {
    ('!'..='~').contains(&r) || is_multibyte(r)
}

fn is_multibyte(r: char) -> bool {
    u32::from(r) >= 0x80
}

fn is_wsp(r: char) -> bool {
    r == ' ' || r == '\t'
}

fn is_atext(r: char, dot: bool) -> bool {
    match r {
        '.' => dot,
        '(' | ')' | '<' | '>' | '[' | ']' | ':' | ';' | '@' | '\\' | ',' | '"' => false,
        _ => is_vchar(r),
    }
}

fn is_qtext(r: char) -> bool {
    if r == '\\' || r == '"' {
        return false;
    }
    is_vchar(r)
}

fn is_dtext(r: char) -> bool {
    if r == '[' || r == ']' || r == '\\' {
        return false;
    }
    is_vchar(r)
}

fn quote_string(s: &str) -> String {
    let mut b = String::with_capacity(s.len() + 2);
    b.push('"');
    for r in s.chars() {
        if is_qtext(r) || is_wsp(r) {
            b.push(r);
        } else if is_vchar(r) {
            b.push('\\');
            b.push(r);
        }
    }
    b.push('"');
    b
}

/// Formats an address for a header field: the display name quoted or RFC
/// 2047 encoded, the address in angle brackets.
pub(super) fn format_address(name: &str, address: &str) -> String {
    let (local, domain) = match address.rfind('@') {
        Some(at) => (&address[..at], &address[at + 1..]),
        None => (address, ""),
    };
    let mut quote_local = false;
    let lb = local.as_bytes();
    for (i, r) in local.char_indices() {
        if is_atext(r, false) {
            continue;
        }
        if r == '.' && i > 0 && lb[i - 1] != b'.' && i < lb.len() - 1 {
            continue;
        }
        quote_local = true;
        break;
    }
    let local = if quote_local {
        quote_string(local)
    } else {
        local.to_string()
    };
    let s = format!("<{local}@{domain}>");
    if name.is_empty() {
        return s;
    }
    let all_printable = name
        .chars()
        .all(|r| (is_vchar(r) || is_wsp(r)) && !is_multibyte(r));
    if all_printable {
        return format!("{} {s}", quote_string(name));
    }
    if name.contains([
        '"', '#', '$', '%', '&', '\'', '(', ')', ',', '.', ':', ';', '<', '>', '@', '[', ']', '^',
        '`', '{', '|', '}', '~',
    ]) {
        return format!("{} {s}", b_encode(name));
    }
    format!("{} {s}", q_encode(name))
}

struct Parser<'a> {
    s: &'a str,
}

impl<'a> Parser<'a> {
    fn parse_address_list(&mut self) -> Result<Vec<Address>> {
        let mut list = Vec::new();
        loop {
            self.skip_space();
            if self.consume(b',') {
                continue;
            }
            list.extend(self.parse_address(true)?);
            if !self.skip_cfws() {
                return Err(AddrError);
            }
            if self.empty() {
                break;
            }
            if self.peek() != b',' {
                return Err(AddrError);
            }
            while self.consume(b',') {
                self.skip_space();
            }
            if self.empty() {
                break;
            }
        }
        Ok(list)
    }

    fn parse_single_address(&mut self) -> Result<Address> {
        let mut addrs = self.parse_address(true)?;
        if !self.skip_cfws() || !self.empty() || addrs.len() != 1 {
            return Err(AddrError);
        }
        Ok(addrs.remove(0))
    }

    fn parse_address(&mut self, handle_group: bool) -> Result<Vec<Address>> {
        self.skip_space();
        if self.empty() {
            return Err(AddrError);
        }
        if let Ok(spec) = self.consume_addr_spec() {
            let mut name = Vec::new();
            self.skip_space();
            if !self.empty() && self.peek() == b'(' {
                name = self.consume_display_name_comment()?;
            }
            return Ok(vec![Address {
                name,
                address: spec,
            }]);
        }
        let mut name = Vec::new();
        if self.peek() != b'<' {
            name = self.consume_phrase()?;
        }
        self.skip_space();
        if handle_group && self.consume(b':') {
            return self.consume_group_list();
        }
        if !self.consume(b'<') {
            return Err(AddrError);
        }
        let spec = self.consume_addr_spec()?;
        if !self.consume(b'>') {
            return Err(AddrError);
        }
        Ok(vec![Address {
            name,
            address: spec,
        }])
    }

    fn consume_group_list(&mut self) -> Result<Vec<Address>> {
        let mut group = Vec::new();
        self.skip_space();
        if self.consume(b';') {
            if !self.skip_cfws() {
                return Err(AddrError);
            }
            return Ok(group);
        }
        loop {
            self.skip_space();
            group.extend(self.parse_address(false)?);
            if !self.skip_cfws() {
                return Err(AddrError);
            }
            if self.consume(b';') {
                if !self.skip_cfws() {
                    return Err(AddrError);
                }
                break;
            }
            if !self.consume(b',') {
                return Err(AddrError);
            }
        }
        Ok(group)
    }

    /// An addr-spec; on failure nothing is consumed.
    fn consume_addr_spec(&mut self) -> Result<String> {
        let orig = self.s;
        let res = self.addr_spec();
        if res.is_err() {
            self.s = orig;
        }
        res
    }

    fn addr_spec(&mut self) -> Result<String> {
        self.skip_space();
        if self.empty() {
            return Err(AddrError);
        }
        let local = if self.peek() == b'"' {
            let q = self.consume_quoted_string()?;
            if q.is_empty() {
                return Err(AddrError);
            }
            q
        } else {
            self.consume_atom(true, false)?.to_string()
        };
        if !self.consume(b'@') {
            return Err(AddrError);
        }
        self.skip_space();
        if self.empty() {
            return Err(AddrError);
        }
        let domain = if self.peek() == b'[' {
            self.consume_domain_literal()?
        } else {
            self.consume_atom(true, false)?.to_string()
        };
        Ok(format!("{local}@{domain}"))
    }

    fn consume_phrase(&mut self) -> Result<Vec<u8>> {
        let mut words: Vec<Vec<u8>> = Vec::new();
        let mut sb: Vec<u8> = Vec::new();
        let mut failed = false;
        loop {
            if !words.is_empty() && !self.skip_cfws() {
                return Err(AddrError);
            }
            self.skip_space();
            if self.empty() {
                break;
            }
            let (word, is_encoded) = if self.peek() == b'"' {
                match self.consume_quoted_string() {
                    Ok(w) => (w.into_bytes(), false),
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            } else {
                let atom = match self.consume_atom(true, true) {
                    Ok(a) => a,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                };
                match decode_rfc2047_word(atom) {
                    Ok(w) => w,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            };
            if is_encoded {
                sb.extend_from_slice(&word);
            } else if !sb.is_empty() {
                words.push(std::mem::take(&mut sb));
                words.push(word);
            } else {
                words.push(word);
            }
        }
        if !sb.is_empty() {
            words.push(sb);
        }
        if failed && words.is_empty() {
            return Err(AddrError);
        }
        Ok(words.join(&b' '))
    }

    fn consume_quoted_string(&mut self) -> Result<String> {
        let mut out = String::new();
        let mut escaped = false;
        let mut chars = self.s.char_indices().skip(1);
        loop {
            let Some((i, r)) = chars.next() else {
                return Err(AddrError);
            };
            if escaped {
                if !is_vchar(r) && !is_wsp(r) {
                    return Err(AddrError);
                }
                out.push(r);
                escaped = false;
            } else if is_qtext(r) || is_wsp(r) {
                out.push(r);
            } else if r == '"' {
                self.s = &self.s[i + 1..];
                return Ok(out);
            } else if r == '\\' {
                escaped = true;
            } else {
                return Err(AddrError);
            }
        }
    }

    fn consume_atom(&mut self, dot: bool, permissive: bool) -> Result<&'a str> {
        let end = self
            .s
            .char_indices()
            .find(|&(_, r)| !is_atext(r, dot))
            .map_or(self.s.len(), |(i, _)| i);
        if end == 0 {
            return Err(AddrError);
        }
        let atom = &self.s[..end];
        self.s = &self.s[end..];
        if !permissive && (atom.starts_with('.') || atom.contains("..") || atom.ends_with('.')) {
            return Err(AddrError);
        }
        Ok(atom)
    }

    fn consume_domain_literal(&mut self) -> Result<String> {
        if !self.consume(b'[') {
            return Err(AddrError);
        }
        let start = self.s;
        let mut len = 0;
        loop {
            if self.empty() {
                return Err(AddrError);
            }
            if self.peek() == b']' {
                break;
            }
            let Some(r) = self.s.chars().next() else {
                return Err(AddrError);
            };
            if !is_dtext(r) {
                return Err(AddrError);
            }
            len += r.len_utf8();
            self.s = &self.s[r.len_utf8()..];
        }
        let dtext = &start[..len];
        if !self.consume(b']') {
            return Err(AddrError);
        }
        if let Some(v6) = dtext.strip_prefix("IPv6:") {
            if v6.parse::<std::net::Ipv6Addr>().is_err() && !is_ipv4_text(v6) {
                return Err(AddrError);
            }
        } else if !is_ipv4_text(dtext) && !is_v4_mapped(dtext) {
            return Err(AddrError);
        }
        Ok(format!("[{dtext}]"))
    }

    fn consume_display_name_comment(&mut self) -> Result<Vec<u8>> {
        if !self.consume(b'(') {
            return Err(AddrError);
        }
        let Some(comment) = self.consume_comment() else {
            return Err(AddrError);
        };
        let mut out: Vec<Vec<u8>> = Vec::new();
        for word in comment
            .split(|&b| b == b' ' || b == b'\t')
            .filter(|w| !w.is_empty())
        {
            let w = std::str::from_utf8(word).map_err(|_| AddrError)?;
            let (decoded, _) = decode_rfc2047_word(w)?;
            out.push(decoded);
        }
        Ok(out.join(&b' '))
    }

    fn consume(&mut self, c: u8) -> bool {
        if self.empty() || self.peek() != c {
            return false;
        }
        self.s = &self.s[1..];
        true
    }

    fn skip_space(&mut self) {
        self.s = self.s.trim_start_matches([' ', '\t']);
    }

    fn peek(&self) -> u8 {
        self.s.as_bytes()[0]
    }

    fn empty(&self) -> bool {
        self.s.is_empty()
    }

    fn skip_cfws(&mut self) -> bool {
        self.skip_space();
        while self.consume(b'(') {
            if self.consume_comment().is_none() {
                return false;
            }
            self.skip_space();
        }
        true
    }

    /// The text of a comment whose "(" was consumed; None when unclosed.
    fn consume_comment(&mut self) -> Option<Vec<u8>> {
        let mut depth = 1;
        let mut comment = Vec::new();
        let b = self.s.as_bytes();
        let mut i = 0;
        while i < b.len() && depth != 0 {
            if b[i] == b'\\' && b.len() - i > 1 {
                i += 1;
            } else if b[i] == b'(' {
                depth += 1;
            } else if b[i] == b')' {
                depth -= 1;
            }
            if depth > 0 {
                comment.push(b[i]);
            }
            i += 1;
        }
        // A backslash may have skipped into the middle of a character; the
        // rest of the input then starts at the next boundary.
        while i < b.len() && !self.s.is_char_boundary(i) {
            i += 1;
        }
        self.s = &self.s[i..];
        (depth == 0).then_some(comment)
    }
}

fn is_ipv4_text(s: &str) -> bool {
    s.parse::<std::net::Ipv4Addr>().is_ok()
}

fn is_v4_mapped(s: &str) -> bool {
    s.parse::<std::net::Ipv6Addr>()
        .ok()
        .and_then(|a| a.to_ipv4_mapped())
        .is_some()
}

/// Decodes an atom that may be an encoded word: (text, is_encoded). An
/// unknown charset fails the phrase; any other malformed word is plain text.
fn decode_rfc2047_word(s: &str) -> Result<(Vec<u8>, bool)> {
    match decode_word(s.as_bytes()) {
        Ok(w) => Ok((w, true)),
        Err(WordError::Charset) => Err(AddrError),
        Err(WordError::Invalid) => Ok((s.as_bytes().to_vec(), false)),
    }
}

/// The display name as text.
pub(super) fn name_text(name: &[u8]) -> String {
    to_valid_utf8(name)
}

// --- dates ---

/// A parsed Date: the wall clock as written and its UTC offset in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Date {
    pub(super) wall: chrono::NaiveDateTime,
    pub(super) offset: i32,
}

impl Date {
    /// RFC 3339 without fractional seconds ("Z" for UTC).
    pub(super) fn rfc3339(&self) -> String {
        let mut s = self.wall.format("%Y-%m-%dT%H:%M:%S").to_string();
        if self.offset == 0 {
            s.push('Z');
        } else {
            let m = self.offset / 60;
            let (sign, m) = if m < 0 { ('-', -m) } else { ('+', m) };
            s.push_str(&format!("{sign}{:02}:{:02}", m / 60, m % 60));
        }
        s
    }
}

#[derive(Clone, Copy)]
enum Tok {
    Lit(&'static str),
    WeekDay,
    Day { fixed: bool },
    Month,
    Year { long: bool },
    Hour,
    Minute,
    Second,
    NumTz,
    NamedTz,
}

fn layouts() -> Vec<Vec<Tok>> {
    let mut out = Vec::with_capacity(48);
    for dow in [false, true] {
        for day_fixed in [false, true] {
            for long_year in [true, false] {
                for seconds in [true, false] {
                    for zone in 0..3 {
                        let mut l = Vec::new();
                        if dow {
                            l.push(Tok::WeekDay);
                            l.push(Tok::Lit(", "));
                        }
                        l.push(Tok::Day { fixed: day_fixed });
                        l.push(Tok::Lit(" "));
                        l.push(Tok::Month);
                        l.push(Tok::Lit(" "));
                        l.push(Tok::Year { long: long_year });
                        l.push(Tok::Lit(" "));
                        l.push(Tok::Hour);
                        l.push(Tok::Lit(":"));
                        l.push(Tok::Minute);
                        if seconds {
                            l.push(Tok::Lit(":"));
                            l.push(Tok::Second);
                        }
                        match zone {
                            0 => {
                                l.push(Tok::Lit(" "));
                                l.push(Tok::NumTz);
                            }
                            1 => {
                                l.push(Tok::Lit(" "));
                                l.push(Tok::NamedTz);
                            }
                            _ => l.push(Tok::Lit(" UT")),
                        }
                        out.push(l);
                    }
                }
            }
        }
    }
    out
}

/// Parses an RFC 5322 date; None when no accepted form matches.
pub(super) fn parse_date(date: &str) -> Option<Date> {
    let date = date.replace("\r\n", "");
    if date.contains('\r') {
        return None;
    }
    let mut p = Parser { s: &date };
    p.skip_space();
    let mut value: &str = &date;
    if let Some(ind) = p.s.find(['+', '-'])
        && p.s.len() >= ind + 5
    {
        value = &p.s[..ind + 5];
        p.s = &p.s[ind + 5..];
    } else {
        let mut ind = p.s.find('T');
        if ind == Some(0) {
            ind = p.s[1..].find('T').map(|i| i + 1);
        }
        if let Some(ind) = ind
            && p.s.len() >= ind + 5
        {
            value = &p.s[..ind + 1];
            p.s = &p.s[ind + 1..];
        }
    }
    if !p.skip_cfws() {
        return None;
    }
    layouts().iter().find_map(|l| parse_layout(l, value))
}

const SHORT_DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const SHORT_MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn lookup<'v>(tab: &[&str], val: &'v str) -> Option<(usize, &'v str)> {
    tab.iter().enumerate().find_map(|(i, v)| {
        let head = val.get(..v.len())?;
        head.eq_ignore_ascii_case(v).then(|| (i, &val[v.len()..]))
    })
}

fn is_digit(s: &str, i: usize) -> bool {
    s.as_bytes().get(i).is_some_and(u8::is_ascii_digit)
}

fn getnum(s: &str, fixed: bool) -> Option<(i64, &str)> {
    if !is_digit(s, 0) {
        return None;
    }
    let b = s.as_bytes();
    if !is_digit(s, 1) {
        if fixed {
            return None;
        }
        return Some((i64::from(b[0] - b'0'), &s[1..]));
    }
    Some((
        i64::from(b[0] - b'0') * 10 + i64::from(b[1] - b'0'),
        &s[2..],
    ))
}

/// An optionally signed decimal that must use the whole string ("" is 0).
fn atoi(s: &str) -> Option<i64> {
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut x: i64 = 0;
    for b in digits.bytes() {
        x = x.checked_mul(10)?.checked_add(i64::from(b - b'0'))?;
    }
    Some(if neg { -x } else { x })
}

fn cut_space(s: &str) -> &str {
    s.trim_start_matches(' ')
}

/// Skips the literal prefix; a blank matches any run of blanks.
fn skip<'v>(mut value: &'v str, mut prefix: &str) -> Option<&'v str> {
    while let Some(&p0) = prefix.as_bytes().first() {
        if p0 == b' ' {
            if value.as_bytes().first().is_some_and(|&c| c != b' ') {
                return None;
            }
            prefix = cut_space(prefix);
            value = cut_space(value);
            continue;
        }
        if value.as_bytes().first() != Some(&p0) {
            return None;
        }
        prefix = &prefix[1..];
        value = &value[1..];
    }
    Some(value)
}

/// The length of a zone abbreviation at the start of value.
fn parse_time_zone(value: &str) -> Option<usize> {
    let b = value.as_bytes();
    if b.len() < 3 {
        return None;
    }
    if b.len() >= 4 && (&b[..4] == b"ChST" || &b[..4] == b"MeST") {
        return Some(4);
    }
    if &b[..3] == b"GMT" {
        let rest = &value[3..];
        if rest.is_empty() {
            return Some(3);
        }
        return Some(3 + parse_signed_offset(rest));
    }
    if b[0] == b'+' || b[0] == b'-' {
        let n = parse_signed_offset(value);
        return (n > 0).then_some(n);
    }
    let n_upper = b
        .iter()
        .take(6)
        .take_while(|c| c.is_ascii_uppercase())
        .count();
    match n_upper {
        3 => Some(3),
        4 if b[3] == b'T' || &b[..4] == b"WITA" => Some(4),
        5 if b[4] == b'T' => Some(5),
        _ => None,
    }
}

fn parse_signed_offset(value: &str) -> usize {
    let b = value.as_bytes();
    if b.is_empty() || (b[0] != b'-' && b[0] != b'+') {
        return 0;
    }
    let digits = b[1..].iter().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return 0;
    }
    match atoi(&value[1..1 + digits]) {
        Some(x) if x <= 23 => 1 + digits,
        _ => 0,
    }
}

fn days_in(month: u32, year: i32) -> u32 {
    match month {
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn parse_layout(layout: &[Tok], value: &str) -> Option<Date> {
    let mut v = value;
    let (mut year, mut month, mut day) = (0i64, 1i64, 1i64);
    let (mut hour, mut min, mut sec) = (0i64, 0i64, 0i64);
    let mut zone_offset: Option<i64> = None;
    let mut zone_name: Option<&str> = None;
    let mut utc = false;
    for tok in layout {
        match *tok {
            Tok::Lit(p) => v = skip(v, p)?,
            Tok::WeekDay => v = lookup(&SHORT_DAYS, v)?.1,
            Tok::Day { fixed } => (day, v) = getnum(v, fixed)?,
            Tok::Month => {
                let (m, rest) = lookup(&SHORT_MONTHS, v)?;
                month = m as i64 + 1;
                v = rest;
            }
            Tok::Year { long: true } => {
                if v.len() < 4 || !is_digit(v, 0) {
                    return None;
                }
                year = atoi(v.get(..4)?)?;
                v = &v[4..];
            }
            Tok::Year { long: false } => {
                let p = v.get(..2)?;
                let y = atoi(p)?;
                year = if y >= 69 { y + 1900 } else { y + 2000 };
                v = &v[2..];
            }
            Tok::Hour => {
                (hour, v) = getnum(v, false)?;
                if !(0..24).contains(&hour) {
                    return None;
                }
            }
            Tok::Minute => {
                (min, v) = getnum(v, true)?;
                if !(0..60).contains(&min) {
                    return None;
                }
            }
            Tok::Second => {
                (sec, v) = getnum(v, true)?;
                if !(0..60).contains(&sec) {
                    return None;
                }
                // A fraction the layout does not name is accepted.
                let b = v.as_bytes();
                if b.len() >= 2 && (b[0] == b'.' || b[0] == b',') && b[1].is_ascii_digit() {
                    let n = 1 + b[1..].iter().take_while(|c| c.is_ascii_digit()).count();
                    v = &v[n..];
                }
            }
            Tok::NumTz => {
                let b = v.as_bytes();
                if b.len() < 5 {
                    return None;
                }
                let (hr, _) = getnum(v.get(1..3)?, true)?;
                let (mm, _) = getnum(v.get(3..5)?, true)?;
                if hr > 24 || mm > 60 {
                    return None;
                }
                let mut off = (hr * 60 + mm) * 60;
                match b[0] {
                    b'+' => {}
                    b'-' => off = -off,
                    _ => return None,
                }
                zone_offset = Some(off);
                v = v.get(5..)?;
            }
            Tok::NamedTz => {
                if v.starts_with("UTC") {
                    utc = true;
                    v = &v[3..];
                } else {
                    let n = parse_time_zone(v)?;
                    zone_name = Some(&v[..n]);
                    v = &v[n..];
                }
            }
        }
    }
    if !v.is_empty() {
        return None;
    }
    let (y32, m32) = (i32::try_from(year).ok()?, u32::try_from(month).ok()?);
    if day < 1 || day > i64::from(days_in(m32, y32)) {
        return None;
    }
    let wall = NaiveDate::from_ymd_opt(y32, m32, u32::try_from(day).ok()?)?.and_hms_opt(
        u32::try_from(hour).ok()?,
        u32::try_from(min).ok()?,
        u32::try_from(sec).ok()?,
    )?;
    if utc {
        return Some(Date { wall, offset: 0 });
    }
    if let Some(off) = zone_offset {
        return Some(Date {
            wall,
            offset: i32::try_from(off).ok()?,
        });
    }
    if let Some(name) = zone_name {
        // Named zones are not looked up (the server runs in UTC): only
        // GMT+h carries an offset, and the time is read as UTC and shown in it.
        let mut offset = 0;
        if name.len() > 3 && name.starts_with("GMT") {
            offset = atoi(&name[3..]).unwrap_or(0) * 3600;
        }
        let shifted = wall + chrono::Duration::seconds(offset);
        return Some(Date {
            wall: shifted,
            offset: i32::try_from(offset).ok()?,
        });
    }
    Some(Date { wall, offset: 0 })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn addresses() {
        let l = parse_list("Alice <alice@example.test>, bob@example.test (Bob B), =?utf-8?q?Caf=C3=A9?= <c@example.test>").unwrap();
        assert_eq!(l.len(), 3);
        assert_eq!(l[0].name, b"Alice");
        assert_eq!(l[1].name, b"Bob B");
        assert_eq!(name_text(&l[2].name), "Café");
        assert!(parse_list("a@b, <broken").is_err());
        let g = parse_list("Team: a@example.test, b@example.test;").unwrap();
        assert_eq!(g.len(), 2);
        assert_eq!(
            format_address("Me", "me@example.test"),
            "\"Me\" <me@example.test>"
        );
        assert_eq!(format_address("", "me@example.test"), "<me@example.test>");
        assert_eq!(
            format_address("Café", "c@example.test"),
            "=?utf-8?q?Caf=C3=A9?= <c@example.test>"
        );
    }

    #[test]
    fn dates() {
        let d = parse_date("Mon, 2 Jan 2006 15:04:05 -0700 (MST)").unwrap();
        assert_eq!(d.rfc3339(), "2006-01-02T15:04:05-07:00");
        assert_eq!(
            parse_date("2 Jan 06 15:04 GMT").unwrap().rfc3339(),
            "2006-01-02T15:04:00Z"
        );
        assert_eq!(
            parse_date("Tue, 02 Jan 2024 10:00:00 UT")
                .unwrap()
                .rfc3339(),
            "2024-01-02T10:00:00Z"
        );
        assert!(parse_date("yesterday").is_none());
    }
}
