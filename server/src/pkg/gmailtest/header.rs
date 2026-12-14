//! The little of RFC 5322 the fake needs: a message's header fields (folded
//! lines joined) and address lists, read the way Go's net/mail reads them.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

/// The header fields of a message, in order.
pub(super) struct Header(Vec<(String, String)>);

impl Header {
    /// The first value of `key` (case-insensitive), "" if absent.
    pub(super) fn get(&self, key: &str) -> &str {
        self.0
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map_or("", |(_, v)| v.as_str())
    }

    /// The parsed addresses of `key` as (display name, address); None when the
    /// field is absent or malformed.
    pub(super) fn address_list(&self, key: &str) -> Option<Vec<(String, String)>> {
        let v = self.get(key);
        if v.is_empty() {
            return None;
        }
        parse_address_list(v)
    }
}

/// Reads the header of a raw message; None when it is malformed.
pub(super) fn read_header(raw: &[u8]) -> Option<Header> {
    let text = String::from_utf8_lossy(raw);
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            // A continuation before the first field is malformed.
            let (_, v) = fields.last_mut()?;
            let more = line.trim_matches([' ', '\t']);
            if !more.is_empty() {
                if !v.is_empty() {
                    v.push(' ');
                }
                v.push_str(more);
            }
            continue;
        }
        let (k, v) = line.split_once(':')?;
        if k.is_empty() || !k.bytes().all(valid_field_byte) {
            return None;
        }
        fields.push((
            k.to_owned(),
            v.trim_start_matches([' ', '\t'])
                .trim_end_matches([' ', '\t'])
                .to_owned(),
        ));
    }
    Some(Header(fields))
}

fn valid_field_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

struct AddrParser<'a> {
    s: &'a [u8],
    pos: usize,
}

fn parse_address_list(s: &str) -> Option<Vec<(String, String)>> {
    let mut p = AddrParser {
        s: s.as_bytes(),
        pos: 0,
    };
    let mut out = Vec::new();
    loop {
        p.skip_cfws()?;
        if p.consume(b',') {
            continue;
        }
        out.extend(p.parse_address(true)?);
        p.skip_cfws()?;
        if p.empty() {
            break;
        }
        if !p.consume(b',') {
            return None;
        }
    }
    (!out.is_empty()).then_some(out)
}

fn is_atext(c: u8, dot: bool) -> bool {
    c >= 0x80
        || c.is_ascii_alphanumeric()
        || b"!#$%&'*+-/=?^_`{|}~".contains(&c)
        || dot && c == b'.'
}

impl AddrParser<'_> {
    fn empty(&self) -> bool {
        self.pos >= self.s.len()
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn consume(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    /// Skips folding white space and comments; None on an unclosed comment.
    fn skip_cfws(&mut self) -> Option<()> {
        self.skip_space();
        while self.peek() == Some(b'(') {
            self.consume_comment()?;
            self.skip_space();
        }
        Some(())
    }

    fn consume_comment(&mut self) -> Option<String> {
        self.pos += 1; // (
        let mut depth = 1;
        let mut out = Vec::new();
        loop {
            let c = self.peek()?;
            self.pos += 1;
            match c {
                b'\\' => {
                    out.push(self.peek()?);
                    self.pos += 1;
                }
                b'(' => {
                    depth += 1;
                    out.push(c);
                }
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(String::from_utf8_lossy(&out).into_owned());
                    }
                    out.push(c);
                }
                _ => out.push(c),
            }
        }
    }

    fn parse_address(&mut self, handle_group: bool) -> Option<Vec<(String, String)>> {
        self.skip_space();
        let start = self.pos;
        if let Some(spec) = self.consume_addr_spec() {
            let mut name = String::new();
            self.skip_space();
            if self.peek() == Some(b'(') {
                name = self.consume_comment()?.trim().to_owned();
            }
            return Some(vec![(name, spec)]);
        }
        self.pos = start;

        let mut name = String::new();
        if self.peek() != Some(b'<') {
            name = self.consume_phrase()?;
        }
        self.skip_cfws()?;
        if handle_group && self.consume(b':') {
            return self.consume_group_list();
        }
        if !self.consume(b'<') {
            return None;
        }
        let spec = self.consume_addr_spec()?;
        if !self.consume(b'>') {
            return None;
        }
        Some(vec![(name, spec)])
    }

    fn consume_group_list(&mut self) -> Option<Vec<(String, String)>> {
        let mut out = Vec::new();
        self.skip_space();
        if self.consume(b';') {
            self.skip_cfws()?;
            return Some(out);
        }
        loop {
            self.skip_space();
            out.extend(self.parse_address(false)?);
            self.skip_cfws()?;
            if self.consume(b';') {
                self.skip_cfws()?;
                return Some(out);
            }
            if !self.consume(b',') {
                return None;
            }
        }
    }

    fn consume_addr_spec(&mut self) -> Option<String> {
        let start = self.pos;
        let res = self.addr_spec_inner();
        if res.is_none() {
            self.pos = start;
        }
        res
    }

    fn addr_spec_inner(&mut self) -> Option<String> {
        self.skip_space();
        let local = if self.peek() == Some(b'"') {
            self.consume_quoted_string()?
        } else {
            self.consume_atom(true)?
        };
        if !self.consume(b'@') {
            return None;
        }
        self.skip_cfws()?;
        let domain = if self.peek() == Some(b'[') {
            let start = self.pos;
            while self.peek()? != b']' {
                self.pos += 1;
            }
            self.pos += 1;
            String::from_utf8_lossy(self.s.get(start..self.pos)?).into_owned()
        } else {
            self.consume_atom(true)?
        };
        Some(format!("{local}@{domain}"))
    }

    fn consume_atom(&mut self, dot: bool) -> Option<String> {
        let start = self.pos;
        while self.peek().is_some_and(|c| is_atext(c, dot)) {
            self.pos += 1;
        }
        let atom = self.s.get(start..self.pos)?;
        if atom.is_empty() {
            return None;
        }
        Some(String::from_utf8_lossy(atom).into_owned())
    }

    fn consume_quoted_string(&mut self) -> Option<String> {
        self.pos += 1; // "
        let mut out = Vec::new();
        loop {
            let c = self.peek()?;
            self.pos += 1;
            match c {
                b'"' => return Some(String::from_utf8_lossy(&out).into_owned()),
                b'\\' => {
                    out.push(self.peek()?);
                    self.pos += 1;
                }
                _ => out.push(c),
            }
        }
    }

    /// A display name: atoms and quoted strings joined by spaces, encoded
    /// words decoded (adjacent ones without a space).
    fn consume_phrase(&mut self) -> Option<String> {
        let mut words: Vec<String> = Vec::new();
        let mut prev_encoded = false;
        loop {
            if self.skip_cfws().is_none() {
                break;
            }
            let (word, encoded) = match self.peek() {
                Some(b'"') => (self.consume_quoted_string()?, false),
                Some(c) if is_atext(c, true) => {
                    let w = self.consume_atom(true)?;
                    match decode_word(&w) {
                        Decoded::Ok(d) => (d, true),
                        Decoded::NotEncoded => (w, false),
                        Decoded::BadCharset => return None,
                    }
                }
                _ => break,
            };
            match words.last_mut() {
                Some(last) if prev_encoded && encoded => last.push_str(&word),
                _ => words.push(word),
            }
            prev_encoded = encoded;
        }
        if words.is_empty() {
            return None;
        }
        Some(words.join(" "))
    }
}

enum Decoded {
    Ok(String),
    NotEncoded,
    BadCharset,
}

/// Decodes one RFC 2047 encoded word in the charsets Go knows natively.
fn decode_word(w: &str) -> Decoded {
    let Some(inner) = w.strip_prefix("=?").and_then(|w| w.strip_suffix("?=")) else {
        return Decoded::NotEncoded;
    };
    let mut parts = inner.splitn(3, '?');
    let (Some(charset), Some(enc), Some(text)) = (parts.next(), parts.next(), parts.next()) else {
        return Decoded::NotEncoded;
    };
    let bytes = match enc {
        "B" | "b" => match STANDARD.decode(text) {
            Ok(b) => b,
            Err(_) => return Decoded::NotEncoded,
        },
        "Q" | "q" => match decode_q(text) {
            Some(b) => b,
            None => return Decoded::NotEncoded,
        },
        _ => return Decoded::NotEncoded,
    };
    let charset = charset.to_ascii_lowercase();
    match charset.as_str() {
        "utf-8" | "us-ascii" => Decoded::Ok(String::from_utf8_lossy(&bytes).into_owned()),
        "iso-8859-1" => Decoded::Ok(bytes.iter().map(|&b| char::from(b)).collect()),
        _ => Decoded::BadCharset,
    }
}

fn decode_q(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        match c {
            b'_' => out.push(b' '),
            b'=' => {
                let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            _ => out.push(c),
        }
        i += 1;
    }
    Some(out)
}
