//! MIME primitives with the exact leniency the gateway has always shown
//! clients: media type parameters (RFC 2045 / 2231), RFC 2047 encoded words,
//! quoted-printable and base64 bodies, and replacement of invalid UTF-8.
//! Decoded text must not change between releases (clients cache it), so these
//! are spelled out here instead of left to a general-purpose parser.

use std::collections::BTreeMap;

const UPPERHEX: &[u8; 16] = b"0123456789ABCDEF";

/// Replaces each run of invalid UTF-8 bytes with one U+FFFD.
pub(super) fn to_valid_utf8(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    let mut invalid = false;
    for chunk in b.utf8_chunks() {
        let valid = chunk.valid();
        if !valid.is_empty() {
            out.push_str(valid);
            invalid = false;
        }
        if !chunk.invalid().is_empty() && !invalid {
            out.push('\u{FFFD}');
            invalid = true;
        }
    }
    out
}

/// Decodes bytes in a WHATWG-labelled charset; None for an unknown label.
/// Invalid sequences become U+FFFD.
pub(super) fn charset_decode(label: &str, data: &[u8]) -> Option<String> {
    let enc = encoding_rs::Encoding::for_label(label.as_bytes())?;
    let (text, _) = enc.decode_without_bom_handling(data);
    Some(text.into_owned())
}

// --- base64 ---

fn b64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Reports a base64 alphabet byte.
pub(super) fn is_base64_alphabet(c: u8) -> bool {
    b64_value(c).is_some()
}

fn push_quantum(out: &mut Vec<u8>, q: &[u8; 4], n: usize) {
    let val = (u32::from(q[0]) << 18)
        | (u32::from(q[1]) << 12)
        | (u32::from(q[2]) << 6)
        | u32::from(q[3]);
    let b = [(val >> 16) as u8, (val >> 8) as u8, val as u8];
    match n {
        4 => out.extend_from_slice(&b),
        3 => out.extend_from_slice(&b[..2]),
        2 => out.push(b[0]),
        _ => {}
    }
}

/// Decodes unpadded base64 made only of alphabet bytes. ok is false when a
/// single character is left over (it cannot carry a byte).
pub(super) fn decode_base64_clean(clean: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(clean.len() / 4 * 3 + 2);
    let mut chunks = clean.chunks_exact(4);
    for c in &mut chunks {
        let mut q = [0u8; 4];
        for (d, s) in q.iter_mut().zip(c) {
            *d = b64_value(*s).unwrap_or(0);
        }
        push_quantum(&mut out, &q, 4);
    }
    let rest = chunks.remainder();
    match rest.len() {
        0 => (out, true),
        1 => (out, false),
        n => {
            let mut q = [0u8; 4];
            for (d, s) in q.iter_mut().zip(rest) {
                *d = b64_value(*s).unwrap_or(0);
            }
            push_quantum(&mut out, &q, n);
            (out, true)
        }
    }
}

/// Decodes padded base64 (line breaks allowed, nothing else), as encoded words
/// carry it. None when it is malformed.
pub(super) fn decode_base64_std(src: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(src.len() / 4 * 3);
    let mut si = 0;
    while si < src.len() {
        let mut q = [0u8; 4];
        let mut j = 0;
        let mut dlen = 4;
        let mut last = false;
        while j < 4 {
            if si == src.len() {
                if j == 0 {
                    return Some(out);
                }
                return None;
            }
            let c = src[si];
            si += 1;
            if let Some(v) = b64_value(c) {
                q[j] = v;
                j += 1;
                continue;
            }
            if c == b'\n' || c == b'\r' {
                continue;
            }
            if c != b'=' {
                return None;
            }
            match j {
                0 | 1 => return None,
                2 => {
                    while si < src.len() && (src[si] == b'\n' || src[si] == b'\r') {
                        si += 1;
                    }
                    if si == src.len() || src[si] != b'=' {
                        return None;
                    }
                    si += 1;
                }
                _ => {}
            }
            while si < src.len() && (src[si] == b'\n' || src[si] == b'\r') {
                si += 1;
            }
            if si < src.len() {
                return None;
            }
            dlen = j;
            last = true;
            break;
        }
        push_quantum(&mut out, &q, dlen);
        if last {
            break;
        }
    }
    Some(out)
}

/// Standard padded base64.
pub(super) fn encode_base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let b = [
            c[0],
            c.get(1).copied().unwrap_or(0),
            c.get(2).copied().unwrap_or(0),
        ];
        let v = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let idx = [(v >> 18) & 63, (v >> 12) & 63, (v >> 6) & 63, v & 63];
        for (i, x) in idx.iter().enumerate() {
            if i <= c.len() {
                out.push(char::from(ALPHABET[*x as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Streaming form of [`decode_base64_clean`] over arbitrary input: bytes
/// outside the alphabet (line breaks, padding, junk) are skipped.
#[derive(Default)]
pub(super) struct Base64Decoder {
    q: [u8; 4],
    n: usize,
}

/// A body cannot be decoded any further.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub(super) struct DecodeError(pub(super) &'static str);

impl Base64Decoder {
    pub(super) fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(), DecodeError> {
        for &c in input {
            if let Some(v) = b64_value(c) {
                self.q[self.n] = v;
                self.n += 1;
                if self.n == 4 {
                    push_quantum(out, &self.q, 4);
                    self.n = 0;
                }
            }
        }
        Ok(())
    }

    pub(super) fn finish(&mut self, out: &mut Vec<u8>) -> Result<(), DecodeError> {
        match self.n {
            0 => Ok(()),
            1 => Err(DecodeError("illegal base64 data at input end")),
            n => {
                let mut q = self.q;
                for x in q.iter_mut().skip(n) {
                    *x = 0;
                }
                push_quantum(out, &q, n);
                self.n = 0;
                Ok(())
            }
        }
    }
}

// --- quoted-printable ---

/// The longest line the quoted-printable reader takes; a longer one ends
/// decoding with an error after its first 4096 bytes.
const QP_LINE_MAX: usize = 4096;

/// Decodes quoted-printable leniently: "=\n" is a soft break too, CR and LF
/// pass through, bytes >= 0x80 are accepted, a "=" not followed by two hex
/// digits stays literal, and a final "=" is ignored. Decoding stops at the
/// first error; what was decoded before it is kept.
#[derive(Default)]
pub(super) struct QpDecoder {
    pending: Vec<u8>,
    failed: Option<DecodeError>,
}

enum LineEnd {
    /// The line ended with LF, or more input follows.
    More,
    Eof,
    BufferFull,
}

fn is_hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'A'..=b'F' => Some(c - b'A' + 10),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

impl QpDecoder {
    pub(super) fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(), DecodeError> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        self.pending.extend_from_slice(input);
        let mut start = 0;
        let res = loop {
            let rest = &self.pending[start..];
            let window = &rest[..rest.len().min(QP_LINE_MAX)];
            if let Some(i) = window.iter().position(|&b| b == b'\n') {
                let line = &rest[..=i];
                start += i + 1;
                if let Err(e) = qp_line(line, LineEnd::More, out) {
                    break Err(e);
                }
                continue;
            }
            if rest.len() >= QP_LINE_MAX {
                let line = &rest[..QP_LINE_MAX];
                start += QP_LINE_MAX;
                break qp_line(line, LineEnd::BufferFull, out);
            }
            break Ok(());
        };
        self.pending.drain(..start);
        if let Err(e) = &res {
            self.failed = Some(e.clone());
        }
        res
    }

    pub(super) fn finish(&mut self, out: &mut Vec<u8>) -> Result<(), DecodeError> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        let line = std::mem::take(&mut self.pending);
        let res = qp_line(&line, LineEnd::Eof, out);
        if let Err(e) = &res {
            self.failed = Some(e.clone());
        }
        res
    }
}

fn qp_line(whole: &[u8], end: LineEnd, out: &mut Vec<u8>) -> Result<(), DecodeError> {
    let has_lf = whole.ends_with(b"\n");
    let has_cr = whole.ends_with(b"\r\n");
    let trimmed_len = whole.len()
        - whole
            .iter()
            .rev()
            .take_while(|&&b| matches!(b, b'\n' | b'\r' | b' ' | b'\t'))
            .count();
    let mut line: Vec<u8> = whole[..trimmed_len].to_vec();
    let mut after: Option<DecodeError> = match end {
        LineEnd::BufferFull => Some(DecodeError("bufio: buffer full")),
        _ => None,
    };
    if line.ends_with(b"=") {
        let tail = &whole[trimmed_len..];
        let right: &[u8] = {
            let skip = tail
                .iter()
                .take_while(|&&b| b == b' ' || b == b'\t')
                .count();
            &tail[skip..]
        };
        line.pop();
        let at_eof = matches!(end, LineEnd::Eof);
        if !right.starts_with(b"\n")
            && !right.starts_with(b"\r\n")
            && !(right.is_empty() && !line.is_empty() && at_eof)
        {
            after = Some(DecodeError("quotedprintable: invalid bytes after ="));
        }
    } else if has_lf {
        if has_cr {
            line.extend_from_slice(b"\r\n");
        } else {
            line.push(b'\n');
        }
    }
    let mut i = 0;
    while i < line.len() {
        let b = line[i];
        if b == b'=' {
            let hex = match (line.get(i + 1), line.get(i + 2)) {
                (Some(&h), Some(&l)) => match (is_hex(h), is_hex(l)) {
                    (Some(h), Some(l)) => Some((h << 4) | l),
                    _ => None,
                },
                _ => None,
            };
            match hex {
                Some(v) => {
                    out.push(v);
                    i += 3;
                }
                None => {
                    if line.len() - i >= 2 && line[i + 1] != b'\r' && line[i + 1] != b'\n' {
                        out.push(b'=');
                        i += 1;
                    } else if line.len() - i < 3 {
                        return Err(DecodeError("unexpected EOF"));
                    } else {
                        return Err(DecodeError("quotedprintable: invalid hex byte"));
                    }
                }
            }
            continue;
        }
        if !(b == b'\t' || b == b'\r' || b == b'\n' || b >= 0x80) && !(b' '..=b'~').contains(&b) {
            return Err(DecodeError(
                "quotedprintable: invalid unescaped byte in body",
            ));
        }
        out.push(b);
        i += 1;
    }
    match after {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Decodes a whole quoted-printable body; problem is set when decoding stopped
/// at an error.
pub(super) fn decode_qp(data: &[u8]) -> (Vec<u8>, bool) {
    let mut d = QpDecoder::default();
    let mut out = Vec::with_capacity(data.len());
    let ok = d.feed(data, &mut out).is_ok() && d.finish(&mut out).is_ok();
    (out, !ok)
}

/// Encodes a body as quoted-printable with CRLF line breaks and lines of at
/// most 76 characters.
pub(super) fn encode_qp(p: &[u8]) -> Vec<u8> {
    let mut w = QpWriter::default();
    w.write(p);
    w.close();
    w.out
}

#[derive(Default)]
struct QpWriter {
    out: Vec<u8>,
    line: Vec<u8>,
    cr: bool,
}

const QP_LINE_LEN: usize = 76;

impl QpWriter {
    fn write(&mut self, p: &[u8]) {
        let mut n = 0;
        for (i, &b) in p.iter().enumerate() {
            if (b'!'..=b'~').contains(&b) && b != b'=' {
                continue;
            }
            if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' {
                continue;
            }
            if i > n {
                self.write_plain(&p[n..i]);
                n = i;
            }
            self.encode(b);
            n += 1;
        }
        if n < p.len() {
            self.write_plain(&p[n..]);
        }
    }

    fn write_plain(&mut self, p: &[u8]) {
        for &b in p {
            if b == b'\n' || b == b'\r' {
                if self.cr && b == b'\n' {
                    self.cr = false;
                    continue;
                }
                if b == b'\r' {
                    self.cr = true;
                }
                self.check_last_byte();
                self.insert_crlf();
                continue;
            }
            if self.line.len() == QP_LINE_LEN - 1 {
                self.insert_soft_line_break();
            }
            self.line.push(b);
            self.cr = false;
        }
    }

    fn encode(&mut self, b: u8) {
        if QP_LINE_LEN - 1 - self.line.len() < 3 {
            self.insert_soft_line_break();
        }
        self.line.push(b'=');
        self.line.push(UPPERHEX[usize::from(b >> 4)]);
        self.line.push(UPPERHEX[usize::from(b & 0x0f)]);
    }

    fn check_last_byte(&mut self) {
        if let Some(&b) = self.line.last()
            && (b == b' ' || b == b'\t')
        {
            self.line.pop();
            self.encode(b);
        }
    }

    fn insert_soft_line_break(&mut self) {
        self.line.push(b'=');
        self.insert_crlf();
    }

    fn insert_crlf(&mut self) {
        self.line.extend_from_slice(b"\r\n");
        self.flush();
    }

    fn flush(&mut self) {
        self.out.append(&mut self.line);
    }

    fn close(&mut self) {
        self.check_last_byte();
        self.flush();
    }
}

// --- RFC 2047 encoded words ---

/// Why an encoded word was not decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WordError {
    /// Not an encoded word, or its text is malformed.
    Invalid,
    /// The charset is unknown.
    Charset,
}

fn q_decode(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        match c {
            b'_' => out.push(b' '),
            b'=' => {
                if i + 2 >= s.len() {
                    return None;
                }
                let h = is_hex(s[i + 1])?;
                let l = is_hex(s[i + 2])?;
                out.push((h << 4) | l);
                i += 2;
            }
            b' '..=b'~' | b'\n' | b'\r' | b'\t' => out.push(c),
            _ => return None,
        }
        i += 1;
    }
    Some(out)
}

fn word_content(encoding: u8, text: &[u8]) -> Option<Vec<u8>> {
    match encoding {
        b'B' | b'b' => decode_base64_std(text),
        b'Q' | b'q' => q_decode(text),
        _ => None,
    }
}

/// Converts decoded word content to UTF-8 bytes (utf-8 is copied as is, even
/// when invalid; the caller replaces invalid bytes at the end, so a character
/// split across two words is joined again).
fn convert(buf: &mut Vec<u8>, charset: &[u8], content: &[u8]) -> Result<(), WordError> {
    if charset.eq_ignore_ascii_case(b"utf-8") {
        buf.extend_from_slice(content);
    } else if charset.eq_ignore_ascii_case(b"iso-8859-1") {
        let mut tmp = [0u8; 4];
        for &c in content {
            buf.extend_from_slice(char::from(c).encode_utf8(&mut tmp).as_bytes());
        }
    } else if charset.eq_ignore_ascii_case(b"us-ascii") {
        for &c in content {
            if c >= 0x80 {
                buf.extend_from_slice("\u{FFFD}".as_bytes());
            } else {
                buf.push(c);
            }
        }
    } else {
        let label = std::str::from_utf8(charset).map_err(|_| WordError::Charset)?;
        let text =
            charset_decode(&label.to_ascii_lowercase(), content).ok_or(WordError::Charset)?;
        buf.extend_from_slice(text.as_bytes());
    }
    Ok(())
}

fn find(h: &[u8], pat: &[u8]) -> Option<usize> {
    h.windows(pat.len()).position(|w| w == pat)
}

/// Decodes one whole encoded word ("=?charset?enc?text?=").
pub(super) fn decode_word(word: &[u8]) -> Result<Vec<u8>, WordError> {
    if word.len() < 8
        || !word.starts_with(b"=?")
        || !word.ends_with(b"?=")
        || word.iter().filter(|&&c| c == b'?').count() != 4
    {
        return Err(WordError::Invalid);
    }
    let inner = &word[2..word.len() - 2];
    let (charset, text) = match inner.iter().position(|&c| c == b'?') {
        Some(i) => (&inner[..i], &inner[i + 1..]),
        None => (inner, &inner[inner.len()..]),
    };
    if charset.is_empty() {
        return Err(WordError::Invalid);
    }
    let (encoding, text) = match text.iter().position(|&c| c == b'?') {
        Some(i) => (&text[..i], &text[i + 1..]),
        None => (text, &text[text.len()..]),
    };
    if encoding.len() != 1 {
        return Err(WordError::Invalid);
    }
    let content = word_content(encoding[0], text).ok_or(WordError::Invalid)?;
    let mut buf = Vec::with_capacity(content.len());
    convert(&mut buf, charset, &content)?;
    Ok(buf)
}

fn has_non_whitespace(s: &[u8]) -> bool {
    s.iter().any(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
}

/// Decodes every encoded word of a header value. Blanks between two encoded
/// words are dropped; malformed words stay as they are. It fails only for an
/// unknown charset.
pub(super) fn decode_header(header: &[u8]) -> Result<Vec<u8>, WordError> {
    let Some(i) = find(header, b"=?") else {
        return Ok(header.to_vec());
    };
    let mut buf = header[..i].to_vec();
    let mut header = &header[i..];
    let mut between_words = false;
    loop {
        let Some(start) = find(header, b"=?") else {
            break;
        };
        let mut cur = start + 2;
        let Some(i) = header[cur..].iter().position(|&c| c == b'?') else {
            break;
        };
        let charset = &header[cur..cur + i];
        cur += i + 1;
        if header.len() < cur + 4 {
            break;
        }
        let encoding = header[cur];
        cur += 1;
        if header[cur] != b'?' {
            break;
        }
        cur += 1;
        let Some(j) = find(&header[cur..], b"?=") else {
            break;
        };
        let text = &header[cur..cur + j];
        let end = cur + j + 2;
        let Some(content) = word_content(encoding, text) else {
            between_words = false;
            buf.extend_from_slice(&header[..end]);
            header = &header[end..];
            continue;
        };
        if start > 0 && (!between_words || has_non_whitespace(&header[..start])) {
            buf.extend_from_slice(&header[..start]);
        }
        convert(&mut buf, charset, &content)?;
        header = &header[end..];
        between_words = true;
    }
    buf.extend_from_slice(header);
    Ok(buf)
}

fn needs_encoding(s: &str) -> bool {
    s.chars().any(|c| (c < ' ' || c > '~') && c != '\t')
}

const MAX_CONTENT_LEN: usize = 75 - "=?UTF-8?q?".len() - "?=".len();

fn write_q(buf: &mut String, s: &[u8]) {
    for &b in s {
        match b {
            b' ' => buf.push('_'),
            b'!'..=b'~' if b != b'=' && b != b'?' && b != b'_' => buf.push(char::from(b)),
            _ => {
                buf.push('=');
                buf.push(char::from(UPPERHEX[usize::from(b >> 4)]));
                buf.push(char::from(UPPERHEX[usize::from(b & 0x0f)]));
            }
        }
    }
}

/// RFC 2047 Q-encodes a UTF-8 header text, splitting long words; ASCII text
/// without special characters is returned unchanged.
pub(super) fn q_encode(s: &str) -> String {
    if !needs_encoding(s) {
        return s.to_string();
    }
    let mut buf = String::with_capacity(48);
    buf.push_str("=?utf-8?q?");
    let mut current = 0;
    for (i, c) in s.char_indices() {
        let b = s.as_bytes()[i];
        let (rune_len, enc_len) =
            if (b' '..=b'~').contains(&b) && b != b'=' && b != b'?' && b != b'_' {
                (1, 1)
            } else {
                (c.len_utf8(), 3 * c.len_utf8())
            };
        if current + enc_len > MAX_CONTENT_LEN {
            buf.push_str("?= =?utf-8?q?");
            current = 0;
        }
        write_q(&mut buf, &s.as_bytes()[i..i + rune_len]);
        current += enc_len;
    }
    buf.push_str("?=");
    buf
}

/// RFC 2047 B-encodes a UTF-8 header text, splitting long words between
/// characters; ASCII text without special characters is returned unchanged.
pub(super) fn b_encode(s: &str) -> String {
    if !needs_encoding(s) {
        return s.to_string();
    }
    // The longest content whose base64 fits MAX_CONTENT_LEN characters.
    let max_base64_len = MAX_CONTENT_LEN / 4 * 3;
    let mut buf = String::from("=?utf-8?b?");
    if s.len().div_ceil(3) * 4 <= MAX_CONTENT_LEN {
        buf.push_str(&encode_base64(s.as_bytes()));
        buf.push_str("?=");
        return buf;
    }
    let mut current = 0;
    let mut last = 0;
    for (i, c) in s.char_indices() {
        let rune_len = c.len_utf8();
        if current + rune_len <= max_base64_len {
            current += rune_len;
        } else {
            buf.push_str(&encode_base64(&s.as_bytes()[last..i]));
            buf.push_str("?= =?utf-8?b?");
            last = i;
            current = rune_len;
        }
    }
    buf.push_str(&encode_base64(&s.as_bytes()[last..]));
    buf.push_str("?=");
    buf
}

// --- media types (RFC 2045, RFC 2231) ---

fn is_tspecial(c: u8) -> bool {
    matches!(
        c,
        b'(' | b')'
            | b'<'
            | b'>'
            | b'@'
            | b','
            | b';'
            | b':'
            | b'\\'
            | b'"'
            | b'/'
            | b'['
            | b']'
            | b'?'
            | b'='
    )
}

fn is_token_char(c: u8) -> bool {
    c > b' ' && c < 0x7f && !is_tspecial(c)
}

fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_token_char)
}

fn consume_token(v: &str) -> (&str, &str) {
    match v.bytes().position(|c| !is_token_char(c)) {
        Some(i) => (&v[..i], &v[i..]),
        None => (v, ""),
    }
}

/// A token or a quoted-string; None when there is neither.
fn consume_value(v: &str) -> Option<(String, &str)> {
    if v.is_empty() {
        return None;
    }
    if !v.starts_with('"') {
        let (t, rest) = consume_token(v);
        return Some((t.to_string(), rest));
    }
    let b = v.as_bytes();
    let mut buf = Vec::new();
    let mut i = 1;
    while i < b.len() {
        let r = b[i];
        if r == b'"' {
            return Some((to_valid_utf8(&buf), &v[i + 1..]));
        }
        // An unnecessary escape is a literal backslash (unescaped Windows paths).
        if r == b'\\' && i + 1 < b.len() && is_tspecial(b[i + 1]) {
            buf.push(b[i + 1]);
            i += 2;
            continue;
        }
        if r == b'\r' || r == b'\n' {
            return None;
        }
        buf.push(r);
        i += 1;
    }
    None
}

fn trim_left_space(s: &str) -> &str {
    s.trim_start_matches(char::is_whitespace)
}

fn consume_media_param(v: &str) -> Option<(String, String, &str)> {
    let rest = trim_left_space(v);
    let rest = rest.strip_prefix(';')?;
    let rest = trim_left_space(rest);
    let (param, rest) = consume_token(rest);
    if param.is_empty() {
        return None;
    }
    let param = param.to_ascii_lowercase();
    let rest = trim_left_space(rest);
    let rest = rest.strip_prefix('=')?;
    let rest = trim_left_space(rest);
    let (value, rest2) = consume_value(rest)?;
    if value.is_empty() && rest2.len() == rest.len() {
        return None;
    }
    Some((param, value, rest2))
}

fn check_media_type(s: &str) -> bool {
    let (typ, rest) = consume_token(s);
    if typ.is_empty() {
        return false;
    }
    if rest.is_empty() {
        return true;
    }
    let Some(rest) = rest.strip_prefix('/') else {
        return false;
    };
    let (sub, rest) = consume_token(rest);
    !sub.is_empty() && rest.is_empty()
}

fn percent_hex_unescape(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut percents = 0;
    while i < b.len() {
        if b[i] != b'%' {
            i += 1;
            continue;
        }
        percents += 1;
        if i + 2 >= b.len() || is_hex(b[i + 1]).is_none() || is_hex(b[i + 2]).is_none() {
            return None;
        }
        i += 3;
    }
    if percents == 0 {
        return Some(b.to_vec());
    }
    let mut out = Vec::with_capacity(b.len() - 2 * percents);
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = is_hex(b[i + 1]).unwrap_or(0);
            let l = is_hex(b[i + 2]).unwrap_or(0);
            out.push((h << 4) | l);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(out)
}

fn decode_2231_enc(v: &str) -> Option<Vec<u8>> {
    let (charset, rest) = v.split_once('\'')?;
    let (_, value) = rest.split_once('\'')?;
    match charset.to_ascii_lowercase().as_str() {
        "us-ascii" | "utf-8" => percent_hex_unescape(value),
        _ => None,
    }
}

/// Parses a Content-Type or Content-Disposition value: the lower-cased type
/// and its parameters (names lower-cased, RFC 2231 continuations and utf-8 /
/// us-ascii extended values joined and decoded). None when it is malformed.
pub(super) fn parse_media_type(v: &str) -> Option<(String, BTreeMap<String, String>)> {
    let base = v.split(';').next().unwrap_or("");
    let mediatype = base.to_lowercase().trim().to_string();
    if !check_media_type(&mediatype) {
        return None;
    }
    let mut params = BTreeMap::new();
    let mut continuation: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut v = &v[base.len()..];
    while !v.is_empty() {
        v = trim_left_space(v);
        if v.is_empty() {
            break;
        }
        let Some((key, value, rest)) = consume_media_param(v) else {
            if v.trim() == ";" {
                break;
            }
            return None;
        };
        let pmap = match key.split_once('*') {
            Some((base_name, _)) => continuation.entry(base_name.to_string()).or_default(),
            None => &mut params,
        };
        if let Some(old) = pmap.get(&key)
            && *old != value
        {
            return None;
        }
        pmap.insert(key, value);
        v = rest;
    }
    for (key, pieces) in &continuation {
        if let Some(v) = pieces.get(&format!("{key}*")) {
            if let Some(d) = decode_2231_enc(v) {
                params.insert(key.clone(), to_valid_utf8(&d));
            }
            continue;
        }
        let mut buf: Vec<u8> = Vec::new();
        let mut valid = false;
        for n in 0.. {
            let simple = format!("{key}*{n}");
            if let Some(v) = pieces.get(&simple) {
                valid = true;
                buf.extend_from_slice(v.as_bytes());
                continue;
            }
            let Some(v) = pieces.get(&format!("{simple}*")) else {
                break;
            };
            valid = true;
            if n == 0 {
                if let Some(d) = decode_2231_enc(v) {
                    buf.extend_from_slice(&d);
                }
            } else if let Some(d) = percent_hex_unescape(v) {
                buf.extend_from_slice(&d);
            }
        }
        if valid {
            params.insert(key.clone(), to_valid_utf8(&buf));
        }
    }
    Some((mediatype, params))
}

/// Serializes a media type with parameters (sorted, quoted or RFC 2231
/// encoded as needed); "" when the type or a name is not a token.
pub(super) fn format_media_type(t: &str, params: &BTreeMap<String, String>) -> String {
    let mut b = String::new();
    match t.split_once('/') {
        None => {
            if !is_token(t) {
                return String::new();
            }
            b.push_str(&t.to_ascii_lowercase());
        }
        Some((major, sub)) => {
            if !is_token(major) || !is_token(sub) {
                return String::new();
            }
            b.push_str(&major.to_ascii_lowercase());
            b.push('/');
            b.push_str(&sub.to_ascii_lowercase());
        }
    }
    for (attr, value) in params {
        b.push_str("; ");
        if !is_token(attr) {
            return String::new();
        }
        b.push_str(&attr.to_ascii_lowercase());
        let need = needs_encoding(value);
        if need {
            b.push('*');
        }
        b.push('=');
        if need {
            b.push_str("utf-8''");
            for &ch in value.as_bytes() {
                if ch <= b' '
                    || ch >= 0x7f
                    || ch == b'*'
                    || ch == b'\''
                    || ch == b'%'
                    || is_tspecial(ch)
                {
                    b.push('%');
                    b.push(char::from(UPPERHEX[usize::from(ch >> 4)]));
                    b.push(char::from(UPPERHEX[usize::from(ch & 0x0f)]));
                } else {
                    b.push(char::from(ch));
                }
            }
            continue;
        }
        if is_token(value) {
            b.push_str(value);
            continue;
        }
        b.push('"');
        for c in value.chars() {
            if c == '"' || c == '\\' {
                b.push('\\');
            }
            b.push(c);
        }
        b.push('"');
    }
    b
}

/// The canonical form of a header field name ("content-type" →
/// "Content-Type"); names with bytes outside a token are left alone.
pub(super) fn canonical_header_key(s: &str) -> String {
    let tchar = |c: u8| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c);
    if !s.bytes().all(tchar) {
        return s.to_string();
    }
    let mut upper = true;
    let mut out = String::with_capacity(s.len());
    for c in s.bytes() {
        let c = if upper {
            c.to_ascii_uppercase()
        } else {
            c.to_ascii_lowercase()
        };
        out.push(char::from(c));
        upper = c == b'-';
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn base64_std() {
        assert_eq!(decode_base64_std(b"aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode_base64_std(b"aGVs\r\nbG8=").unwrap(), b"hello");
        assert!(decode_base64_std(b"aGVsbG8").is_none());
        assert!(decode_base64_std(b"aGVsbG8=x").is_none());
        assert_eq!(decode_base64_std(b"").unwrap(), b"");
        assert_eq!(encode_base64(b"hello"), "aGVsbG8=");
        assert_eq!(encode_base64(b"hi!"), "aGkh");
    }

    #[test]
    fn words() {
        assert_eq!(
            decode_header(b"=?utf-8?q?Gr=C3=BC=C3=9Fe?= =?utf-8?b?IQ==?=").unwrap(),
            "Grüße!".as_bytes()
        );
        assert_eq!(decode_header(b"a =?x?q?y?= b"), Err(WordError::Charset));
        assert_eq!(q_encode("Grüße"), "=?utf-8?q?Gr=C3=BC=C3=9Fe?=");
        assert_eq!(q_encode("plain"), "plain");
    }

    #[test]
    fn media_types() {
        let (t, p) =
            parse_media_type("text/plain; charset=\"utf-8\"; Name*0*=utf-8''r%C3%A9; name*1=s.txt")
                .unwrap();
        assert_eq!(t, "text/plain");
        assert_eq!(p["charset"], "utf-8");
        assert_eq!(p["name"], "rés.txt");
        assert!(parse_media_type("text/").is_none());
        let mut m = BTreeMap::new();
        m.insert("name".to_string(), "résumé.pdf".to_string());
        assert_eq!(
            format_media_type("application/PDF", &m),
            "application/pdf; name*=utf-8''r%C3%A9sum%C3%A9.pdf"
        );
        assert_eq!(canonical_header_key("content-ID"), "Content-Id");
    }

    #[test]
    fn quoted_printable() {
        assert_eq!(
            decode_qp(b"Gr=FC=DFe\r\nx=\r\ny"),
            (b"Gr\xfc\xdfe\r\nxy".to_vec(), false)
        );
        let (out, problem) = decode_qp(b"a\x01b");
        assert_eq!(out, b"a");
        assert!(problem);
        assert_eq!(encode_qp(b"caf\xc3\xa9 \nx"), b"caf=C3=A9=20\r\nx");
        assert_eq!(to_valid_utf8(b"a\xff\xfeb"), "a\u{FFFD}b");
    }
}
