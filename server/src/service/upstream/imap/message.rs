//! Fetched metadata to index rows: header decoding, threading references,
//! attachment detection and the preview text.

use base64::Engine as _;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD};
use base64::engine::{DecodePaddingMode, general_purpose};
use chrono::{DateTime, Utc};

use super::gmail_labels::msg_keywords;
use crate::pkg::imapc;
use crate::service::mailindex::{self, IndexEmail};

pub(super) const PREVIEW_LEN: usize = 256;
/// Fetched from the text part to build the preview.
pub(super) const PREVIEW_BYTES: usize = 4096;

/// Decodes `input` from `charset` (WHATWG labels); `None` for an unknown one.
fn decode_charset(charset: &str, input: &[u8]) -> Option<String> {
    let enc = encoding_rs::Encoding::for_label(charset.trim().as_bytes())?;
    Some(enc.decode_without_bom_handling(input).0.into_owned())
}

/// Decodes RFC 2047 encoded words; raw 8-bit bytes are kept when valid UTF-8.
pub(super) fn decode_header(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    decode_words(s).unwrap_or_else(|| s.to_owned())
}

/// The bytes of a header value as UTF-8 (invalid sequences replaced).
pub(super) fn header_text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Go's mime.WordDecoder.DecodeHeader: words that do not decode are kept as
/// they are; an unknown charset fails the whole header (`None`).
fn decode_words(header: &str) -> Option<String> {
    let mut out = String::with_capacity(header.len());
    let mut rest = header;
    let mut between_words = false;
    while let Some(start) = rest.find("=?") {
        let mut cur = start + 2;
        let Some(i) = rest[cur..].find('?') else {
            break;
        };
        let charset = &rest[cur..cur + i];
        cur += i + 1;
        if rest.len() < cur + 4 {
            break;
        }
        let Some(&encoding) = rest.as_bytes().get(cur) else {
            break;
        };
        cur += 1;
        if rest.as_bytes().get(cur) != Some(&b'?') {
            break;
        }
        cur += 1;
        let Some(j) = rest[cur..].find("?=") else {
            break;
        };
        let text = &rest[cur..cur + j];
        let end = cur + j + 2;
        let Some(content) = decode_word(encoding, text) else {
            between_words = false;
            out.push_str(&rest[..start + 2]);
            rest = &rest[start + 2..];
            continue;
        };
        // White space between two encoded words is dropped.
        let before = &rest[..start];
        if start > 0 && (!between_words || before.chars().any(|c| !" \t\n\r".contains(c))) {
            out.push_str(before);
        }
        out.push_str(&convert(charset, &content)?);
        rest = &rest[end..];
        between_words = true;
    }
    out.push_str(rest);
    Some(out)
}

fn decode_word(encoding: u8, text: &str) -> Option<Vec<u8>> {
    match encoding {
        b'B' | b'b' => STANDARD.decode(text).ok(),
        b'Q' | b'q' => q_decode(text),
        _ => None,
    }
}

fn q_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'_' => out.push(b' '),
            b'=' => {
                let hex = b.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
                i += 2;
            }
            c if (b' '..=b'~').contains(&c) || c == b'\n' || c == b'\r' || c == b'\t' => {
                out.push(c);
            }
            _ => return None,
        }
        i += 1;
    }
    Some(out)
}

fn convert(charset: &str, content: &[u8]) -> Option<String> {
    if charset.eq_ignore_ascii_case("utf-8") {
        return Some(String::from_utf8_lossy(content).into_owned());
    }
    if charset.eq_ignore_ascii_case("us-ascii") {
        return Some(
            content
                .iter()
                .map(|&b| if b < 0x80 { char::from(b) } else { '\u{fffd}' })
                .collect(),
        );
    }
    if charset.eq_ignore_ascii_case("iso-8859-1") {
        return Some(content.iter().map(|&b| char::from(b)).collect());
    }
    decode_charset(charset, content)
}

/// Parses a list of `<id>` tokens.
pub(super) fn message_ids(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while let Some(off) = b.get(i..).and_then(|r| r.iter().position(|&c| c == b'<')) {
        let start = i + off + 1;
        let mut j = start;
        while j < b.len() && !matches!(b[j], b'<' | b'>') && !is_re2_space(b[j]) {
            j += 1;
        }
        if j < b.len() && b[j] == b'>' && j > start {
            out.push(s[start..j].to_owned());
            i = j + 1;
        } else {
            i = start;
        }
    }
    out
}

/// RE2's `\s`.
fn is_re2_space(c: u8) -> bool {
    matches!(c, b'\t' | b'\n' | 0x0c | b'\r' | b' ')
}

pub(super) fn first_id(s: &str) -> String {
    message_ids(s)
        .into_iter()
        .next()
        .unwrap_or_else(|| s.trim().trim_matches(['<', '>']).to_owned())
}

fn addresses(list: &[imapc::Address]) -> Vec<mailindex::Address> {
    list.iter()
        .map(|a| mailindex::Address {
            name: decode_header(&a.name),
            email: a.email(),
        })
        .collect()
}

/// The unfolded value of the first `name` field of a header block, or `None`
/// when the block is not a well-formed header.
pub(super) fn header_field(block: &str, name: &str) -> Option<Option<String>> {
    let mut value: Option<String> = None;
    let mut in_field = false;
    for line in block.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            if in_field && let Some(v) = &mut value {
                v.push(' ');
                v.push_str(line.trim());
            }
            continue;
        }
        let (k, v) = line.split_once(':')?;
        if k.is_empty() || k.contains([' ', '\t']) {
            return None;
        }
        in_field = value.is_none() && k.eq_ignore_ascii_case(name);
        if in_field {
            value = Some(v.trim().to_owned());
        }
    }
    Some(value)
}

/// Extracts References from a HEADER.FIELDS section.
fn references_header(m: &imapc::Message) -> Vec<String> {
    for (k, v) in &m.sections {
        if k.starts_with("HEADER.FIELDS") {
            let v = header_text(v);
            return match header_field(&v, "References") {
                Some(field) => message_ids(&field.unwrap_or_default()),
                None => message_ids(&v),
            };
        }
    }
    Vec::new()
}

/// RFC 5322 dates as net/mail reads them: optional weekday, obsolete zones, a
/// trailing comment.
pub(super) fn parse_date(s: &str) -> Option<DateTime<Utc>> {
    let mut s = s.trim();
    if s.ends_with(')')
        && let Some(i) = s.rfind('(')
    {
        s = s[..i].trim_end();
    }
    DateTime::parse_from_rfc2822(s)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

/// Converts fetched metadata to an index row. The second value lists the
/// Message-IDs the message points at (In-Reply-To + References), for threading.
pub(super) fn to_email(
    m: &imapc::Message,
    key: &str,
    thread_key: &str,
) -> (IndexEmail, Vec<String>) {
    let kw = msg_keywords(m);
    let mut e = IndexEmail {
        upstream_id: key.to_owned(),
        upstream_thread_id: thread_key.to_owned(),
        size: i64::try_from(m.size).unwrap_or(i64::MAX),
        received_at: m
            .internal_date
            .map_or_else(mailindex::zero_time, |d| d.with_timezone(&Utc)),
        keywords: kw.json(),
        in_reply_to: "[]".into(),
        references: "[]".into(),
        from: "[]".into(),
        sender: "[]".into(),
        reply_to: "[]".into(),
        to: "[]".into(),
        cc: "[]".into(),
        bcc: "[]".into(),
        seen: kw.has("$seen"),
        flagged: kw.has("$flagged"),
        draft: kw.has("$draft"),
        answered: kw.has("$answered"),
        ..IndexEmail::default()
    };
    let mut refs = Vec::new();
    if let Some(env) = &m.envelope {
        e.subject = decode_header(&env.subject);
        e.message_id = first_id(&env.message_id);
        e.from = mailindex::encode_json(&addresses(&env.from));
        e.sender = mailindex::encode_json(&addresses(&env.sender));
        e.reply_to = mailindex::encode_json(&addresses(&env.reply_to));
        e.to = mailindex::encode_json(&addresses(&env.to));
        e.cc = mailindex::encode_json(&addresses(&env.cc));
        e.bcc = mailindex::encode_json(&addresses(&env.bcc));
        let irt = message_ids(&env.in_reply_to);
        e.in_reply_to = mailindex::encode_json(&irt);
        refs.extend(irt);
        e.sent_at = parse_date(&env.date);
    }
    let r = references_header(m);
    if !r.is_empty() {
        e.references = mailindex::encode_json(&r);
        refs.extend(r);
    }
    if e.received_at == mailindex::zero_time() {
        e.received_at = e.sent_at.unwrap_or_else(Utc::now);
    }
    if let Some(body) = &m.body {
        e.body_structure = mailindex::encode_json(body);
        e.has_attachment = has_attachment(body, false);
    }
    (e, refs)
}

/// Identifies a message without a stable server id, for matching an external
/// move: Message-ID, size and INTERNALDATE.
pub(super) fn fallback_key(msg_id: &str, size: i64, received: DateTime<Utc>) -> String {
    format!("{msg_id}|{size}|{}", received.timestamp())
}

/// A part with disposition attachment, or a named non-text part that is not an
/// inline image of an HTML body (multipart/related).
pub(super) fn has_attachment(p: &imapc::BodyPart, in_related: bool) -> bool {
    if p.typ == "multipart" {
        let related = p.subtype == "related";
        return p.parts.iter().any(|c| has_attachment(c, related));
    }
    if p.typ == "message" && !p.parts.is_empty() {
        return true; // a forwarded message counts as an attachment
    }
    if p.disposition == "attachment" {
        return true;
    }
    if in_related {
        return false; // inline image of an HTML body
    }
    if p.typ == "text" {
        return !p.filename().is_empty() && p.disposition != "inline";
    }
    true // any other leaf outside multipart/related
}

/// The part the preview is built from: the first text/plain that is not an
/// attachment, else the first such text/html.
pub(super) fn preview_part(p: &imapc::BodyPart) -> Option<&imapc::BodyPart> {
    let mut plain = None;
    let mut html = None;
    p.walk(&mut |x| {
        if x.typ != "text" || x.disposition == "attachment" || !x.filename().is_empty() {
            return;
        }
        match x.subtype.as_str() {
            "plain" if plain.is_none() => plain = Some(x),
            "html" if html.is_none() => html = Some(x),
            _ => {}
        }
    });
    plain.or(html)
}

/// Decodes base64 the way Go's decoder does on truncated input: whatever
/// complete groups precede an error.
const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

fn decode_base64_prefix(clean: &[u8]) -> Vec<u8> {
    if let Ok(v) = LENIENT.decode(clean) {
        return v;
    }
    // Decode group by group up to the first bad one.
    let mut out = Vec::new();
    for g in clean.chunks(4) {
        match general_purpose::STANDARD
            .decode(g)
            .or_else(|_| LENIENT.decode(g))
        {
            Ok(v) => out.extend(v),
            Err(_) => break,
        }
    }
    out
}

/// Decodes a (possibly truncated) part and returns up to 256 characters.
pub(super) fn make_preview(p: &imapc::BodyPart, raw: &[u8]) -> String {
    let data: Vec<u8> = match p.encoding.as_str() {
        "base64" => {
            let mut clean: Vec<u8> = raw
                .iter()
                .copied()
                .filter(|c| !c.is_ascii_whitespace() && *c != 0x0b && *c != 0x85)
                .collect();
            clean.truncate(clean.len() / 4 * 4);
            decode_base64_prefix(&clean)
        }
        "quoted-printable" => quoted_printable::decode(raw, quoted_printable::ParseMode::Robust)
            .unwrap_or_else(|_| raw.to_vec()),
        _ => raw.to_vec(),
    };
    let mut text: Option<String> = None;
    if let Some(cs) = p.params.get("charset")
        && !cs.is_empty()
        && !cs.eq_ignore_ascii_case("utf-8")
        && !cs.eq_ignore_ascii_case("us-ascii")
    {
        text = decode_charset(cs, &data);
    }
    let mut text = text.unwrap_or_else(|| valid_utf8(&data));
    if p.subtype == "html" {
        text = htmlize::unescape(strip_tags(&text)).into_owned();
    }
    let text = valid_utf8(text.as_bytes());
    let collapsed = collapse_space(&text);
    let trimmed = collapsed.trim();
    trimmed.chars().take(PREVIEW_LEN).collect()
}

/// The valid UTF-8 of `b`, invalid sequences dropped.
fn valid_utf8(b: &[u8]) -> String {
    b.utf8_chunks().map(|c| c.valid()).collect()
}

/// Replaces runs of RE2 white space with one space.
fn collapse_space(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_space = false;
    for c in s.chars() {
        if u8::try_from(c).is_ok_and(is_re2_space) {
            if !in_space {
                out.push(' ');
            }
            in_space = true;
        } else {
            out.push(c);
            in_space = false;
        }
    }
    out
}

/// Replaces `<script>…</script>`, `<style>…</style>` and any other tag with a
/// space (`(?s)<(script|style)[^>]*>.*?</(script|style)>|<[^>]*>`).
fn strip_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while let Some(off) = s[i..].find('<') {
        let at = i + off;
        out.push_str(&s[i..at]);
        if let Some(end) = script_block_end(s, at).or_else(|| s[at..].find('>').map(|j| at + j + 1))
        {
            out.push(' ');
            i = end;
        } else {
            out.push('<');
            i = at + 1;
        }
    }
    out.push_str(&s[i..]);
    out
}

/// The end of a script or style element starting at `at`, if it is one.
fn script_block_end(s: &str, at: usize) -> Option<usize> {
    let after = &s[at + 1..];
    let name_len = if after.starts_with("script") {
        6
    } else if after.starts_with("style") {
        5
    } else {
        return None;
    };
    let open_end = at + 1 + name_len + after[name_len..].find('>')? + 1;
    let tail = &s[open_end..];
    let close = [
        tail.find("</script>").map(|i| (i, 9)),
        tail.find("</style>").map(|i| (i, 8)),
    ];
    let (start, len) = close.into_iter().flatten().min_by_key(|(i, _)| *i)?;
    Some(open_end + start + len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words() {
        assert_eq!(
            decode_header("=?UTF-8?B?w6TDtg==?= =?UTF-8?Q?x_y?="),
            "äöx y"
        );
        assert_eq!(
            decode_header("Re: =?iso-8859-1?q?caf=E9?= ok"),
            "Re: café ok"
        );
        assert_eq!(decode_header("=?gb2312?B?xOO6ww==?="), "你好");
        assert_eq!(
            decode_header("=?x-unknown?B?xOO6ww==?="),
            "=?x-unknown?B?xOO6ww==?="
        );
        assert_eq!(decode_header("plain"), "plain");
    }

    #[test]
    fn ids() {
        assert_eq!(message_ids("<a@b> <c@d>x<e f>"), vec!["a@b", "c@d"]);
        assert_eq!(first_id(" <x@y> "), "x@y");
        assert_eq!(first_id("bare@id"), "bare@id");
    }

    #[test]
    fn preview() {
        let p = imapc::BodyPart {
            typ: "text".into(),
            subtype: "html".into(),
            ..Default::default()
        };
        let raw =
            b"<html><style>p{}</style><p>Hello&nbsp;&amp;\r\n  world</p><script>x</script></html>";
        assert_eq!(make_preview(&p, raw), "Hello\u{a0}& world");
        let mut b64 = imapc::BodyPart {
            typ: "text".into(),
            subtype: "plain".into(),
            encoding: "base64".into(),
            ..Default::default()
        };
        b64.params.insert("charset".into(), "utf-8".into());
        assert_eq!(make_preview(&b64, b"SGVsbG8g\r\nd29ybGQ"), "Hello wor");
        let qp = imapc::BodyPart {
            typ: "text".into(),
            subtype: "plain".into(),
            encoding: "quoted-printable".into(),
            ..Default::default()
        };
        assert_eq!(make_preview(&qp, b"caf=C3=A9 =\r\nau lait"), "café au lait");
    }

    #[test]
    fn dates() {
        assert!(parse_date("Mon, 2 Jan 2006 15:04:05 -0700").is_some());
        assert!(parse_date("2 Jan 2006 15:04:05 +0000 (UTC)").is_some());
        assert!(parse_date("garbage").is_none());
    }

    #[test]
    fn references() {
        let f = header_field("References: <a@b>\r\n <c@d>\r\n\r\n", "references");
        assert_eq!(f, Some(Some("<a@b> <c@d>".to_owned())));
    }
}
