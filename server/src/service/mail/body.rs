use std::collections::HashMap;

use serde_json::Value;

use super::headers::{charset_reader, decode_words};
use super::message::decode_transfer;
use super::mime_raw::RawMessage;
use crate::pkg::imapc::BodyPart;

pub(super) const BODY_PART_PROPERTIES: &[&str] = &[
    "partId",
    "blobId",
    "size",
    "headers",
    "name",
    "type",
    "charset",
    "disposition",
    "cid",
    "language",
    "location",
    "subParts",
];

pub(super) const BODY_PART_DEFAULTS: &[&str] = &[
    "partId",
    "blobId",
    "size",
    "name",
    "type",
    "charset",
    "disposition",
    "cid",
    "language",
    "location",
];

/// A body part with the facts the JMAP properties need. `node.parts` is
/// empty; the children are in `children`.
#[derive(Debug, Clone)]
pub(super) struct Part {
    pub(super) node: BodyPart,
    /// The IMAP section; "" for multipart nodes.
    pub(super) part_id: String,
    /// The message's own top-level part.
    pub(super) root: bool,
    pub(super) children: Vec<usize>,
}

impl Part {
    pub(super) fn media_type(&self) -> String {
        format!("{}/{}", self.node.typ, self.node.subtype)
    }

    pub(super) fn multipart(&self) -> bool {
        self.node.typ == "multipart"
    }

    /// The IMAP section holding the part's own header fields.
    pub(super) fn header_section(&self) -> String {
        if self.root {
            return "HEADER".to_string();
        }
        format!("{}.MIME", self.node.path)
    }

    /// The decoded filename (RFC 2231 parameters, RFC 2047 words), or "".
    pub(super) fn name(&self) -> String {
        for params in [&self.node.disp_params, &self.node.params] {
            for key in ["filename", "name"] {
                if let Some(v) = params.get(key)
                    && !v.is_empty()
                {
                    // Exchange's BODYSTRUCTURE drops the "*" of an RFC 2231
                    // parameter but keeps its charset'language'%XX value.
                    if let Some(d) = decode_ext_value(v) {
                        return d;
                    }
                    return decode_words(v);
                }
                let v = rfc2231(params, key);
                if !v.is_empty() {
                    return v;
                }
            }
        }
        String::new()
    }

    /// The charset parameter (lower-case), us-ascii for text without one,
    /// null otherwise.
    pub(super) fn charset(&self) -> Value {
        match self.node.params.get("charset") {
            Some(c) if !c.is_empty() => Value::String(c.to_lowercase()),
            _ if self.node.typ == "text" => Value::String("us-ascii".to_string()),
            _ => Value::Null,
        }
    }

    /// The part's JMAP size: exact when the message was parsed locally (raw
    /// is set), else estimated from BODYSTRUCTURE.
    pub(super) fn size(&self, raw: Option<&RawMessage>) -> i64 {
        match raw {
            Some(rm) => {
                let data = rm
                    .sections
                    .get(&self.part_id)
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                decode_transfer(data, &self.node.encoding).0.len() as i64
            }
            None => self.decoded_size(),
        }
    }

    /// Estimates the size after removing the transfer encoding (the JMAP
    /// size) from the encoded size BODYSTRUCTURE reports. base64 padding is
    /// not visible in that size, so the estimate can be up to 2 bytes too
    /// large; being exact would cost a fetch per part on every Email/get of
    /// bodyStructure.
    pub(super) fn decoded_size(&self) -> i64 {
        let n = i64::try_from(self.node.size).unwrap_or(i64::MAX);
        match self.node.encoding.as_str() {
            "base64" => {
                let lines = n / 78; // 76 characters and CRLF
                ((n - lines * 2) * 3 / 4).max(0)
            }
            "quoted-printable" => n * 9 / 10,
            _ => n,
        }
    }

    /// Reports a text/* leaf (bodyValues are only for text parts).
    pub(super) fn is_text(&self) -> bool {
        self.node.typ == "text" && !self.multipart()
    }
}

/// Decodes a parameter left in its starred form (key*, key*0*...).
fn rfc2231(params: &std::collections::BTreeMap<String, String>, key: &str) -> String {
    if let Some(v) = params.get(&format!("{key}*")) {
        return decode_2231(v, true);
    }
    if !params.contains_key(&format!("{key}*0")) && !params.contains_key(&format!("{key}*0*")) {
        return String::new();
    }
    let mut b = String::new();
    let mut encoded = false;
    for i in 0.. {
        let n = format!("{key}*{i}");
        if let Some(v) = params.get(&format!("{n}*")) {
            if i == 0 {
                encoded = true;
            }
            b.push_str(v);
        } else if let Some(v) = params.get(&n) {
            b.push_str(v);
        } else {
            break;
        }
    }
    decode_2231(&b, encoded)
}

fn decode_2231(v: &str, encoded: bool) -> String {
    if !encoded {
        return v.to_string();
    }
    if let Some(d) = decode_ext_value(v) {
        return d;
    }
    // Not charset'language'value: keep the text after the last quote, if any.
    match v.rfind('\'') {
        Some(i) => v[i + 1..].to_string(),
        None => v.to_string(),
    }
}

/// Decodes an RFC 2231 extended value (charset'language'%XX...). None when v
/// does not have that form or names an unknown charset, so an ordinary
/// filename that happens to hold an apostrophe is left alone.
fn decode_ext_value(v: &str) -> Option<String> {
    let (charset, rest) = v.split_once('\'')?;
    if charset.is_empty() || charset.contains([' ', '\t', '%']) {
        return None;
    }
    let (lang, value) = rest.split_once('\'')?;
    if lang.contains([' ', '\t', '%']) || value.is_empty() || value.contains([' ', '\t', '\'']) {
        return None;
    }
    let raw = percent_decode(value)?;
    match charset.to_lowercase().as_str() {
        "utf-8" | "us-ascii" => return Some(super::gomime::to_valid_utf8(&raw)),
        _ => {}
    }
    charset_reader(&charset.to_lowercase(), &raw)
}

/// Undoes the %XX escapes of an RFC 2231 value ("+" is literal).
fn percent_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'%' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        if i + 2 >= b.len() {
            return None;
        }
        let hi = (b[i + 1] as char).to_digit(16)?;
        let lo = (b[i + 2] as char).to_digit(16)?;
        out.push((hi << 4 | lo) as u8);
        i += 3;
    }
    Some(out)
}

/// The message's body parts in the RFC 8621 sense: the tree, and the text /
/// html / attachment lists of §4.1.4. Parts are indices into `parts`.
#[derive(Debug, Clone, Default)]
pub(super) struct BodyLists {
    pub(super) parts: Vec<Part>,
    pub(super) tree: usize,
    pub(super) by_id: HashMap<String, usize>,
    pub(super) text_body: Vec<usize>,
    pub(super) html_body: Vec<usize>,
    pub(super) attachments: Vec<usize>,
}

impl BodyLists {
    pub(super) fn part(&self, i: usize) -> &Part {
        &self.parts[i]
    }

    pub(super) fn by_id(&self, part_id: &str) -> Option<&Part> {
        self.by_id.get(part_id).map(|&i| &self.parts[i])
    }
}

pub(super) fn build_body(root: Option<BodyPart>) -> BodyLists {
    let root = root.unwrap_or_else(|| BodyPart {
        path: "1".to_string(),
        typ: "text".to_string(),
        subtype: "plain".to_string(),
        ..BodyPart::default()
    });
    let mut bl = BodyLists::default();
    bl.tree = wrap(&mut bl, root, true);
    let mut text = Vec::new();
    let mut html = Vec::new();
    let mut attachments = Vec::new();
    parse(
        &bl.parts,
        &[bl.tree],
        "mixed",
        false,
        Some(&mut text),
        Some(&mut html),
        &mut attachments,
    );
    bl.text_body = text;
    bl.html_body = html;
    bl.attachments = attachments;
    bl
}

fn wrap(bl: &mut BodyLists, mut n: BodyPart, is_root: bool) -> usize {
    let children = std::mem::take(&mut n.parts);
    let idx = bl.parts.len();
    let multipart = n.typ == "multipart";
    let part_id = if multipart {
        String::new()
    } else {
        n.path.clone()
    };
    bl.parts.push(Part {
        node: n,
        part_id: part_id.clone(),
        root: is_root,
        children: Vec::new(),
    });
    if !multipart {
        bl.by_id.insert(part_id, idx);
    } else {
        let kids: Vec<usize> = children.into_iter().map(|c| wrap(bl, c, false)).collect();
        bl.parts[idx].children = kids;
    }
    idx
}

/// parseStructure of RFC 8621 §4.1.4. `tb` / `hb` are the lists being
/// collected; a level sets its copy to None to stop collecting into one (the
/// JavaScript's "textBody = null"), which its caller does not see.
fn parse(
    all: &[Part],
    parts: &[usize],
    multipart_type: &str,
    in_alternative: bool,
    mut tb: Option<&mut Vec<usize>>,
    mut hb: Option<&mut Vec<usize>>,
    attachments: &mut Vec<usize>,
) {
    let text_len = tb.as_ref().map(|t| t.len());
    let html_len = hb.as_ref().map(|h| h.len());
    for (i, &pi) in parts.iter().enumerate() {
        let p = &all[pi];
        let mt = p.media_type();
        let is_media = matches!(p.node.typ.as_str(), "image" | "audio" | "video");
        let is_inline = p.node.disposition != "attachment"
            && (mt == "text/plain" || mt == "text/html" || is_media)
            && (i == 0 || (multipart_type != "related" && (is_media || p.name().is_empty())));
        if p.multipart() {
            let sub = p.node.subtype.as_str();
            parse(
                all,
                &p.children,
                sub,
                in_alternative || sub == "alternative",
                tb.as_deref_mut(),
                hb.as_deref_mut(),
                attachments,
            );
        } else if is_inline {
            if multipart_type == "alternative" {
                match mt.as_str() {
                    "text/plain" => {
                        if let Some(t) = tb.as_deref_mut() {
                            t.push(pi);
                        }
                    }
                    "text/html" => {
                        if let Some(h) = hb.as_deref_mut() {
                            h.push(pi);
                        }
                    }
                    _ => attachments.push(pi),
                }
                continue;
            } else if in_alternative {
                if mt == "text/plain" {
                    hb = None;
                }
                if mt == "text/html" {
                    tb = None;
                }
            }
            if let Some(t) = tb.as_deref_mut() {
                t.push(pi);
            }
            if let Some(h) = hb.as_deref_mut() {
                h.push(pi);
            }
            if (tb.is_none() || hb.is_none()) && is_media {
                attachments.push(pi);
            }
        } else {
            attachments.push(pi);
        }
    }
    if multipart_type == "alternative"
        && let (Some(t), Some(h), Some(text_len), Some(html_len)) = (tb, hb, text_len, html_len)
    {
        // Found HTML but no text alternative (or the reverse): use the other.
        if text_len == t.len() && html_len != h.len() {
            t.extend_from_slice(&h[html_len..]);
        }
        if html_len == h.len() && text_len != t.len() {
            h.extend_from_slice(&t[text_len..]);
        }
    }
}
