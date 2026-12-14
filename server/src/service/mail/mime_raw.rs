use std::collections::{BTreeMap, HashMap};

use super::gomime::{canonical_header_key, parse_media_type};
use super::headers::{header_fields, unfold};
use crate::pkg::imapc::BodyPart;

/// A message parsed locally, for servers that do not send BODYSTRUCTURE: the
/// same tree imapc builds, and every IMAP section it can name.
#[derive(Debug, Clone, Default)]
pub(super) struct RawMessage {
    pub(super) root: BodyPart,
    /// "HEADER", "<path>" (body, still encoded), "<path>.MIME".
    pub(super) sections: HashMap<String, Vec<u8>>,
}

pub(super) fn parse_raw_message(raw: &[u8]) -> RawMessage {
    let mut rm = RawMessage::default();
    let (head, body) = split_header(raw);
    rm.sections.insert("HEADER".to_string(), head.to_vec());
    rm.root = rm.parse_part(head, body, "", true);
    rm
}

fn find(h: &[u8], pat: &[u8]) -> Option<usize> {
    h.windows(pat.len()).position(|w| w == pat)
}

/// Cuts a part into its header (with the blank line) and body.
pub(super) fn split_header(b: &[u8]) -> (&[u8], &[u8]) {
    if let Some(i) = find(b, b"\r\n\r\n") {
        return (&b[..i + 4], &b[i + 4..]);
    }
    if let Some(i) = find(b, b"\n\n") {
        return (&b[..i + 2], &b[i + 2..]);
    }
    (b, &[])
}

/// Header fields by canonical name, values unfolded and trimmed.
struct MimeHeader(Vec<(String, String)>);

impl MimeHeader {
    fn parse(head: &[u8]) -> Self {
        MimeHeader(
            header_fields(head)
                .into_iter()
                .map(|f| {
                    (
                        canonical_header_key(&f.name),
                        unfold(&f.value).trim().to_string(),
                    )
                })
                .collect(),
        )
    }

    /// The first value of a field, "" when missing.
    fn get(&self, name: &str) -> &str {
        self.0
            .iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v.as_str())
    }
}

impl RawMessage {
    /// Builds the node of one part. path is its section number; the root of a
    /// single-part message is "1", of a multipart message "".
    fn parse_part(&mut self, head: &[u8], body: &[u8], path: &str, root: bool) -> BodyPart {
        let h = MimeHeader::parse(head);
        let mut ctype = h.get("Content-Type");
        if ctype.is_empty() {
            ctype = "text/plain";
        }
        let (mt, params) =
            parse_media_type(ctype).unwrap_or_else(|| ("text/plain".to_string(), BTreeMap::new()));
        let mt = mt.to_lowercase();
        let (typ, sub) = match mt.split_once('/') {
            Some((t, s)) => (t.to_string(), s.to_string()),
            None => (mt.clone(), String::new()),
        };
        let mut p = BodyPart {
            typ: typ.clone(),
            subtype: sub,
            params,
            ..BodyPart::default()
        };
        let disp = h.get("Content-Disposition");
        if !disp.is_empty()
            && let Some((d, dp)) = parse_media_type(disp)
        {
            p.disposition = d.to_lowercase();
            p.disp_params = dp;
        }
        p.id = h.get("Content-Id").to_string();
        p.description = h.get("Content-Description").to_string();
        p.location = h.get("Content-Location").to_string();
        let lang = h.get("Content-Language");
        if !lang.is_empty() {
            p.language = lang.split(',').map(|x| x.trim().to_string()).collect();
        }
        p.encoding = h.get("Content-Transfer-Encoding").trim().to_lowercase();
        let boundary = p.params.get("boundary").cloned().unwrap_or_default();
        if typ == "multipart" && !boundary.is_empty() {
            p.path = path.to_string();
            if !root {
                self.sections.insert(format!("{path}.MIME"), head.to_vec());
            }
            for (i, part) in split_multipart(body, &boundary).into_iter().enumerate() {
                let (ph, pb) = split_header(part);
                let cp = child_section(path, i + 1);
                let child = self.parse_part(ph, pb, &cp, false);
                p.parts.push(child);
            }
            return p;
        }
        let path = if root {
            "1".to_string()
        } else {
            self.sections.insert(format!("{path}.MIME"), head.to_vec());
            path.to_string()
        };
        p.size = body.len() as u64;
        self.sections.insert(path.clone(), body.to_vec());
        p.path = path;
        p
    }
}

fn child_section(parent: &str, n: usize) -> String {
    if parent.is_empty() {
        return n.to_string();
    }
    format!("{parent}.{n}")
}

/// The raw parts between the boundary lines.
fn split_multipart<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let delim = format!("--{boundary}");
    let close = format!("--{boundary}--");
    let mut parts = Vec::new();
    // The current part, as a range of body.
    let mut cur: Option<(usize, usize)> = None;
    let mut pos = 0;
    while pos < body.len() {
        let end = body[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(body.len(), |i| pos + i + 1);
        let line = &body[pos..end];
        let trimmed_len = line.len()
            - line
                .iter()
                .rev()
                .take_while(|&&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                .count();
        let trimmed = &line[..trimmed_len];
        if trimmed == delim.as_bytes() {
            if let Some((s, e)) = cur {
                parts.push(trim_eol(&body[s..e]));
            }
            cur = Some((end, end));
        } else if trimmed == close.as_bytes() {
            if let Some((s, e)) = cur {
                parts.push(trim_eol(&body[s..e]));
            }
            return parts;
        } else if let Some((_, e)) = cur.as_mut() {
            *e = end;
        }
        pos = end;
    }
    if let Some((s, e)) = cur {
        parts.push(trim_eol(&body[s..e]));
    }
    parts
}

/// Drops the line break that belongs to the next boundary line.
fn trim_eol(b: &[u8]) -> &[u8] {
    let b = b.strip_suffix(b"\n").unwrap_or(b);
    b.strip_suffix(b"\r").unwrap_or(b)
}
