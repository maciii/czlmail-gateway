use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::goaddr;
use super::gomime::{charset_decode, decode_header, to_valid_utf8};

/// One header line as sent: value is everything after the colon, folding kept
/// (RFC 8621 Raw form).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HeaderField {
    pub(super) name: String,
    pub(super) value: String,
}

/// Splits a header block into its fields, in order.
pub(super) fn header_fields(head: &[u8]) -> Vec<HeaderField> {
    let mut raw: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for line in head.split(|&b| b == b'\n') {
        if line.iter().rev().all(|&b| b == b'\r') {
            continue;
        }
        if (line[0] == b' ' || line[0] == b'\t')
            && let Some(last) = raw.last_mut()
        {
            last.1.push(b'\n');
            last.1.extend_from_slice(line);
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        raw.push((line[..colon].to_vec(), line[colon + 1..].to_vec()));
    }
    raw.into_iter()
        .map(|(name, value)| {
            let v: Vec<u8> = value.into_iter().filter(|&b| b != b'\r').collect();
            let mut crlf = Vec::with_capacity(v.len() + 8);
            for b in v {
                if b == b'\n' {
                    crlf.push(b'\r');
                }
                crlf.push(b);
            }
            let value = to_valid_utf8(&crlf)
                .trim_end_matches(['\r', '\n'])
                .to_string();
            HeaderField {
                name: to_valid_utf8(&name).trim().to_string(),
                value,
            }
        })
        .collect()
}

/// Removes folding line breaks.
pub(super) fn unfold(s: &str) -> String {
    s.replace("\r\n", "").replace('\n', "")
}

/// Decodes RFC 2047 encoded words; with an unknown charset the text stays as is.
pub(super) fn decode_words(s: &str) -> String {
    match decode_header(s.as_bytes()) {
        Ok(d) => to_valid_utf8(&d),
        Err(_) => s.to_string(),
    }
}

/// Converts text in a charset to UTF-8 bytes; None for an unknown charset.
pub(super) fn charset_reader(charset: &str, input: &[u8]) -> Option<String> {
    charset_decode(charset, input)
}

/// A parsed "header:{name}[:as{Form}][:all]" property.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HeaderProp {
    /// Lower-case.
    pub(super) name: String,
    /// Raw, Text, Addresses, GroupedAddresses, MessageIds, Date, URLs.
    pub(super) form: String,
    pub(super) all: bool,
}

const HEADER_FORMS: [&str; 7] = [
    "Raw",
    "Text",
    "Addresses",
    "GroupedAddresses",
    "MessageIds",
    "Date",
    "URLs",
];

pub(super) fn parse_header_prop(p: &str) -> Option<HeaderProp> {
    let rest = p.strip_prefix("header:")?;
    if rest.is_empty() {
        return None;
    }
    let mut parts = rest.split(':');
    let mut hp = HeaderProp {
        name: parts.next().unwrap_or("").to_lowercase(),
        form: "Raw".to_string(),
        all: false,
    };
    for x in parts {
        if x == "all" && !hp.all {
            hp.all = true;
        } else if let Some(form) = x.strip_prefix("as")
            && HEADER_FORMS.contains(&form)
            && hp.form == "Raw"
            && !hp.all
        {
            hp.form = form.to_string();
        } else {
            return None;
        }
    }
    if !valid_field_name(&hp.name) {
        return None;
    }
    Some(hp)
}

impl HeaderProp {
    /// The property's value from a header block.
    pub(super) fn value(&self, fields: &[HeaderField]) -> Value {
        let mut vals: Vec<Value> = fields
            .iter()
            .filter(|f| f.name.eq_ignore_ascii_case(&self.name))
            .map(|f| convert_header(&f.value, &self.form))
            .collect();
        if self.all {
            return Value::Array(vals);
        }
        // The last instance (RFC 8621 §4.1.3).
        vals.pop().unwrap_or(Value::Null)
    }
}

/// RFC 5322 ftext: printable ASCII except the colon.
pub(super) fn valid_field_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|c| (33..=126).contains(&c) && c != b':')
}

/// Reports a raw header value whose line breaks are all folds (CRLF followed
/// by a blank), so it cannot start a new header field.
pub(super) fn valid_folded(v: &str) -> bool {
    let b = v.as_bytes();
    for i in 0..b.len() {
        match b[i] {
            b'\r' => {
                if i + 2 >= b.len() || b[i + 1] != b'\n' || (b[i + 2] != b' ' && b[i + 2] != b'\t')
                {
                    return false;
                }
            }
            b'\n' => {
                if i == 0 || b[i - 1] != b'\r' {
                    return false;
                }
            }
            0 => return false,
            _ => {}
        }
    }
    true
}

/// An RFC 8621 EmailAddress.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct EmailAddress {
    #[serde(default)]
    pub(super) name: Option<String>,
    #[serde(default)]
    pub(super) email: String,
}

fn convert_header(raw: &str, form: &str) -> Value {
    match form {
        "Text" => Value::String(decode_words(&unfold(raw)).trim().to_string()),
        "Addresses" => json!(parse_addresses(raw)),
        "GroupedAddresses" => json!([{"name": null, "addresses": parse_addresses(raw)}]),
        "MessageIds" => {
            let ids = msg_ids(&unfold(raw));
            if ids.is_empty() {
                Value::Null
            } else {
                json!(ids)
            }
        }
        "Date" => match goaddr::parse_date(unfold(raw).trim()) {
            Some(d) => Value::String(d.rfc3339()),
            None => Value::Null,
        },
        "URLs" => {
            let urls = angle_items(&unfold(raw));
            if urls.is_empty() {
                Value::Null
            } else {
                json!(urls)
            }
        }
        _ => Value::String(raw.to_string()),
    }
}

/// The address list of a header value, leniently: when the list does not
/// parse, every comma-separated item that does is kept.
pub(super) fn parse_addresses(raw: &str) -> Vec<EmailAddress> {
    let unfolded = unfold(raw);
    let v = unfolded.trim();
    if v.is_empty() {
        return Vec::new();
    }
    let list = goaddr::parse_list(v).unwrap_or_else(|_| {
        v.split(',')
            .filter_map(|item| goaddr::parse_single(item.trim()).ok())
            .collect()
    });
    list.into_iter()
        .map(|a| EmailAddress {
            name: (!a.name.is_empty()).then(|| goaddr::name_text(&a.name)),
            email: a.address,
        })
        .collect()
}

/// Every `<…>` item without blanks inside (Message-IDs, URLs).
fn angle_items(s: &str) -> Vec<String> {
    let blank = |c: char| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0c');
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(open) = rest.find('<') {
        let after = &rest[open + 1..];
        let end = after
            .find(|c: char| c == '<' || c == '>' || blank(c))
            .unwrap_or(after.len());
        if end > 0 && after[end..].starts_with('>') {
            out.push(after[..end].to_string());
            rest = &after[end + 1..];
        } else {
            rest = &after[end..];
        }
    }
    out
}

pub(super) fn msg_ids(s: &str) -> Vec<String> {
    angle_items(s)
}

/// An RFC 8621 EmailHeader.
#[derive(Debug, Clone, Serialize)]
pub(super) struct HeaderJson {
    pub(super) name: String,
    pub(super) value: String,
}

pub(super) fn headers_json(fields: &[HeaderField]) -> Vec<HeaderJson> {
    fields
        .iter()
        .map(|f| HeaderJson {
            name: f.name.clone(),
            value: f.value.clone(),
        })
        .collect()
}
