//! Explicit plain body projection over trusted memory. No filesystem,
//! MIME/HTML parser, transfer decoder, downloader or provider is installed.
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

type Key = (String, String, String);
const MAX_SECTION: usize = 64 * 1024;
const MAX_TOTAL: usize = 256 * 1024;
const MAX_ENTRIES: usize = 32;

#[derive(Default)]
pub struct PlainSections {
    entries: BTreeMap<Key, String>,
    bytes: usize,
}
impl PlainSections {
    /// Accepts caller-owned decoded UTF-8 text only for the supported unencoded
    /// section. Identifiers are opaque map keys; none become paths or URLs.
    pub fn insert(&mut self, account: &str, email: &str, section: &str, data: String) -> bool {
        if [account, email, section]
            .iter()
            .any(|s| s.is_empty() || s.len() > 128)
            || data.len() > MAX_SECTION
        {
            return false;
        }
        let key = (account.into(), email.into(), section.into());
        if self.entries.len() >= MAX_ENTRIES
            || self.entries.contains_key(&key)
            || self.bytes + data.len() > MAX_TOTAL
        {
            return false;
        }
        self.bytes += data.len();
        self.entries.insert(key, data);
        true
    }
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Node {
    path: String,
    #[serde(rename = "type")]
    kind: String,
    subtype: String,
    params: BTreeMap<String, String>,
    disp_params: BTreeMap<String, String>,
    encoding: String,
    size: i64,
    disposition: String,
    id: String,
    language: Vec<String>,
    location: String,
    parts: Vec<Option<Value>>,
}

const DEFAULTS: &[&str] = &[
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
fn unsupported() -> Value {
    json!({"type":"unknownMethod"})
}
fn invalid(name: &str) -> Value {
    json!({"type":"invalidArguments","description":format!("unknown property {name:?}")})
}

pub(super) fn properties(args: &Value) -> Result<Vec<&str>, Value> {
    let Value::Array(raw) = &args["bodyProperties"] else {
        return if args["bodyProperties"].is_null() {
            Ok(DEFAULTS.to_vec())
        } else {
            Err(unsupported())
        };
    };
    raw.iter()
        .map(|p| {
            let name = p.as_str().ok_or_else(unsupported)?;
            if name == "headers" || name.starts_with("header:") {
                return Err(unsupported());
            }
            if DEFAULTS.contains(&name) || name == "subParts" {
                Ok(name)
            } else {
                Err(invalid(name))
            }
        })
        .collect()
}

pub(super) fn project(
    source: &PlainSections,
    account: &str,
    email: &str,
    structure: &str,
    fields: &std::collections::HashSet<&str>,
    picks: &[&str],
    args: &Value,
) -> Result<Map<String, Value>, Value> {
    if structure.len() > 16 * 1024 {
        return Err(unsupported());
    }
    let n: Node = serde_json::from_str(structure).map_err(|_| unsupported())?;
    if n.kind != "text"
        || n.subtype != "plain"
        || n.path != "1"
        || !n.parts.is_empty()
        || !matches!(n.disposition.as_str(), "" | "inline")
        || n.size < 0
        || !matches!(n.encoding.as_str(), "" | "7bit" | "8bit" | "binary")
        || !n.disp_params.is_empty()
        || n.params.keys().any(|k| k != "charset")
    {
        return Err(unsupported());
    }
    let charset = n
        .params
        .get("charset")
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase())
        .unwrap_or("us-ascii".into());
    if !matches!(charset.as_str(), "utf-8" | "utf8" | "us-ascii") {
        return Err(unsupported());
    }
    let descriptor = picks
        .iter()
        .filter_map(|&p| {
            let optional = |s: &str| if s.is_empty() { Value::Null } else { json!(s) };
            let value = match p {
                "partId" => json!(n.path),
                "blobId" => json!(format!("p{email}.{}", n.path)),
                "size" => json!(n.size),
                "name" => Value::Null,
                "type" => json!("text/plain"),
                "charset" => json!(charset),
                "disposition" => optional(&n.disposition),
                "cid" => optional(n.id.trim().trim_matches(|c| c == '<' || c == '>')),
                "language" => {
                    if n.language.is_empty() {
                        Value::Null
                    } else {
                        json!(n.language)
                    }
                }
                "location" => optional(&n.location),
                _ => return None, // a leaf has no subParts
            };
            Some((p.into(), value))
        })
        .collect::<Map<String, Value>>();
    let mut out = Map::new();
    for &name in fields {
        match name {
            "bodyStructure" => {
                out.insert(name.into(), json!(descriptor));
            }
            // For a single inline leaf legacy Go returns it in both views;
            // we only expose the explicit plaintext selector in this slice.
            "textBody" => {
                out.insert(name.into(), json!([descriptor]));
            }
            "attachments" => {
                out.insert(name.into(), json!([]));
            }
            "bodyValues" => {
                let mut values = Map::new();
                if args["fetchTextBodyValues"] == true
                    || args["fetchAllBodyValues"] == true
                    || args["fetchHTMLBodyValues"] == true
                {
                    let text = source
                        .entries
                        .get(&(account.into(), email.into(), n.path.clone()))
                        .ok_or_else(unsupported)?;
                    let max = args["maxBodyValueBytes"].as_u64().unwrap_or(0);
                    let mut end = text.len();
                    if max > 0 && max < end as u64 {
                        end = max as usize;
                        while !text.is_char_boundary(end) {
                            end -= 1;
                        }
                    }
                    values.insert(n.path.clone(),json!({"value":&text[..end],"isEncodingProblem":false,"isTruncated":end<text.len()}));
                }
                out.insert(name.into(), Value::Object(values));
            }
            _ => {}
        }
    }
    Ok(out)
}
