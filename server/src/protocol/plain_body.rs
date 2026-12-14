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
    parts: Vec<Node>,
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

struct Parts<'a> {
    root: &'a Node,
    plain: &'a Node,
    html: Option<&'a Node>,
    attachments: Vec<&'a Node>,
}

fn token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"!#$&^_.+-".contains(&c))
}

fn validate(n: &Node, depth: usize) -> bool {
    if depth > 2
        || n.parts.len() > 8
        || !token(&n.kind)
        || !token(&n.subtype)
        || !(0..=(1_i64 << 40)).contains(&n.size)
        || !matches!(
            n.encoding.as_str(),
            "" | "7bit" | "8bit" | "binary" | "base64" | "quoted-printable"
        )
    {
        return false;
    }
    // Encoded/continued filenames need the original MIME parameter decoder.
    // Only plain display data is accepted; no filesystem use.
    if n.params.iter().chain(&n.disp_params).any(|(k, v)| {
        k.contains('*') || (matches!(k.as_str(), "name" | "filename") && v.contains("=?"))
    }) {
        return false;
    }
    if n.kind != "multipart" {
        return n.parts.is_empty();
    }
    !n.parts.is_empty() && n.parts.iter().all(|p| validate(p, depth + 1))
}

fn is_plain(n: &Node, path: &str) -> bool {
    n.path == path
        && n.kind == "text"
        && n.subtype == "plain"
        && matches!(n.disposition.as_str(), "" | "inline")
        && matches!(n.encoding.as_str(), "" | "7bit" | "8bit" | "binary")
        && matches!(charset(n).as_deref(), Some("utf-8" | "utf8" | "us-ascii"))
}
fn charset(n: &Node) -> Option<String> {
    n.params
        .get("charset")
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase())
        .or_else(|| (n.kind == "text").then(|| "us-ascii".into()))
}

fn alternative<'a>(n: &'a Node, prefix: &str) -> Option<(&'a Node, &'a Node)> {
    let [plain, html] = n.parts.as_slice() else {
        return None;
    };
    let section = |idx| {
        if prefix.is_empty() {
            format!("{idx}")
        } else {
            format!("{prefix}.{idx}")
        }
    };
    if n.kind != "multipart"
        || n.subtype != "alternative"
        || n.path != prefix
        || !is_plain(plain, &section(1))
        || html.kind != "text"
        || html.subtype != "html"
        || html.path != section(2)
        || !matches!(html.disposition.as_str(), "" | "inline")
    {
        return None;
    }
    Some((plain, html))
}

fn classify(n: &Node) -> Option<Parts<'_>> {
    if !validate(n, 0) {
        return None;
    }
    let empty = Vec::new();
    if is_plain(n, "1") {
        return Some(Parts {
            root: n,
            plain: n,
            html: None,
            attachments: empty,
        });
    }
    if let Some((plain, html)) = alternative(n, "") {
        return Some(Parts {
            root: n,
            plain,
            html: Some(html),
            attachments: empty,
        });
    }
    if n.kind != "multipart" || n.subtype != "mixed" || !n.path.is_empty() {
        return None;
    }
    let (first, other) = n.parts.split_first()?;
    let (plain, html) = if is_plain(first, "1") {
        (first, None)
    } else {
        let (plain, html) = alternative(first, "1")?;
        (plain, Some(html))
    };
    if other.iter().enumerate().any(|(i, p)| {
        p.kind == "multipart" || p.path != format!("{}", i + 2) || p.disposition != "attachment"
    }) {
        return None;
    }
    Some(Parts {
        root: n,
        plain,
        html,
        attachments: other.iter().collect(),
    })
}

fn descriptor(n: &Node, email: &str, picks: &[&str]) -> Value {
    let leaf = n.kind != "multipart";
    let name = [&n.disp_params, &n.params].iter().find_map(|params| {
        ["filename", "name"]
            .iter()
            .find_map(|&key| params.get(key).filter(|s| !s.is_empty()))
    });
    let size = if !leaf {
        0
    } else {
        match n.encoding.as_str() {
            "base64" => (n.size - (n.size / 78) * 2) * 3 / 4,
            "quoted-printable" => n.size * 9 / 10,
            _ => n.size,
        }
    };
    let mut obj = picks
        .iter()
        .filter_map(|&p| {
            let optional = |s: &str| if s.is_empty() { Value::Null } else { json!(s) };
            let value = match p {
                "partId" => {
                    if leaf {
                        json!(n.path)
                    } else {
                        Value::Null
                    }
                }
                "blobId" => {
                    if leaf {
                        json!(format!("p{email}.{}", n.path))
                    } else {
                        Value::Null
                    }
                }
                "size" => json!(size),
                "name" => json!(name),
                "type" => json!(format!("{}/{}", n.kind, n.subtype)),
                "charset" => json!(charset(n)),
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
                _ => return None,
            };
            Some((p.into(), value))
        })
        .collect::<Map<String, Value>>();
    if !leaf {
        obj.insert(
            "subParts".into(),
            Value::Array(
                n.parts
                    .iter()
                    .map(|c| descriptor(c, email, picks))
                    .collect(),
            ),
        );
    }
    Value::Object(obj)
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
    let root: Node = serde_json::from_str(structure).map_err(|_| unsupported())?;
    let parts = classify(&root).ok_or_else(unsupported)?;
    let mut out = Map::new();
    for &name in fields {
        let value = match name {
            "bodyStructure" => descriptor(parts.root, email, picks),
            "textBody" => json!([descriptor(parts.plain, email, picks)]),
            "htmlBody" => json!([descriptor(parts.html.unwrap_or(parts.plain), email, picks)]),
            "attachments" => Value::Array(
                parts
                    .attachments
                    .iter()
                    .map(|p| descriptor(p, email, picks))
                    .collect(),
            ),
            "bodyValues" => {
                let all = args["fetchAllBodyValues"] == true;
                let html = args["fetchHTMLBodyValues"] == true;
                let text = args["fetchTextBodyValues"] == true;
                if ((all || html) && parts.html.is_some())
                    || (all && parts.attachments.iter().any(|p| p.kind == "text"))
                {
                    return Err(unsupported());
                }
                let mut values = Map::new();
                if all || html || text {
                    let id = &parts.plain.path;
                    let text = source
                        .entries
                        .get(&(account.into(), email.into(), id.clone()))
                        .ok_or_else(unsupported)?;
                    let max = args["maxBodyValueBytes"].as_u64().unwrap_or(0);
                    let mut end = text.len();
                    if max > 0 && max < end as u64 {
                        end = max as usize;
                        while !text.is_char_boundary(end) {
                            end -= 1;
                        }
                    }
                    values.insert(id.clone(),json!({"value":&text[..end],"isEncodingProblem":false,"isTruncated":end<text.len()}));
                }
                Value::Object(values)
            }
            _ => continue,
        };
        out.insert(name.into(), value);
    }
    Ok(out)
}
