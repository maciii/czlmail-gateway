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
    cache: BTreeMap<String,super::cached_mail::OwnedRead>,
    bytes: usize,
}
impl PlainSections {
    pub(super) fn mount_cache(&mut self,account:String,reader:super::cached_mail::OwnedRead){
        self.cache.insert(account,reader);
    }
    pub(super) fn has_cache(&self,account:&str)->bool{self.cache.contains_key(account)}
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

/// RFC 8621 grouping of a decoded BODYSTRUCTURE tree. The Go methods
/// stop collecting into selected text/HTML lists locally inside alternatives.
struct Views<'a>{text:Vec<&'a Node>,html:Vec<&'a Node>,attachments:Vec<&'a Node>}
fn stored_name(n:&Node)->Option<&String>{
    [&n.disp_params,&n.params].iter().find_map(|p|
        ["filename","name","filename*","name*"].iter().find_map(|k|p.get(*k).filter(|v|!v.is_empty())))
}
fn collect_views<'a>(nodes:&'a [Node],kind:&str,alternative:bool,
    mut use_text:bool,mut use_html:bool,out:&mut Views<'a>){
    let old_text=out.text.len();
    let old_html=out.html.len();
    for (i,p) in nodes.iter().enumerate(){
        let media=matches!(p.kind.as_str(),"audio"|"image"|"video");
        let plain=p.kind=="text"&&p.subtype=="plain";
        let html=p.kind=="text"&&p.subtype=="html";
        let inline=p.disposition!="attachment"&&(plain||html||media)&&
            (i==0||(kind!="related"&&(media||stored_name(p).is_none())));
        if p.kind=="multipart"{
            collect_views(&p.parts,&p.subtype,alternative||p.subtype=="alternative",use_text,use_html,out);
        }else if inline{
            if kind=="alternative"{
                if plain&&use_text{out.text.push(p);}
                else if html&&use_html{out.html.push(p);}
                else if !plain&&!html{out.attachments.push(p);}
                continue;
            }
            if alternative{
                if plain{use_html=false;}
                if html{use_text=false;}
            }
            if use_text{out.text.push(p);}
            if use_html{out.html.push(p);}
            if (!use_text||!use_html)&&media{out.attachments.push(p);}
        }else{out.attachments.push(p);}
    }
    if kind=="alternative"&&use_text&&use_html{
        if old_text==out.text.len()&&old_html!=out.html.len(){out.text.extend_from_slice(&out.html[old_html..]);}
        if old_html==out.html.len()&&old_text!=out.text.len(){out.html.extend_from_slice(&out.text[old_text..]);}
    }
}
fn decoded_cached_text(bytes:Vec<u8>,n:&Node)->(String,bool){
    let cs=charset(n).unwrap_or_default();
    match cs.as_str(){
        ""|"utf8"|"utf-8"=>{
            let problem=std::str::from_utf8(&bytes).is_err();
            (String::from_utf8_lossy(&bytes).into_owned(),problem)
        }
        "ascii"|"us-ascii"=>{
            let problem=!bytes.is_ascii();
            (bytes.into_iter().map(|b|if b.is_ascii(){char::from(b)}else{'\u{fffd}'}).collect(),problem)
        }
        "latin1"|"latin-1"|"iso-8859-1"=>(bytes.into_iter().map(char::from).collect(),false),
        _=>(String::from_utf8_lossy(&bytes).into_owned(),true),
    }
}
fn render_cache(
    source:&super::cached_mail::OwnedRead,email:&str,root:&Node,
    fields:&std::collections::HashSet<&str>,picks:&[&str],args:&Value,
    remaining:&mut usize,
)->Result<Map<String,Value>,Value>{
    let mut views=Views{text:Vec::new(),html:Vec::new(),attachments:Vec::new()};
    collect_views(std::slice::from_ref(root),"mixed",false,true,true,&mut views);
    let descriptors=|nodes:&[&Node]|Value::Array(nodes.iter().map(|n|descriptor(n,email,picks)).collect());
    let mut out=Map::new();
    for &name in fields{
        let value=match name{
            "bodyStructure"=>descriptor(root,email,picks),
            "textBody"=>descriptors(&views.text),
            "htmlBody"=>descriptors(&views.html),
            "attachments"=>descriptors(&views.attachments),
            "bodyValues"=>{
                let mut selected=BTreeMap::new();
                let (all,want_text,want_html)=(args["fetchAllBodyValues"]==true,
                    args["fetchTextBodyValues"]==true,args["fetchHTMLBodyValues"]==true);
                if all{
                    let mut todo=vec![root];
                    while let Some(n)=todo.pop(){
                        if n.kind=="text"{selected.insert(n.path.as_str(),n);}
                        todo.extend(&n.parts);
                    }
                }else{
                    if want_text{selected.extend(views.text.iter().copied().filter(|n|n.kind=="text").map(|n|(n.path.as_str(),n)));}
                    if want_html{selected.extend(views.html.iter().copied().filter(|n|n.kind=="text").map(|n|(n.path.as_str(),n)));}
                }
                let mut values=Map::new();
                let now:chrono::DateTime<chrono::Utc>=std::time::SystemTime::now().into();
                for (path,node) in selected{
                    if *remaining==0{return Err(json!({"type":"requestTooLarge"}));}
                    let bytes=source.open_body_value(&format!("p{email}.{path}"),now.clone())
                        .map_err(|_|json!({"type":"serverUnavailable"}))?;
                    let (text,problem)=decoded_cached_text(bytes,node);
                    *remaining=remaining.checked_sub(text.len()).ok_or_else(||json!({"type":"requestTooLarge"}))?;
                    let req=args["maxBodyValueBytes"].as_u64().and_then(|n|usize::try_from(n).ok()).unwrap_or(0);
                    let mut end=if req>0{req.min(text.len())}else{text.len()};
                    while !text.is_char_boundary(end){end-=1;}
                    values.insert(path.into(),json!({"value":&text[..end],
                        "isEncodingProblem":problem,"isTruncated":end<text.len()}));
                }
                Value::Object(values)
            }
            _=>continue,
        };
        out.insert(name.into(),value);
    }
    Ok(out)
}

fn validate_cached(n:&Node,depth:usize,budget:&mut usize,paths:&mut std::collections::BTreeSet<String>)->bool{
    if *budget==0||depth>12||n.parts.len()>64||!token(&n.kind)||!token(&n.subtype)||
        !(0..=(1_i64<<40)).contains(&n.size){return false;}
    *budget-=1;
    if n.kind=="multipart"{
        !n.parts.is_empty()&&n.parts.iter().all(|c|validate_cached(c,depth+1,budget,paths))
    }else{
        n.parts.is_empty()&&!n.path.is_empty()&&n.path.len()<=72&&
            n.path.split('.').all(|p|!p.is_empty()&&p.bytes().all(|b|b.is_ascii_digit()))&&paths.insert(n.path.clone())
    }
}

pub(super) fn project(
    source: &PlainSections,
    account: &str,
    email: &str,
    structure: &str,
    fields: &std::collections::HashSet<&str>,
    picks: &[&str],
    args: &Value,
    pot:&mut usize,
) -> Result<Map<String, Value>, Value> {
    let cache=source.cache.get(account);
    if structure.len() > if cache.is_some(){256*1024}else{16*1024} {
        return Err(unsupported());
    }
    let root: Node = serde_json::from_str(structure).map_err(|_| unsupported())?;
    if let Some(cache)=cache{
        let mut cap=512;
        if !validate_cached(&root,0,&mut cap,&mut std::collections::BTreeSet::new()){
            return Err(unsupported());
        }
        return render_cache(cache,email,&root,fields,picks,args,pot);
    }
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
