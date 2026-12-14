use std::collections::{BTreeMap, HashMap, HashSet};

use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::blob::{blob_id_message, blob_id_part};
use super::body::{BODY_PART_DEFAULTS, BODY_PART_PROPERTIES, BodyLists};
use super::common::{GetArgs, check_ids, de_null, keyword_set, nullable, resolve_id};
use super::headers::{EmailAddress, HeaderProp, header_fields, headers_json, parse_header_prop};
use super::message::{
    Message, decode_charset, decode_transfer_owned, load_messages, message_gone, truncate_utf8,
};
use super::{Account, Error, Service};
use crate::pkg::jmapserver::{Call, MAX_OBJECTS_IN_GET, MethodError};
use crate::service::mailindex::{TYPE_EMAIL, decode_addresses, decode_strings};

pub(super) const EMAIL_PROPERTIES: &[&str] = &[
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
    "messageId",
    "inReplyTo",
    "references",
    "sender",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "subject",
    "sentAt",
    "hasAttachment",
    "preview",
    "headers",
    "bodyStructure",
    "bodyValues",
    "textBody",
    "htmlBody",
    "attachments",
];

const EMAIL_DEFAULTS: &[&str] = &[
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
    "messageId",
    "inReplyTo",
    "references",
    "sender",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "subject",
    "sentAt",
    "hasAttachment",
    "preview",
    "bodyValues",
    "textBody",
    "htmlBody",
    "attachments",
];

/// Email/get's arguments (RFC 8621 §4.2).
#[derive(Debug, Default, Deserialize)]
pub(super) struct EmailGetArgs {
    #[serde(flatten)]
    get: GetArgs,
    #[serde(rename = "bodyProperties", default)]
    body_properties: Option<Vec<String>>,
    #[serde(rename = "fetchTextBodyValues", default, deserialize_with = "de_null")]
    fetch_text_body_values: bool,
    #[serde(rename = "fetchHTMLBodyValues", default, deserialize_with = "de_null")]
    fetch_html_body_values: bool,
    #[serde(rename = "fetchAllBodyValues", default, deserialize_with = "de_null")]
    fetch_all_body_values: bool,
    #[serde(rename = "maxBodyValueBytes", default, deserialize_with = "de_null")]
    max_body_value_bytes: i64,
}

/// A validated properties list: plain names and header:* forms.
#[derive(Debug, Default)]
pub(super) struct PropSet {
    names: HashSet<String>,
    /// header:* properties as requested.
    headers: Vec<String>,
    parsed: HashMap<String, HeaderProp>,
}

impl PropSet {
    pub(super) fn has(&self, name: &str) -> bool {
        self.names.contains(name)
    }
}

pub(super) fn parse_props(
    req: Option<&Vec<String>>,
    known: &[&str],
    defaults: &[&str],
    always: &str,
) -> Result<PropSet, MethodError> {
    let list: Vec<String> = match req {
        Some(r) => r.clone(),
        None => defaults.iter().map(|s| (*s).to_string()).collect(),
    };
    let mut ps = PropSet::default();
    for p in list {
        if p.starts_with("header:") {
            let Some(hp) = parse_header_prop(&p) else {
                return Err(MethodError::invalid_arguments(format!(
                    "invalid header property {p:?}"
                )));
            };
            if !ps.parsed.contains_key(&p) {
                ps.headers.push(p.clone());
                ps.parsed.insert(p, hp);
            }
            continue;
        }
        if !known.contains(&p.as_str()) {
            return Err(MethodError::invalid_arguments(format!(
                "unknown property {p:?}"
            )));
        }
        ps.names.insert(p);
    }
    if !always.is_empty() {
        ps.names.insert(always.to_string());
    }
    Ok(ps)
}

/// Builds Email objects for one Email/get.
struct Getter<'a> {
    s: &'a Service,
    a: &'a Account,
    props: &'a PropSet,
    bprops: &'a PropSet,
    args: &'a EmailGetArgs,
}

impl Getter<'_> {
    fn needs_body(&self) -> bool {
        let p = self.props;
        p.has("bodyStructure")
            || p.has("textBody")
            || p.has("htmlBody")
            || p.has("attachments")
            || p.has("bodyValues")
    }

    fn needs_header(&self) -> bool {
        self.props.has("headers") || !self.props.headers.is_empty()
    }
}

impl Service {
    pub(super) async fn email_get(&self, call: Call) -> Result<Value, Error> {
        let args: EmailGetArgs = call.decode()?;
        check_ids(args.get.ids.as_ref())?;
        if args.max_body_value_bytes < 0 {
            return Err(
                MethodError::invalid_arguments("maxBodyValueBytes must not be negative").into(),
            );
        }
        let props = parse_props(
            args.get.properties.as_ref(),
            EMAIL_PROPERTIES,
            EMAIL_DEFAULTS,
            "id",
        )?;
        let bprops = parse_props(
            args.body_properties.as_ref(),
            BODY_PART_PROPERTIES,
            BODY_PART_DEFAULTS,
            "",
        )?;
        let a = self.open(&call, &args.get.account_id)?;
        let state = a.state(TYPE_EMAIL);
        // Resolved ids, and the ids as the client wrote them.
        let mut ids: Vec<String> = Vec::new();
        let mut requested: Vec<String> = Vec::new();
        match &args.get.ids {
            None => {
                // "All" is bounded by maxObjectsInGet: the newest emails.
                ids = sqlx::query_scalar(
                    "SELECT id FROM emails WHERE orphaned_from = '' ORDER BY received_at DESC LIMIT ?",
                )
                .bind(MAX_OBJECTS_IN_GET as i64)
                .fetch_all(a.idx.db())
                .await?;
                requested.clone_from(&ids);
            }
            Some(list) => {
                // Deduplicate after resolving: "#draft" and the draft's id are
                // one email, built once.
                let mut seen = HashSet::new();
                for id in list {
                    let (real, _) = resolve_id(&call, id);
                    if seen.insert(real.clone()) {
                        ids.push(real);
                        requested.push(id.clone());
                    }
                }
            }
        }
        let mut msgs = load_messages(a.idx.db(), &ids).await?;
        let g = Getter {
            s: self,
            a: &a,
            props: &props,
            bprops: &bprops,
            args: &args,
        };
        let upstream_needed = g.needs_header()
            || props.has("bodyValues")
                && (args.fetch_all_body_values
                    || args.fetch_html_body_values
                    || args.fetch_text_body_values)
            || g.needs_body() && (bprops.has("headers") || !bprops.headers.is_empty());
        if upstream_needed && !msgs.is_empty() {
            a.online()?;
        }
        let slots: Vec<Option<Message>> = ids.iter().map(|id| msgs.remove(id)).collect();
        let results: Vec<Option<Result<Map<String, Value>, Error>>> = stream::iter(slots)
            .map(|slot| {
                let g = &g;
                async move {
                    let mut m = slot?;
                    Some(g.build(&mut m).await)
                }
            })
            .buffered(4)
            .collect()
            .await;
        let mut list = Vec::new();
        let mut not_found = Vec::new();
        for (i, r) in results.into_iter().enumerate() {
            match r {
                None => not_found.push(requested[i].clone()),
                Some(Ok(o)) => list.push(Value::Object(o)),
                Some(Err(Error::Upstream(e))) if message_gone(&e) => {
                    not_found.push(requested[i].clone())
                }
                Some(Err(e)) => return Err(e),
            }
        }
        Ok(json!({"accountId": a.id, "state": state, "list": list, "notFound": not_found}))
    }
}

/// The index-only properties of an email (everything but headers and body).
pub(super) fn index_object(props: &PropSet, m: &Message) -> Map<String, Value> {
    let r = &m.row;
    let mut o = Map::new();
    o.insert("id".to_string(), Value::String(r.id.clone()));
    let mut put = |name: &str, v: &dyn Fn() -> Value| {
        if props.has(name) {
            o.insert(name.to_string(), v());
        }
    };
    put("blobId", &|| Value::String(blob_id_message(&r.id)));
    put("threadId", &|| Value::String(r.thread_id.clone()));
    put("mailboxIds", &|| {
        let mb: BTreeMap<&str, bool> = m.mailboxes.iter().map(|id| (id.as_str(), true)).collect();
        json!(mb)
    });
    put("keywords", &|| {
        let k: BTreeMap<String, bool> = keyword_set(&r.keywords).into_iter().collect();
        json!(k)
    });
    put("size", &|| json!(r.size));
    put("receivedAt", &|| {
        Value::String(r.received_at.format("%Y-%m-%dT%H:%M:%SZ").to_string())
    });
    put("messageId", &|| {
        if r.message_id.is_empty() {
            Value::Null
        } else {
            json!([r.message_id])
        }
    });
    put("inReplyTo", &|| strings_or_null(&r.in_reply_to));
    put("references", &|| strings_or_null(&r.references));
    put("sender", &|| addresses_or_null(&r.sender));
    put("from", &|| addresses_or_null(&r.from));
    put("to", &|| addresses_or_null(&r.to));
    put("cc", &|| addresses_or_null(&r.cc));
    put("bcc", &|| addresses_or_null(&r.bcc));
    put("replyTo", &|| addresses_or_null(&r.reply_to));
    put("subject", &|| Value::String(r.subject.clone()));
    put("sentAt", &|| match &r.sent_at {
        Some(t) => Value::String(t.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
        None => Value::Null,
    });
    put("hasAttachment", &|| Value::Bool(r.has_attachment));
    put("preview", &|| Value::String(r.preview.clone()));
    o
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(super) struct BodyValue {
    #[serde(default, deserialize_with = "de_null")]
    pub(super) value: String,
    #[serde(rename = "isEncodingProblem", default, deserialize_with = "de_null")]
    pub(super) is_encoding_problem: bool,
    #[serde(rename = "isTruncated", default, deserialize_with = "de_null")]
    pub(super) is_truncated: bool,
}

impl Getter<'_> {
    /// Makes one Email object.
    async fn build(&self, m: &mut Message) -> Result<Map<String, Value>, Error> {
        let p = self.props;
        let mut o = index_object(p, m);
        if self.needs_header() {
            let head = self.s.read_section(self.a, m, "HEADER", 0).await?;
            let fields = header_fields(&head);
            if p.has("headers") {
                o.insert("headers".to_string(), json!(headers_json(&fields)));
            }
            for name in &p.headers {
                if let Some(hp) = p.parsed.get(name) {
                    o.insert(name.clone(), hp.value(&fields));
                }
            }
        }
        if !self.needs_body() {
            return Ok(o);
        }
        self.s.structure(self.a, m).await?;
        let m: &Message = m;
        let Some(bl) = m.body.as_ref() else {
            return Ok(o);
        };
        if p.has("bodyStructure") {
            let v = self.part_object(m, bl, bl.tree).await?;
            o.insert("bodyStructure".to_string(), Value::Object(v));
        }
        for (name, parts) in [
            ("textBody", &bl.text_body),
            ("htmlBody", &bl.html_body),
            ("attachments", &bl.attachments),
        ] {
            if p.has(name) {
                let mut out = Vec::with_capacity(parts.len());
                for &pt in parts {
                    out.push(Value::Object(self.part_object(m, bl, pt).await?));
                }
                o.insert(name.to_string(), Value::Array(out));
            }
        }
        if p.has("bodyValues") {
            let values = self.body_values(m, bl).await?;
            o.insert("bodyValues".to_string(), json!(values));
        }
        Ok(o)
    }

    async fn body_values(
        &self,
        m: &Message,
        bl: &BodyLists,
    ) -> Result<BTreeMap<String, BodyValue>, Error> {
        let mut out = BTreeMap::new();
        let mut want: Vec<usize> = Vec::new();
        if self.args.fetch_all_body_values {
            let mut all: Vec<usize> = bl.by_id.values().copied().collect();
            all.sort_unstable();
            want = all;
        } else {
            if self.args.fetch_text_body_values {
                want.extend_from_slice(&bl.text_body);
            }
            if self.args.fetch_html_body_values {
                want.extend_from_slice(&bl.html_body);
            }
        }
        for pi in want {
            let pt = bl.part(pi);
            if !pt.is_text() || out.contains_key(&pt.part_id) {
                continue;
            }
            let data = self.s.read_section(self.a, m, &pt.part_id, 0).await?;
            let (dec, p1) = decode_transfer_owned(data, pt.node.encoding.clone())
                .await
                .map_err(|e| Error::Other(Box::new(e)))?;
            let cs = match pt.charset() {
                Value::String(s) => s,
                _ => String::new(),
            };
            let (text, p2) = decode_charset(&dec, &cs);
            let mut v = BodyValue {
                value: text,
                is_encoding_problem: p1 || p2,
                is_truncated: false,
            };
            let max = self.args.max_body_value_bytes;
            if max > 0 && v.value.len() as i64 > max {
                v.value = truncate_utf8(&v.value, max as usize);
                v.is_truncated = true;
            }
            out.insert(pt.part_id.clone(), v);
        }
        Ok(out)
    }

    /// One EmailBodyPart with the requested bodyProperties. A multipart node
    /// always carries subParts, so clients can walk the tree.
    async fn part_object(
        &self,
        m: &Message,
        bl: &BodyLists,
        root: usize,
    ) -> Result<Map<String, Value>, Error> {
        // Depth first without recursion: each frame is a node and the
        // objects of the children done so far.
        struct Frame {
            idx: usize,
            obj: Map<String, Value>,
            subs: Vec<Value>,
            next: usize,
        }
        let mut stack = vec![Frame {
            idx: root,
            obj: self.part_fields(m, bl, root).await?,
            subs: Vec::new(),
            next: 0,
        }];
        loop {
            let Some(top) = stack.last_mut() else {
                return Ok(Map::new());
            };
            let pt = bl.part(top.idx);
            if pt.multipart() && top.next < pt.children.len() {
                let c = pt.children[top.next];
                top.next += 1;
                let obj = self.part_fields(m, bl, c).await?;
                stack.push(Frame {
                    idx: c,
                    obj,
                    subs: Vec::new(),
                    next: 0,
                });
                continue;
            }
            let Some(mut done) = stack.pop() else {
                return Ok(Map::new());
            };
            if bl.part(done.idx).multipart() {
                done.obj
                    .insert("subParts".to_string(), Value::Array(done.subs));
            }
            match stack.last_mut() {
                Some(parent) => parent.subs.push(Value::Object(done.obj)),
                None => return Ok(done.obj),
            }
        }
    }

    /// The properties of one part, without subParts.
    async fn part_fields(
        &self,
        m: &Message,
        bl: &BodyLists,
        pi: usize,
    ) -> Result<Map<String, Value>, Error> {
        let bp = self.bprops;
        let pt = bl.part(pi);
        let mut o = Map::new();
        let leaf = !pt.multipart();
        let mut put = |name: &str, v: &dyn Fn() -> Value| {
            if bp.has(name) {
                o.insert(name.to_string(), v());
            }
        };
        put("partId", &|| nullable(&pt.part_id));
        put("blobId", &|| {
            if leaf {
                Value::String(blob_id_part(&m.row.id, &pt.part_id))
            } else {
                Value::Null
            }
        });
        put("size", &|| {
            if leaf {
                json!(pt.size(m.raw.as_ref()))
            } else {
                json!(0)
            }
        });
        put("name", &|| nullable(&pt.name()));
        put("type", &|| Value::String(pt.media_type()));
        put("charset", &|| pt.charset());
        put("disposition", &|| nullable(&pt.node.disposition));
        put("cid", &|| {
            nullable(pt.node.id.trim().trim_matches(|c| c == '<' || c == '>'))
        });
        put("language", &|| {
            if pt.node.language.is_empty() {
                Value::Null
            } else {
                json!(pt.node.language)
            }
        });
        put("location", &|| nullable(&pt.node.location));
        if bp.has("headers") || !bp.headers.is_empty() {
            let head = self
                .s
                .read_section(self.a, m, &pt.header_section(), 0)
                .await?;
            // The root part's header is the message's.
            let fields = header_fields(&head);
            if bp.has("headers") {
                o.insert("headers".to_string(), json!(headers_json(&fields)));
            }
            for name in &bp.headers {
                if let Some(hp) = bp.parsed.get(name) {
                    o.insert(name.clone(), hp.value(&fields));
                }
            }
        }
        Ok(o)
    }
}

fn strings_or_null(js: &str) -> Value {
    let l = decode_strings(js);
    if l.is_empty() {
        return Value::Null;
    }
    json!(l)
}

fn addresses_or_null(js: &str) -> Value {
    let l = decode_addresses(js);
    if l.is_empty() {
        return Value::Null;
    }
    let out: Vec<EmailAddress> = l
        .into_iter()
        .map(|a| EmailAddress {
            name: (!a.name.is_empty()).then_some(a.name),
            email: a.email,
        })
        .collect();
    json!(out)
}

#[cfg(test)]
impl Service {
    /// Builds one Email object with Email/get arguments, outside a call.
    pub(super) async fn build_email_for_test(
        &self,
        a: &Account,
        m: &mut Message,
        args: Value,
    ) -> Result<Map<String, Value>, Error> {
        let args: EmailGetArgs =
            serde_json::from_value(args).map_err(|e| Error::Other(Box::new(e)))?;
        let props = parse_props(
            args.get.properties.as_ref(),
            EMAIL_PROPERTIES,
            EMAIL_DEFAULTS,
            "id",
        )?;
        let bprops = parse_props(
            args.body_properties.as_ref(),
            BODY_PART_PROPERTIES,
            BODY_PART_DEFAULTS,
            "",
        )?;
        let g = Getter {
            s: self,
            a,
            props: &props,
            bprops: &bprops,
            args: &args,
        };
        g.build(m).await
    }
}
