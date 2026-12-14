use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::client::{Arg, Client, Error};
use super::mailbox::{flag_list, parse_vanished};
use super::uidset::UidSet;
use super::wire::{Kind, LiteralSink, Response, Value};

/// Receives each message of a FETCH.
pub type MessageFn<'a> = dyn FnMut(Message) + Send + 'a;
/// Receives the UIDs of each VANISHED (EARLIER) response.
pub type VanishedFn<'a> = dyn FnMut(UidSet) + Send + 'a;

/// One FETCH response.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    pub seq_num: u32,
    pub uid: u32,
    pub flags: Vec<String>,
    pub has_flags: bool,
    pub internal_date: Option<DateTime<FixedOffset>>,
    pub size: u64,
    pub mod_seq: u64,
    pub envelope: Option<Envelope>,
    pub body: Option<BodyPart>,
    /// BODY[...] values keyed by the section as the server named it, upper-cased,
    /// without "BODY" and the origin: "HEADER.FIELDS (REFERENCES)", "1.2", "".
    pub sections: HashMap<String, Vec<u8>>,
    /// OBJECTID (RFC 8474).
    pub email_id: String,
    pub thread_id: String,
    /// Dovecot X-GUID.
    pub x_guid: String,
    /// Items this package does not interpret (X-GM-MSGID ...), by upper-case name.
    pub extra: HashMap<String, Value>,
}

/// The ENVELOPE of a message. Strings are as sent (RFC 2047 encoded words are
/// not decoded here).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Envelope {
    pub date: String,
    pub subject: String,
    pub from: Vec<Address>,
    pub sender: Vec<Address>,
    pub reply_to: Vec<Address>,
    pub to: Vec<Address>,
    pub cc: Vec<Address>,
    pub bcc: Vec<Address>,
    pub in_reply_to: String,
    pub message_id: String,
}

/// One envelope address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Address {
    pub name: String,
    pub mailbox: String,
    pub host: String,
}

impl Address {
    /// mailbox@host, or the bare mailbox without a host.
    pub fn email(&self) -> String {
        if self.host.is_empty() {
            self.mailbox.clone()
        } else {
            format!("{}@{}", self.mailbox, self.host)
        }
    }
}

/// One node of a BODYSTRUCTURE. `path` is the IMAP section number ("1",
/// "2.1"); the root of a multipart message has path "".
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BodyPart {
    pub path: String,
    /// Lower-case, e.g. "text".
    #[serde(rename = "type")]
    pub typ: String,
    /// Lower-case, e.g. "plain".
    pub subtype: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Lower-case.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub encoding: String,
    pub size: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub lines: u64,
    /// Lower-case.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub disposition: String,
    #[serde(rename = "dispParams", skip_serializing_if = "BTreeMap::is_empty")]
    pub disp_params: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub language: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub location: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<BodyPart>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl BodyPart {
    /// "type/subtype".
    pub fn media_type(&self) -> String {
        format!("{}/{}", self.typ, self.subtype)
    }

    /// The disposition filename or the content-type name parameter.
    pub fn filename(&self) -> String {
        match self.disp_params.get("filename") {
            Some(f) if !f.is_empty() => f.clone(),
            _ => self.params.get("name").cloned().unwrap_or_default(),
        }
    }

    /// Visits the part and its descendants depth first.
    pub fn walk<'a>(&'a self, f: &mut dyn FnMut(&'a BodyPart)) {
        f(self);
        for c in &self.parts {
            c.walk(f);
        }
    }
}

/// Modify a FETCH.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FetchOptions {
    /// UID FETCH.
    pub uid: bool,
    /// CONDSTORE (CHANGEDSINCE n).
    pub changed_since: u64,
    /// QRESYNC (VANISHED); needs `uid` and `changed_since`.
    pub vanished: bool,
}

/// Streams every literal of a FETCH answer into one writer.
struct WriterSink<'a>(&'a mut (dyn AsyncWrite + Unpin + Send));

impl LiteralSink for WriterSink<'_> {
    fn open(&mut self, _size: u64) -> Option<&mut (dyn AsyncWrite + Unpin + Send)> {
        Some(&mut *self.0)
    }
}

impl Client {
    /// Runs [UID] FETCH `set` `items` and calls `f` for every message. `items`
    /// are raw item names such as "UID", "FLAGS",
    /// "BODY.PEEK[HEADER.FIELDS (REFERENCES)]". VANISHED (EARLIER) responses go
    /// to `vanished`.
    pub async fn fetch(
        &mut self,
        set: &str,
        items: &[&str],
        opts: FetchOptions,
        f: Option<&mut MessageFn<'_>>,
        vanished: Option<&mut VanishedFn<'_>>,
    ) -> Result<(), Error> {
        self.fetch_inner(set, items, opts, f, vanished, None).await
    }

    /// [`Client::fetch`] with literals streamed to `sink` (for message bodies).
    pub async fn fetch_sink(
        &mut self,
        set: &str,
        items: &[&str],
        opts: FetchOptions,
        f: Option<&mut MessageFn<'_>>,
        sink: &mut (dyn LiteralSink + '_),
    ) -> Result<(), Error> {
        self.fetch_inner(set, items, opts, f, None, Some(sink))
            .await
    }

    async fn fetch_inner(
        &mut self,
        set: &str,
        items: &[&str],
        opts: FetchOptions,
        mut f: Option<&mut MessageFn<'_>>,
        mut vanished: Option<&mut VanishedFn<'_>>,
        sink: Option<&mut (dyn LiteralSink + '_)>,
    ) -> Result<(), Error> {
        let name = if opts.uid { "UID FETCH" } else { "FETCH" };
        let list = Arg::List(items.iter().map(|it| Arg::atom(*it)).collect());
        let mut args = vec![Arg::atom(set), list];
        if opts.changed_since > 0 {
            let mut m = vec![Arg::atom("CHANGEDSINCE"), Arg::from(opts.changed_since)];
            if opts.vanished {
                m.push(Arg::atom("VANISHED"));
            }
            args.push(Arg::List(m));
        }
        let mut perr = None;
        let mut handle = |r: &Response| match r.typ.as_str() {
            "FETCH" => match parse_fetch(r) {
                Ok(m) => {
                    if let Some(f) = f.as_deref_mut() {
                        f(m);
                    }
                }
                Err(e) => perr = Some(e),
            },
            "VANISHED" => {
                if let Some(set) = parse_vanished(r)
                    && let Some(v) = vanished.as_deref_mut()
                {
                    v(set);
                }
            }
            _ => {}
        };
        match sink {
            Some(sink) => {
                self.execute_sink(name, Some(&mut handle), sink, &args)
                    .await
            }
            None => self.execute(name, Some(&mut handle), &args).await,
        }?;
        perr.map_or(Ok(()), Err)
    }

    /// Streams BODY.PEEK[`section`] of one UID into `w`; section "" is the whole
    /// message. It returns false when the server sent no such message.
    pub async fn fetch_body(
        &mut self,
        uid: u32,
        section: &str,
        w: &mut (dyn AsyncWrite + Unpin + Send),
    ) -> Result<bool, Error> {
        let mut found = false;
        let mut quoted = Vec::new();
        let key = section_key(&format!("BODY[{}]", section.to_ascii_uppercase())).to_owned();
        let item = format!("BODY.PEEK[{section}]");
        {
            let mut sink = WriterSink(&mut *w);
            self.fetch_sink(
                &uid.to_string(),
                &["UID", &item],
                FetchOptions {
                    uid: true,
                    ..FetchOptions::default()
                },
                Some(&mut |m: Message| {
                    if m.uid != uid {
                        return; // an unsolicited FLAGS update of another message
                    }
                    let Some(body) = m.sections.get(&key) else {
                        return;
                    };
                    found = true;
                    // Sent as a quoted string, not a streamed literal.
                    quoted.extend_from_slice(body);
                }),
                &mut sink,
            )
            .await?;
        }
        if !quoted.is_empty() {
            w.write_all(&quoted).await?;
        }
        Ok(found)
    }
}

/// Interprets a FETCH response (also delivered unsolicited).
pub fn parse_fetch(r: &Response) -> Result<Message, Error> {
    let items = match r.fields.first() {
        Some(v) if v.kind == Kind::List => &v.list,
        _ => return Err(Error::Protocol("FETCH without item list".to_owned())),
    };
    let mut m = Message {
        seq_num: r.num,
        ..Message::default()
    };
    for [key, v] in items.as_chunks::<2>().0 {
        let name = String::from_utf8_lossy(&key.bytes).to_ascii_uppercase();
        match name.as_str() {
            "UID" => m.uid = u32::try_from(v.num).unwrap_or_default(),
            "FLAGS" => {
                m.flags = flag_list(v);
                m.has_flags = true;
            }
            "INTERNALDATE" => m.internal_date = parse_internal_date(&v.string()),
            "RFC822.SIZE" => m.size = v.num,
            "MODSEQ" => {
                if v.kind == Kind::List
                    && let Some(first) = v.list.first()
                {
                    m.mod_seq = first.num;
                }
            }
            "ENVELOPE" => m.envelope = parse_envelope(v),
            "BODYSTRUCTURE" | "BODY" => {
                m.body = parse_body(v, "");
                if let Some(b) = &mut m.body
                    && b.parts.is_empty()
                {
                    b.path = "1".to_owned();
                }
            }
            n if n.starts_with("BODY[") || n.starts_with("BINARY[") => {
                m.sections
                    .insert(section_key(n).to_owned(), v.bytes.clone());
            }
            "EMAILID" => m.email_id = first_of_list(v),
            "THREADID" => m.thread_id = first_of_list(v),
            "X-GUID" => m.x_guid = v.string(),
            _ => {
                m.extra.insert(name, v.clone());
            }
        }
    }
    Ok(m)
}

/// Turns BODY[HEADER.FIELDS (REFERENCES)]<0> into HEADER.FIELDS (REFERENCES).
fn section_key(name: &str) -> &str {
    match (name.find('['), name.rfind(']')) {
        (Some(open), Some(close)) if close >= open => name.get(open + 1..close).unwrap_or(name),
        _ => name,
    }
}

fn first_of_list(v: &Value) -> String {
    if v.kind == Kind::List {
        return v.list.first().map(Value::string).unwrap_or_default();
    }
    v.string()
}

fn parse_internal_date(s: &str) -> Option<DateTime<FixedOffset>> {
    DateTime::parse_from_str(s.trim_start(), "%d-%b-%Y %H:%M:%S %z").ok()
}

fn parse_envelope(v: &Value) -> Option<Envelope> {
    if v.kind != Kind::List {
        return None;
    }
    let [
        date,
        subject,
        from,
        sender,
        reply_to,
        to,
        cc,
        bcc,
        in_reply_to,
        message_id,
        ..,
    ] = v.list.as_slice()
    else {
        return None;
    };
    Some(Envelope {
        date: date.string(),
        subject: subject.string(),
        from: parse_addrs(from),
        sender: parse_addrs(sender),
        reply_to: parse_addrs(reply_to),
        to: parse_addrs(to),
        cc: parse_addrs(cc),
        bcc: parse_addrs(bcc),
        in_reply_to: in_reply_to.string(),
        message_id: message_id.string(),
    })
}

fn parse_addrs(v: &Value) -> Vec<Address> {
    if v.kind != Kind::List {
        return Vec::new();
    }
    v.list
        .iter()
        .filter_map(|a| {
            let [name, _, mailbox, host, ..] = a.list.as_slice() else {
                return None;
            };
            if a.kind != Kind::List || host.kind == Kind::Nil {
                return None; // group start / end marker
            }
            Some(Address {
                name: name.string(),
                mailbox: mailbox.string(),
                host: host.string(),
            })
        })
        .collect()
}

/// Reads BODY / BODYSTRUCTURE. `path` is the section number of this node.
fn parse_body(v: &Value, path: &str) -> Option<BodyPart> {
    if v.kind != Kind::List {
        return None;
    }
    let l = v.list.as_slice();
    if l.first()?.kind == Kind::List {
        // multipart
        let mut p = BodyPart {
            path: path.to_owned(),
            typ: "multipart".to_owned(),
            ..BodyPart::default()
        };
        let mut rest = l;
        let mut n = 0;
        while let Some((child, tail)) = rest.split_first() {
            if child.kind != Kind::List {
                break;
            }
            n += 1;
            // A child that is not a body is dropped; it still takes its part number.
            if let Some(part) = parse_body(child, &child_path(path, n)) {
                p.parts.push(part);
            }
            rest = tail;
        }
        let mut rest = rest.iter();
        if let Some(sub) = rest.next() {
            p.subtype = sub.string().to_ascii_lowercase();
        }
        if let Some(params) = rest.next() {
            p.params = parse_params(params);
        }
        if let Some(disp) = rest.next() {
            (p.disposition, p.disp_params) = parse_disposition(disp);
        }
        parse_lang_loc(&mut p, rest.as_slice());
        return Some(p);
    }
    let [typ, subtype, params, id, description, encoding, size, ..] = l else {
        return None;
    };
    let mut p = BodyPart {
        path: path.to_owned(),
        typ: typ.string().to_ascii_lowercase(),
        subtype: subtype.string().to_ascii_lowercase(),
        params: parse_params(params),
        id: id.string(),
        description: description.string(),
        encoding: encoding.string().to_ascii_lowercase(),
        size: size.num,
        ..BodyPart::default()
    };
    let mut i = 7;
    if p.typ == "text" {
        if let Some(lines) = l.get(i) {
            p.lines = lines.num;
            i += 1;
        }
    } else if p.typ == "message"
        && (p.subtype == "rfc822" || p.subtype == "global")
        && let (Some(body), Some(lines)) = (l.get(8), l.get(9))
    {
        if let Some(mut inner) = parse_body(body, path) {
            if inner.parts.is_empty() {
                inner.path = child_path(path, 1);
            } else {
                for (j, c) in inner.parts.iter_mut().enumerate() {
                    reparent(c, &child_path(path, j + 1));
                }
                inner.path = path.to_owned();
            }
            p.parts = vec![inner];
        }
        p.lines = lines.num;
        i = 10;
    }
    if l.get(i).is_some() {
        i += 1; // md5
    }
    if let Some(disp) = l.get(i) {
        (p.disposition, p.disp_params) = parse_disposition(disp);
        i += 1;
    }
    parse_lang_loc(&mut p, l.get(i..).unwrap_or_default());
    Some(p)
}

fn reparent(p: &mut BodyPart, path: &str) {
    p.path = path.to_owned();
    for (j, c) in p.parts.iter_mut().enumerate() {
        reparent(c, &child_path(path, j + 1));
    }
}

fn child_path(parent: &str, n: usize) -> String {
    if parent.is_empty() {
        n.to_string()
    } else {
        format!("{parent}.{n}")
    }
}

fn parse_lang_loc(p: &mut BodyPart, rest: &[Value]) {
    let mut rest = rest.iter();
    if let Some(lang) = rest.next() {
        if lang.kind == Kind::List {
            p.language = lang.list.iter().map(Value::string).collect();
        } else {
            let s = lang.string();
            if !s.is_empty() {
                p.language = vec![s];
            }
        }
    }
    if let Some(loc) = rest.next() {
        p.location = loc.string();
    }
}

fn parse_params(v: &Value) -> BTreeMap<String, String> {
    if v.kind != Kind::List {
        return BTreeMap::new();
    }
    v.list
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[k, v]| (k.string().to_ascii_lowercase(), v.string()))
        .collect()
}

fn parse_disposition(v: &Value) -> (String, BTreeMap<String, String>) {
    if v.kind != Kind::List {
        return (String::new(), BTreeMap::new());
    }
    let Some(first) = v.list.first() else {
        return (String::new(), BTreeMap::new());
    };
    let params = v.list.get(1).map(parse_params).unwrap_or_default();
    (first.string().to_ascii_lowercase(), params)
}
