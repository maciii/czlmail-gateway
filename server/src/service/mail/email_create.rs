use std::collections::{BTreeMap, HashSet};

use chrono::{DateTime, FixedOffset, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;

use super::common::{SetError, check_state, de_null, invalid_props, resolve_id, set_err};
use super::email_get::BodyValue;
use super::email_set::{too_many_mailboxes, valid_keyword};
use super::goaddr::format_address;
use super::gomime::{encode_base64, encode_qp, format_media_type, q_encode};
use super::headers::{EmailAddress, HeaderField, parse_header_prop, valid_folded};
use super::set::{RawObject, SetResponse};
use super::{Account, Error, Service};
use crate::pkg::jmapserver::{
    BlobError, Call, MAX_OBJECTS_IN_SET, MAX_SIZE_UPLOAD, MethodError, UPLOAD_PREFIX,
};
use crate::service::cpu_bound;
use crate::service::mailindex::TYPE_EMAIL;

/// Decodes an object of booleans, where null counts as false.
fn de_bool_map<'de, D>(d: D) -> Result<BTreeMap<String, bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let m = Option::<BTreeMap<String, Option<bool>>>::deserialize(d)?.unwrap_or_default();
    Ok(m.into_iter()
        .map(|(k, v)| (k, v.unwrap_or(false)))
        .collect())
}

impl Service {
    /// Reads an uploaded or stored blob of the account, at most limit bytes
    /// (one more tells a larger blob apart). It returns the upload's type.
    async fn read_blob(
        &self,
        call: &Call,
        a: &Account,
        blob_id: &str,
        limit: u64,
    ) -> Result<(Vec<u8>, String), BlobError> {
        let mut out = Vec::new();
        if blob_id.as_bytes().first() == Some(&UPLOAD_PREFIX) {
            let Some(uploads) = &self.opts.uploads else {
                return Err(BlobError::NotFound);
            };
            let (f, meta) = uploads.open(&call.user_id, &a.id, blob_id).await?;
            f.take(limit + 1)
                .read_to_end(&mut out)
                .await
                .map_err(|e| BlobError::Other(e.into()))?;
            return Ok((out, meta.type_));
        }
        let (body, _) = self.open_blob(&a.id, blob_id).await?;
        let res = match body {
            crate::pkg::jmapserver::BlobBody::Seekable(r) => {
                r.take(limit + 1).read_to_end(&mut out).await
            }
            crate::pkg::jmapserver::BlobBody::Stream(r) => {
                r.take(limit + 1).read_to_end(&mut out).await
            }
        };
        res.map_err(|e| BlobError::Other(e.into()))?;
        Ok((out, String::new()))
    }

    /// Appends a message and reports the created Email.
    #[allow(clippy::too_many_arguments)]
    async fn store(
        &self,
        call: &Call,
        a: &Account,
        resp: &mut SetResponse,
        cid: &str,
        mailbox_id: &str,
        more: &[String],
        raw: &[u8],
        keywords: &[String],
        received_at: DateTime<Utc>,
    ) -> Result<(), Error> {
        let id = match a
            .up
            .append(mailbox_id, raw, keywords, Some(received_at))
            .await
        {
            Ok((id, _)) => id,
            Err(e) => {
                let se = resp.upstream_failure(
                    &e,
                    set_err("invalidEmail", "the mail server refused the message", &[]),
                )?;
                resp.not_created(cid, se);
                return Ok(());
            }
        };
        // On the server now: a later outage must not make the client retry this.
        resp.wrote = true;
        if id.is_empty() {
            resp.not_created(
                cid,
                set_err(
                    "serverFail",
                    "the message was stored but could not be found again",
                    &[],
                ),
            );
            return Ok(());
        }
        if let Some(ms) = a.up.as_mailbox_setter()
            && !more.is_empty()
            && let Err(e) = ms.set_mailboxes(std::slice::from_ref(&id), more, &[]).await
        {
            // Stored in the first mailbox; the client sees mailboxIds on Email/get.
            tracing::warn!(account = %a.id, email = %id, err = %e, "add mailboxes to a new email");
        }
        call.set_created_id(cid, &id);
        let mut created = serde_json::Map::new();
        created.insert("id".to_string(), json!(id));
        created.insert(
            "blobId".to_string(),
            json!(super::blob::blob_id_message(&id)),
        );
        match sqlx::query_as::<_, (String, i64)>("SELECT thread_id, size FROM emails WHERE id = ?")
            .bind(&id)
            .fetch_optional(a.idx.db())
            .await
        {
            Ok(row) => {
                let (thread, size) = row.unwrap_or_default();
                created.insert("threadId".to_string(), json!(thread));
                created.insert("size".to_string(), json!(size));
            }
            Err(e) => {
                tracing::warn!(account = %a.id, email = %id, err = %e, "read created email");
            }
        }
        resp.created(cid, Value::Object(created));
        Ok(())
    }

    /// Email/import (RFC 8621 §4.8).
    pub(super) async fn email_import(&self, call: Call) -> Result<Value, Error> {
        #[derive(Deserialize)]
        struct Import {
            #[serde(rename = "blobId", default, deserialize_with = "de_null")]
            blob_id: String,
            #[serde(rename = "mailboxIds", default, deserialize_with = "de_bool_map")]
            mailbox_ids: BTreeMap<String, bool>,
            #[serde(default, deserialize_with = "de_bool_map")]
            keywords: BTreeMap<String, bool>,
            #[serde(rename = "receivedAt", default)]
            received_at: Option<DateTime<FixedOffset>>,
        }
        #[derive(Deserialize)]
        struct Args {
            #[serde(rename = "accountId", default, deserialize_with = "de_null")]
            account_id: String,
            #[serde(rename = "ifInState", default)]
            if_in_state: Option<String>,
            #[serde(default, deserialize_with = "de_null")]
            emails: BTreeMap<String, Option<Import>>,
        }
        let args: Args = call.decode()?;
        if args.emails.len() > MAX_OBJECTS_IN_SET {
            return Err(MethodError::request_too_large().into());
        }
        let a = self.open(&call, &args.account_id)?;
        let state = a.state(TYPE_EMAIL);
        check_state(args.if_in_state.as_ref(), &state)?;
        let mut resp = SetResponse::new(&a.id, &state);
        if !args.emails.is_empty() {
            a.online()?;
        }
        let known = self.mailbox_resolver(&a).await?;
        for (cid, e) in &args.emails {
            let empty = Import {
                blob_id: String::new(),
                mailbox_ids: BTreeMap::new(),
                keywords: BTreeMap::new(),
                received_at: None,
            };
            let e = e.as_ref().unwrap_or(&empty);
            let target = target_mailboxes(&call, &a, &e.mailbox_ids, &known)
                .and_then(|t| check_keywords(&e.keywords).map(|()| t));
            let (mbox, more) = match target {
                Ok(t) => t,
                Err(se) => {
                    resp.not_created(cid, se);
                    continue;
                }
            };
            let raw = match self.read_blob(&call, &a, &e.blob_id, MAX_SIZE_UPLOAD).await {
                Ok((raw, _)) => raw,
                Err(err) => {
                    let se = blob_failure(err, "blobId")?;
                    resp.not_created(cid, se);
                    continue;
                }
            };
            if raw.len() as u64 > MAX_SIZE_UPLOAD {
                resp.not_created(cid, set_err("tooLarge", "", &[]));
                continue;
            }
            let received = e
                .received_at
                .map_or_else(Utc::now, |t| t.with_timezone(&Utc));
            self.store(
                &call,
                &a,
                &mut resp,
                cid,
                &mbox,
                &more,
                &raw,
                &keyword_list(e.keywords.keys()),
                received,
            )
            .await?;
        }
        resp.new_state = a.state(TYPE_EMAIL);
        Ok(json!({
            "accountId": resp.account_id,
            "oldState": resp.old_state,
            "newState": resp.new_state,
            "created": resp.created,
            "notCreated": resp.not_created,
        }))
    }
}

/// Maps a readBlob failure: a missing blob is a SetError, an upstream outage
/// fails the call.
fn blob_failure(err: BlobError, prop: &str) -> Result<SetError, Error> {
    match err {
        BlobError::NotFound => Ok(set_err("blobNotFound", "", &[prop])),
        BlobError::Upstream(ue) => Err(MethodError::server_unavailable(&ue).into()),
        BlobError::Other(e) => Err(Error::Other(e)),
    }
}

/// Checks the mailboxIds of a new email: the mailbox it is stored in, and the
/// further ones (only upstreams with several mailboxes per email, Gmail
/// labels, take any).
fn target_mailboxes(
    call: &Call,
    a: &Account,
    ids: &BTreeMap<String, bool>,
    known: &HashSet<String>,
) -> Result<(String, Vec<String>), SetError> {
    let mut out = Vec::with_capacity(ids.len());
    for (id, on) in ids {
        let (real, ok) = resolve_id(call, id);
        if !on || !ok || !known.contains(&real) {
            return Err(invalid_props("unknown mailbox", &["mailboxIds"]));
        }
        out.push(real);
    }
    out.sort();
    match out.len() {
        0 => Err(invalid_props(
            "an email must be in a mailbox",
            &["mailboxIds"],
        )),
        1 => Ok((out.remove(0), Vec::new())),
        _ => {
            if a.up.as_mailbox_setter().is_none() {
                return Err(too_many_mailboxes());
            }
            let first = out.remove(0);
            Ok((first, out))
        }
    }
}

fn check_keywords(kw: &BTreeMap<String, bool>) -> Result<(), SetError> {
    for (k, on) in kw {
        if !on || !valid_keyword(k) {
            return Err(invalid_props("invalid keyword", &["keywords"]));
        }
    }
    Ok(())
}

/// The keywords, lower-cased and sorted.
pub(super) fn keyword_list<'a>(keys: impl Iterator<Item = &'a String>) -> Vec<String> {
    let mut out: Vec<String> = keys.map(|k| k.to_lowercase()).collect();
    out.sort();
    out
}

// Email/set create: the message is built from its JMAP properties.

#[derive(Debug, Clone, Default, Deserialize)]
pub(super) struct CreatePart {
    #[serde(rename = "partId", default)]
    pub(super) part_id: Option<String>,
    #[serde(rename = "blobId", default)]
    pub(super) blob_id: Option<String>,
    #[serde(rename = "type", default, deserialize_with = "de_null")]
    pub(super) type_: String,
    #[serde(rename = "charset", default)]
    pub(super) _charset: Option<String>,
    #[serde(default)]
    pub(super) name: Option<String>,
    #[serde(default)]
    pub(super) disposition: Option<String>,
    #[serde(default)]
    pub(super) cid: Option<String>,
    #[serde(rename = "language", default, deserialize_with = "de_null")]
    pub(super) _language: Vec<String>,
    #[serde(rename = "location", default)]
    pub(super) _location: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(super) struct CreateEmail {
    #[serde(rename = "mailboxIds", default, deserialize_with = "de_bool_map")]
    pub(super) mailbox_ids: BTreeMap<String, bool>,
    #[serde(default, deserialize_with = "de_bool_map")]
    pub(super) keywords: BTreeMap<String, bool>,
    #[serde(rename = "receivedAt", default)]
    pub(super) received_at: Option<DateTime<FixedOffset>>,
    #[serde(rename = "messageId", default, deserialize_with = "de_null")]
    pub(super) message_id: Vec<String>,
    #[serde(rename = "inReplyTo", default, deserialize_with = "de_null")]
    pub(super) in_reply_to: Vec<String>,
    #[serde(default, deserialize_with = "de_null")]
    pub(super) references: Vec<String>,
    #[serde(default, deserialize_with = "de_null")]
    pub(super) sender: Vec<EmailAddress>,
    #[serde(default, deserialize_with = "de_null")]
    pub(super) from: Vec<EmailAddress>,
    #[serde(default, deserialize_with = "de_null")]
    pub(super) to: Vec<EmailAddress>,
    #[serde(default, deserialize_with = "de_null")]
    pub(super) cc: Vec<EmailAddress>,
    #[serde(default, deserialize_with = "de_null")]
    pub(super) bcc: Vec<EmailAddress>,
    #[serde(rename = "replyTo", default, deserialize_with = "de_null")]
    pub(super) reply_to: Vec<EmailAddress>,
    #[serde(default)]
    pub(super) subject: Option<String>,
    #[serde(rename = "sentAt", default)]
    pub(super) sent_at: Option<DateTime<FixedOffset>>,
    #[serde(rename = "textBody", default, deserialize_with = "de_null")]
    pub(super) text_body: Vec<CreatePart>,
    #[serde(rename = "htmlBody", default, deserialize_with = "de_null")]
    pub(super) html_body: Vec<CreatePart>,
    #[serde(default, deserialize_with = "de_null")]
    pub(super) attachments: Vec<CreatePart>,
    #[serde(rename = "bodyValues", default, deserialize_with = "de_null")]
    pub(super) body_values: BTreeMap<String, BodyValue>,
    #[serde(skip)]
    pub(super) headers: Vec<HeaderField>,
}

const CREATE_SETTABLE: &[&str] = &[
    "mailboxIds",
    "keywords",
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
    "textBody",
    "htmlBody",
    "attachments",
    "bodyValues",
];

impl Service {
    pub(super) async fn create_email(
        &self,
        call: &Call,
        a: &Account,
        resp: &mut SetResponse,
        cid: &str,
        props: &RawObject,
    ) -> Result<(), Error> {
        let mut headers = Vec::new();
        for (k, raw) in props {
            if CREATE_SETTABLE.contains(&k.as_str()) {
                continue;
            }
            if k.starts_with("header:") {
                let hp = parse_header_prop(k);
                let Some(hp) = hp.filter(|hp| {
                    !hp.all
                        && (hp.form == "Raw" || hp.form == "Text")
                        && !hp.name.starts_with("content-")
                }) else {
                    resp.not_created(cid, invalid_props("unsupported header property", &[k]));
                    return Ok(());
                };
                let v = match raw {
                    Value::String(s) => Some(s.clone()),
                    Value::Null => Some(String::new()),
                    _ => None,
                };
                let Some(mut v) = v.filter(|v| {
                    !(hp.form == "Text" && v.contains(['\r', '\n', '\0'])) && valid_folded(v)
                }) else {
                    resp.not_created(cid, invalid_props("invalid value", &[k]));
                    return Ok(());
                };
                let name = k
                    .trim_start_matches("header:")
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .to_string();
                if hp.form == "Text" {
                    v = format!(" {}", q_encode(&v));
                }
                headers.push(HeaderField { name, value: v });
                continue;
            }
            if k == "bodyStructure" {
                resp.not_created(
                    cid,
                    invalid_props("use textBody, htmlBody and attachments", &[k]),
                );
                return Ok(());
            }
            resp.not_created(cid, invalid_props("unknown or server-set property", &[k]));
            return Ok(());
        }
        let mut e: CreateEmail = match serde_json::from_value(Value::Object(props.clone())) {
            Ok(e) => e,
            Err(err) => {
                resp.not_created(cid, invalid_props(&err.to_string(), &[]));
                return Ok(());
            }
        };
        e.headers = headers;
        let known = self.mailbox_resolver(a).await?;
        let checked = target_mailboxes(call, a, &e.mailbox_ids, &known)
            .and_then(|t| check_keywords(&e.keywords).map(|()| t))
            .and_then(|t| e.check_header_values().map(|()| t));
        let (mbox, more) = match checked {
            Ok(t) => t,
            Err(se) => {
                resp.not_created(cid, se);
                return Ok(());
            }
        };
        let raw = match self.build_message(call, a, &e).await? {
            Ok(raw) => raw,
            Err(se) => {
                resp.not_created(cid, se);
                return Ok(());
            }
        };
        let received = e
            .received_at
            .map_or_else(Utc::now, |t| t.with_timezone(&Utc));
        self.store(
            call,
            a,
            resp,
            cid,
            &mbox,
            &more,
            &raw,
            &keyword_list(e.keywords.keys()),
            received,
        )
        .await
    }

    /// Writes the RFC 5322 message of an Email/set create. The inner result is
    /// a refusal of this email.
    async fn build_message(
        &self,
        call: &Call,
        a: &Account,
        e: &CreateEmail,
    ) -> Result<Result<Vec<u8>, SetError>, Error> {
        let mut head = String::new();
        let mut hdr = |name: &str, value: &str| {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        };
        let date = e.sent_at.unwrap_or_else(|| Utc::now().fixed_offset());
        hdr("Date", &date.format("%a, %d %b %Y %H:%M:%S %z").to_string());
        for (name, list) in [
            ("From", &e.from),
            ("Sender", &e.sender),
            ("Reply-To", &e.reply_to),
            ("To", &e.to),
            ("Cc", &e.cc),
            ("Bcc", &e.bcc),
        ] {
            if !list.is_empty() {
                hdr(name, &format_addresses(list));
            }
        }
        if let Some(s) = &e.subject {
            hdr("Subject", &q_encode(s));
        }
        let msg_id = match e.message_id.first() {
            Some(id) => id.clone(),
            None => new_message_id(&e.from),
        };
        hdr("Message-ID", &format!("<{msg_id}>"));
        if !e.in_reply_to.is_empty() {
            hdr("In-Reply-To", &angle_list(&e.in_reply_to));
        }
        if !e.references.is_empty() {
            hdr("References", &angle_list(&e.references));
        }
        for h in &e.headers {
            head.push_str(&h.name);
            head.push(':');
            head.push_str(h.value.trim_end_matches(['\r', '\n']));
            head.push_str("\r\n");
        }
        head.push_str("MIME-Version: 1.0\r\n");

        let text = match e.text_part(&e.text_body, "text/plain") {
            Ok(t) => t,
            Err(se) => return Ok(Err(se)),
        };
        let html = match e.text_part(&e.html_body, "text/html") {
            Ok(h) => h,
            Err(se) => return Ok(Err(se)),
        };
        let mut body = match (text, html) {
            (Some(t), Some(h)) => MimeNode::multipart("alternative", vec![t, h]),
            (None, Some(h)) => h,
            (Some(t), None) => t,
            (None, None) => MimeNode::leaf(
                "Content-Type: text/plain; charset=utf-8\r\n".to_string(),
                Vec::new(),
            ),
        };
        let mut inline = Vec::new();
        let mut attached = Vec::new();
        let mut total: u64 = 0;
        for at in &e.attachments {
            let Some(blob_id) = &at.blob_id else {
                return Ok(Err(invalid_props(
                    "an attachment needs a blobId",
                    &["attachments"],
                )));
            };
            let (data, up_type) = match self.read_blob(call, a, blob_id, MAX_SIZE_UPLOAD).await {
                Ok(d) => d,
                Err(err) => return blob_failure(err, "attachments").map(Err),
            };
            total += data.len() as u64;
            if total > MAX_SIZE_UPLOAD {
                return Ok(Err(set_err(
                    "tooLarge",
                    "the attachments exceed maxSizeAttachmentsPerEmail",
                    &[],
                )));
            }
            let body = cpu_bound(data.len(), move || base64_lines(&data))
                .await
                .map_err(|e| Error::Other(Box::new(e)))?;
            let n = attachment_node(at, body, &up_type);
            if at.cid.is_some() && at.disposition.as_deref().is_none_or(|d| d == "inline") {
                inline.push(n);
            } else {
                attached.push(n);
            }
        }
        if !inline.is_empty() {
            let mut children = vec![body];
            children.extend(inline);
            body = MimeNode::multipart("related", children);
        }
        if !attached.is_empty() {
            let mut children = vec![body];
            children.extend(attached);
            body = MimeNode::multipart("mixed", children);
        }
        let mut out = head.into_bytes();
        body.write(&mut out);
        Ok(Ok(out))
    }
}

impl CreateEmail {
    /// Rejects values that would break out of their header field.
    pub(super) fn check_header_values(&self) -> Result<(), SetError> {
        for (prop, ids) in [
            ("messageId", &self.message_id),
            ("inReplyTo", &self.in_reply_to),
            ("references", &self.references),
        ] {
            for id in ids {
                if id.is_empty()
                    || id
                        .trim_matches(|c| c == '<' || c == '>')
                        .contains(['<', '>', ' ', '\t', '\r', '\n', '\0'])
                {
                    return Err(invalid_props("invalid message id", &[prop]));
                }
            }
        }
        for (prop, list) in [
            ("from", &self.from),
            ("sender", &self.sender),
            ("replyTo", &self.reply_to),
            ("to", &self.to),
            ("cc", &self.cc),
            ("bcc", &self.bcc),
        ] {
            for a in list {
                if a.email.contains(['<', '>', ' ', '\t', '\r', '\n', '\0'])
                    || a.name
                        .as_ref()
                        .is_some_and(|n| n.contains(['\r', '\n', '\0']))
                {
                    return Err(invalid_props("invalid address", &[prop]));
                }
            }
        }
        for at in self
            .attachments
            .iter()
            .chain(&self.text_body)
            .chain(&self.html_body)
        {
            for v in [&at.name, &at.cid, &at.disposition].into_iter().flatten() {
                if v.contains(['\r', '\n', '\0']) {
                    return Err(invalid_props("invalid part property", &["attachments"]));
                }
            }
            if at.type_.contains(['\r', '\n', '\0', ';']) {
                return Err(invalid_props("invalid part type", &["attachments"]));
            }
        }
        Ok(())
    }

    /// The body of textBody or htmlBody: one part, its value in bodyValues.
    fn text_part(&self, parts: &[CreatePart], want: &str) -> Result<Option<MimeNode>, SetError> {
        let Some(p) = parts.first() else {
            return Ok(None);
        };
        let prop = if want == "text/html" {
            "htmlBody"
        } else {
            "textBody"
        };
        if parts.len() > 1 {
            return Err(invalid_props("only one part is supported", &[prop]));
        }
        let Some(part_id) = &p.part_id else {
            return Err(invalid_props(
                "the part needs a partId with a value in bodyValues",
                &[prop],
            ));
        };
        if p.blob_id.is_some() {
            return Err(invalid_props(
                "the part needs a partId with a value in bodyValues",
                &[prop],
            ));
        }
        if !p.type_.is_empty() && !p.type_.eq_ignore_ascii_case(want) {
            return Err(invalid_props(&format!("the part must be {want}"), &[prop]));
        }
        let v = match self.body_values.get(part_id) {
            Some(v) if !v.is_truncated && !v.is_encoding_problem => v,
            _ => {
                return Err(invalid_props(
                    "no usable value for the part",
                    &["bodyValues"],
                ));
            }
        };
        let qp = encode_qp(normalize_crlf(&v.value).as_bytes());
        Ok(Some(MimeNode::leaf(
            format!(
                "Content-Type: {want}; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n"
            ),
            qp,
        )))
    }
}

fn normalize_crlf(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\n', "\r\n")
}

/// An attachment part; `body` is its data from [`base64_lines`].
fn attachment_node(at: &CreatePart, body: Vec<u8>, upload_type: &str) -> MimeNode {
    let mut typ = at.type_.as_str();
    if typ.is_empty() {
        typ = upload_type;
    }
    if typ.is_empty() {
        typ = "application/octet-stream";
    }
    let name = at.name.as_deref().filter(|n| !n.is_empty());
    let mut params = BTreeMap::new();
    if let Some(n) = name {
        params.insert("name".to_string(), n.to_string());
    }
    let mut h = format!("Content-Type: {}\r\n", format_media_type(typ, &params));
    let disp = at
        .disposition
        .as_deref()
        .filter(|d| !d.is_empty())
        .unwrap_or("attachment");
    let mut dp = BTreeMap::new();
    if let Some(n) = name {
        dp.insert("filename".to_string(), n.to_string());
    }
    h.push_str(&format!(
        "Content-Disposition: {}\r\n",
        format_media_type(disp, &dp)
    ));
    if let Some(cid) = at.cid.as_deref().filter(|c| !c.is_empty()) {
        h.push_str(&format!(
            "Content-ID: <{}>\r\n",
            cid.trim_matches(|c| c == '<' || c == '>')
        ));
    }
    h.push_str("Content-Transfer-Encoding: base64\r\n");
    MimeNode::leaf(h, body)
}

/// Base64 in lines of 76 characters.
fn base64_lines(data: &[u8]) -> Vec<u8> {
    let enc = encode_base64(data);
    let mut b = Vec::with_capacity(enc.len() + enc.len() / 76 * 2);
    let mut rest = enc.as_bytes();
    while rest.len() > 76 {
        b.extend_from_slice(&rest[..76]);
        b.extend_from_slice(b"\r\n");
        rest = &rest[76..];
    }
    b.extend_from_slice(rest);
    b
}

/// A part being written: a leaf with its header, or a multipart.
pub(super) struct MimeNode {
    header: String,
    body: Vec<u8>,
    multipart: String,
    children: Vec<MimeNode>,
}

impl MimeNode {
    fn leaf(header: String, body: Vec<u8>) -> Self {
        MimeNode {
            header,
            body,
            multipart: String::new(),
            children: Vec::new(),
        }
    }

    fn multipart(sub: &str, children: Vec<MimeNode>) -> Self {
        MimeNode {
            header: String::new(),
            body: Vec::new(),
            multipart: sub.to_string(),
            children,
        }
    }

    fn write(&self, w: &mut Vec<u8>) {
        if self.multipart.is_empty() {
            w.extend_from_slice(self.header.as_bytes());
            w.extend_from_slice(b"\r\n");
            w.extend_from_slice(&self.body);
            w.extend_from_slice(b"\r\n");
            return;
        }
        let boundary = random_hex(12);
        w.extend_from_slice(
            format!(
                "Content-Type: multipart/{}; boundary=\"{boundary}\"\r\n\r\n",
                self.multipart
            )
            .as_bytes(),
        );
        for c in &self.children {
            w.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            c.write(w);
        }
        w.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    }
}

fn format_addresses(list: &[EmailAddress]) -> String {
    list.iter()
        .map(|a| format_address(a.name.as_deref().unwrap_or(""), &a.email))
        .collect::<Vec<_>>()
        .join(", ")
}

fn angle_list(ids: &[String]) -> String {
    ids.iter()
        .map(|id| format!("<{}>", id.trim_matches(|c| c == '<' || c == '>')))
        .collect::<Vec<_>>()
        .join(" ")
}

fn new_message_id(from: &[EmailAddress]) -> String {
    let mut domain = "czlmail.gateway";
    if let Some(f) = from.first()
        && let Some((_, d)) = f.email.split_once('@')
        && !d.is_empty()
    {
        domain = d;
    }
    format!("{}@{domain}", random_hex(16))
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    // The OS generator does not fail on supported platforms; a zeroed buffer
    // would still give a well-formed id.
    let _ = getrandom::fill(&mut b);
    hex::encode(b)
}
