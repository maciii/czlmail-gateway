//! Explicit index-only projection. Do not pretend a local read covers the
//! implicit default projection, which may require the original provider.
use super::catalog::Scope;
use crate::mailindex::{Error, metadata::MAX_IDS};
use serde_json::{Value, json};
use std::collections::HashSet;

fn invalid(description: &str) -> Value {
    json!({"type":"invalidArguments","description":description})
}

pub(super) fn get(
    scope: &mut Scope<'_>,
    args: Value,
    created: &Value,
    plain: Option<&super::PlainSections>,
) -> Result<Value, Value> {
    let ids = match &args["ids"] {
        Value::Null => None,
        Value::Array(ids) if ids.len() > MAX_IDS => return Err(json!({"type":"requestTooLarge"})),
        Value::Array(ids) => Some(ids),
        _ => return Err(invalid("ids must be an array")),
    };
    if args["maxBodyValueBytes"].as_i64().is_some_and(|n| n < 0) {
        return Err(invalid("maxBodyValueBytes must not be negative"));
    }
    let unsupported = || json!({"type":"unknownMethod"});
    let cache=args["accountId"].as_str().is_some_and(|id|plain.is_some_and(|p|p.has_cache(id)));
    let defaults=json!(["id","blobId","threadId","mailboxIds","keywords","size","receivedAt",
        "messageId","inReplyTo","references","sender","from","to","cc","bcc","replyTo","subject",
        "sentAt","hasAttachment","preview","bodyValues","textBody","htmlBody","attachments"]);
    let props=if args["properties"].is_null()&&cache{
        defaults.as_array().expect("default fields")
    }else{args["properties"].as_array().ok_or_else(unsupported)?};
    if plain.is_none() && !args["bodyProperties"].is_null() {
        return Err(unsupported());
    }
    let mut fields = HashSet::new();
    let mut body = false;
    for prop in props {
        let name = prop.as_str().ok_or_else(unsupported)?;
        match name {
            "id" | "threadId" | "keywords" | "mailboxIds" | "size" | "blobId" | "messageId"
            | "hasAttachment" | "receivedAt" | "inReplyTo" | "references" | "sender" | "from"
            | "to" | "cc" | "bcc" | "replyTo" | "subject" | "sentAt" | "preview" => {
                fields.insert(name);
            }
            "bodyStructure" | "bodyValues" | "textBody" | "htmlBody" | "attachments"
                if plain.is_some() =>
            {
                fields.insert(name);
                body = true;
            }
            "headers" | "bodyStructure" | "bodyValues" | "textBody" | "htmlBody"
            | "attachments" => return Err(unsupported()),
            _ if name.starts_with("header:") => return Err(unsupported()),
            _ => return Err(invalid(&format!("unknown property {name:?}"))),
        }
    }
    let picks = if plain.is_some() {
        super::plain_body::properties(&args)?
    } else {
        Vec::new()
    };
    let index = scope.lookup(&args["accountId"])?;
    let mut resolved = Vec::new();
    if let Some(ids) = ids {
        let mut seen = HashSet::new();
        for id in ids {
            let requested = id.as_str().ok_or_else(unsupported)?;
            let real = match requested.strip_prefix('#').filter(|s| !s.is_empty()) {
                Some(k) => created[k].as_str().unwrap_or(""),
                None => requested,
            };
            if seen.insert(real) {
                resolved.push((real, requested));
            }
        }
    }
    let snapshot = index
        .metadata(
            ids.map(|_| resolved.as_slice()),
            (fields.contains("receivedAt"), fields.contains("sentAt")),
            body,
        )
        .map_err(|e| Error::Storage(e).method_error())?;
    let mut list = Vec::with_capacity(snapshot.list.len());
    let mut pot=1024*1024;
    for email in snapshot.list {
        let mut obj = json!({"id":email.id});
        for &name in &fields {
            obj[name] = match name {
                "threadId" => json!(email.thread),
                "keywords" => json!(email.keywords),
                "mailboxIds" => json!(email.mailboxes),
                "size" => json!(email.size),
                "blobId" => json!(format!("m{}", email.id)),
                "messageId" if email.message_id.is_empty() => Value::Null,
                "messageId" => json!([email.message_id]),
                "hasAttachment" => json!(email.has_attachment),
                // The always-returned on-wire ID is already initialized.
                "id" => continue,
                _ => match email.envelope.get(name) {
                    Some(value) => value.clone(),
                    None => continue,
                },
            };
        }
        if body {
            let text = plain.ok_or_else(unsupported)?;
            let account = args["accountId"].as_str().ok_or_else(unsupported)?;
            let structure = email.body_structure.as_deref().ok_or_else(unsupported)?;
            let body_fields = super::plain_body::project(
                text, account, &email.id, structure, &fields, &picks, &args,&mut pot,
            )?;
            obj.as_object_mut()
                .expect("Email object")
                .extend(body_fields);
        }
        list.push(obj);
    }
    Ok(
        json!({"accountId":args["accountId"],"state":snapshot.state,"list":list,"notFound":snapshot.missing}),
    )
}
