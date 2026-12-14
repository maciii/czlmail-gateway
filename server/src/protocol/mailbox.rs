//! Mailbox/get metadata, not permission to perform a mailbox mutation.
use super::catalog::Scope;
use crate::mailindex::{Error, mailbox::Mailbox, metadata::MAX_IDS};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

const FIELDS: [&str; 11] = [
    "id",
    "name",
    "parentId",
    "role",
    "sortOrder",
    "isSubscribed",
    "myRights",
    "totalEmails",
    "unreadEmails",
    "totalThreads",
    "unreadThreads",
];

fn rights(b: &Mailbox) -> Value {
    // Virtual system labels take precedence even if NOSELECT is present.
    let usable = b.system_label || !b.no_select;
    let mutable = !b.system_label && (b.no_select || b.role != "inbox");
    json!({
        "mayReadItems":usable, "mayAddItems":usable,"mayRemoveItems":usable,
        "maySetSeen":usable,"maySetKeywords":usable,"maySubmit":usable,
        "mayCreateChild":!b.system_label&&b.hierarchical,"mayRename":mutable,"mayDelete":mutable
    })
}

fn object(b: &Mailbox, props: &HashSet<&str>) -> Value {
    let mut out = json!({"id":b.id});
    for &field in props {
        out[field] = match field {
            "name" => json!(b.name),
            "role" => json!((!b.role.is_empty()).then_some(&b.role)),
            "parentId" => json!((!b.parent.is_empty()).then_some(&b.parent)),
            "sortOrder" => json!(b.order),
            "isSubscribed" => json!(b.subscribed),
            "myRights" => rights(b),
            "totalEmails" => json!(b.counts.total_emails),
            "unreadEmails" => json!(b.counts.unread_emails),
            "totalThreads" => json!(b.counts.total_threads),
            "unreadThreads" => json!(b.counts.unread_threads),
            _ => continue,
        }
    }
    out
}

pub(super) fn decode_error(v: &Value, key: &str, target: &str) -> Value {
    let kind = match v {
        Value::Bool(_) => "bool",
        Value::Object(_) => "object",
        Value::Number(_) => "number",
        Value::Array(_) => "array",
        Value::String(_) => "string",
        Value::Null => "null",
    };
    json!({"type":"invalidArguments","description":format!("json: cannot unmarshal {kind} into Go struct field getArgs.{key} of type {target}")})
}

// Decode the element types without allocating a second oversized list.
// Go decodes null elements in []string as empty strings.
pub(super) fn strings<'a>(args: &'a Value, key: &str) -> Result<Option<&'a [Value]>, Value> {
    match &args[key] {
        Value::Null => Ok(None),
        Value::Array(values) => {
            if let Some(v) = values.iter().find(|v| !v.is_null() && !v.is_string()) {
                return Err(decode_error(v, key, "string"));
            }
            Ok(Some(values))
        }
        other => Err(decode_error(other, key, "[]string")),
    }
}

pub(super) fn get(scope: &mut Scope<'_>, args: Value, created: &Value) -> Result<Value, Value> {
    if !args["accountId"].is_null() && !args["accountId"].is_string() {
        return Err(decode_error(&args["accountId"], "accountId", "string"));
    }
    // call.Decode precedes checkIDs; pickProperties follows it.
    let ids = strings(&args, "ids")?;
    let properties = strings(&args, "properties")?;
    if ids.is_some_and(|v| v.len() > MAX_IDS) {
        return Err(json!({"type":"requestTooLarge"}));
    }
    let mut props = HashSet::new();
    if let Some(properties) = properties {
        for value in properties {
            let name = value.as_str().unwrap_or_default();
            if !FIELDS.contains(&name) {
                return Err(
                    json!({"type":"invalidArguments","description":format!("unknown property {name:?}")}),
                );
            }
            props.insert(name);
        }
    } else {
        props.extend(FIELDS);
    }
    let index = scope.lookup(&args["accountId"])?;
    let need_counts = props.iter().any(|k| {
        matches!(
            *k,
            "totalEmails" | "unreadEmails" | "totalThreads" | "unreadThreads"
        )
    });
    let snapshot = index
        .mailboxes(need_counts)
        .map_err(|e| Error::Storage(e).method_error())?;
    let mut list = Vec::new();
    let mut missing = Vec::new();
    if let Some(ids) = ids {
        let by_id: HashMap<_, _> = snapshot.boxes.iter().map(|b| (b.id.as_str(), b)).collect();
        let mut seen = HashSet::new();
        // Unlike Email/get, the Go Mailbox/get deduplicates before resolving.
        for value in ids {
            let id = value.as_str().unwrap_or_default();
            if !seen.insert(id) {
                continue;
            }
            let actual = match id.strip_prefix('#').filter(|s| !s.is_empty()) {
                Some(key) => created[key].as_str().unwrap_or(""),
                None => id,
            };
            if let Some(b) = by_id.get(actual) {
                list.push(object(b, &props))
            } else {
                missing.push(id)
            }
        }
    } else {
        list.extend(snapshot.boxes.iter().map(|b| object(b, &props)));
    }
    Ok(json!({"accountId":args["accountId"],"state":snapshot.state,"list":list,"notFound":missing}))
}
