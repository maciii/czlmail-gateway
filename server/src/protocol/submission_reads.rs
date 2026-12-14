//! Account-scoped historical submission and stored identity reads. No
//! sending, draft fetch, credential access, identity provisioning, or write.
use super::{catalog::Scope, mailbox, registry::canonical};
use chrono::DateTime;
use rusqlite::{Connection, params};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const CAPABILITY: &str = "urn:ietf:params:jmap:submission";
const IDENTITY: &str = "Identity";
const SUBMISSION: &str = "EmailSubmission";
const STORED_LIMIT: usize = 5_000;
const IDS: usize = 500;
const IDENTITY_FIELDS: &[&str] =
    &["id","name","email","replyTo","bcc","textSignature","htmlSignature","mayDelete"];
const SUBMISSION_FIELDS: &[&str] =
    &["id","identityId","emailId","threadId","envelope","sendAt","undoStatus",
      "deliveryStatus","dsnBlobIds","mdnBlobIds"];

fn problem(kind: &str) -> Value { json!({"type":kind}) }
fn fail<T>(_: T) -> Value { problem("serverFail") }
fn invalid(detail: &str) -> Value { json!({"type":"invalidArguments","description":detail}) }
fn unavailable() -> Value {
    json!({"type":"serverUnavailable","czlUpstream":{"status":"syncing","code":50310}})
}

fn known_account<'a>(scope: &Scope<'_>, args: &'a Value) -> Result<&'a str, Value> {
    if !args["accountId"].is_null() && !args["accountId"].is_string() {
        return Err(invalid("accountId must be a string"));
    }
    args["accountId"].as_str().filter(|k| scope.has_account(k))
        .ok_or_else(|| problem("accountNotFound"))
}

fn floor(db: &Connection, account: &str, kind: &str) -> rusqlite::Result<i64> {
    db.query_row(
        "SELECT coalesce(max(min_seq),0) FROM object_change_floors WHERE account_id=? AND type=?",
        params![account,kind], |r| r.get(0),
    )
}
pub(super) fn state(db: &Connection, account: &str, kind: &str) -> rusqlite::Result<i64> {
    let state: i64 = db.query_row(
        "SELECT coalesce(max(seq),0) FROM object_changes WHERE account_id=? AND type=?",
        params![account,kind], |r| r.get(0),
    )?;
    if state == 0 { floor(db, account, kind) } else { Ok(state) }
}
fn json_field(raw: String) -> Value {
    serde_json::from_str(&raw).unwrap_or_default()
}
fn addresses(raw: Option<String>) -> Value {
    let v = raw.map(json_field).unwrap_or_default();
    if v.as_array().is_some_and(|a| !a.is_empty()) { v } else { Value::Null }
}
fn projection(value: Value, properties: Option<&[Value]>) -> Value {
    let Some(properties) = properties else { return value; };
    let mut obj = Map::from_iter([("id".into(), value["id"].clone())]);
    for p in properties.iter().filter_map(Value::as_str) {
        if let Some(v) = value.get(p) { obj.insert(p.into(), v.clone()); }
    }
    Value::Object(obj)
}
pub(super) fn has_identities(db: &Connection, account: &str) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM identities WHERE account_id=? AND source IN ('primary','provider'))",
        [account], |r| r.get(0),
    )
}
fn identity_rows(db: &Connection, account: &str) -> Result<Vec<Value>, Value> {
    if !has_identities(db, account).map_err(fail)? {
        // Go may provision or fetch identities on first use. This read has
        // no provider and never invents a sender or writes the legacy DB.
        return Err(unavailable());
    }
    let mut q = db.prepare(
        "SELECT public_id,name,email,reply_to,bcc,text_signature,html_signature,source
         FROM identities WHERE account_id=?
         ORDER BY CASE source WHEN 'primary' THEN 0 WHEN 'provider' THEN 1 ELSE 2 END,id LIMIT 5001"
    ).map_err(fail)?;
    let rows = q.query_map([account], |r| {
        let source: String = r.get(7)?;
        Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,Option<String>>(1)?.unwrap_or_default(),
            "email":r.get::<_,String>(2)?,"replyTo":addresses(r.get(3)?),"bcc":addresses(r.get(4)?),
            "textSignature":r.get::<_,Option<String>>(5)?.unwrap_or_default(),
            "htmlSignature":r.get::<_,Option<String>>(6)?.unwrap_or_default(),"mayDelete":source=="alias"}))
    }).map_err(fail)?.collect::<rusqlite::Result<Vec<_>>>().map_err(fail)?;
    if rows.len() > STORED_LIMIT { return Err(problem("requestTooLarge")); }
    Ok(rows)
}

fn submissions(db: &Connection, account: &str, ids: Option<&[Value]>) -> Result<Vec<Value>, Value> {
    let mut args = vec![rusqlite::types::Value::Text(account.into())];
    let filter = if let Some(ids) = ids {
        if ids.is_empty() { return Ok(Vec::new()); }
        args.extend(ids.iter().map(|v| rusqlite::types::Value::Text(v.as_str().unwrap_or_default().into())));
        format!(" AND public_id IN ({})", std::iter::repeat_n("?", ids.len()).collect::<Vec<_>>().join(","))
    } else { String::new() };
    // Only the fixed placeholder list above varies, not any SQL identifier.
    let mut q = db.prepare(&format!(
        "SELECT public_id,identity_id,email_id,thread_id,envelope,send_at,undo_status,delivery_status
         FROM email_submissions WHERE account_id=?{filter} ORDER BY id LIMIT 500"
    )).map_err(fail)?;
    let mut cursor = q.query(rusqlite::params_from_iter(args.iter())).map_err(fail)?;
    let mut out = Vec::new();
    while let Some(row) = cursor.next().map_err(fail)? {
        let raw: String = row.get(5).map_err(fail)?;
        let at = canonical(Some(&raw)).ok_or_else(|| problem("serverFail"))?;
        let seconds = at.split_once('.').map(|(seconds, _)| format!("{seconds}Z"));
        let at = seconds.unwrap_or(at);
        out.push(json!({
            "id":row.get::<_,String>(0).map_err(fail)?,"identityId":row.get::<_,String>(1).map_err(fail)?,
            "emailId":row.get::<_,String>(2).map_err(fail)?,"threadId":row.get::<_,String>(3).map_err(fail)?,
            "envelope":json_field(row.get(4).map_err(fail)?),"sendAt":at,"undoStatus":row.get::<_,String>(6).map_err(fail)?,
            "deliveryStatus":json_field(row.get(7).map_err(fail)?),"dsnBlobIds":[],"mdnBlobIds":[]
        }));
    }
    Ok(out)
}

pub(super) fn get(
    db: &Connection, scope: &Scope<'_>, args: Value, identity: bool,
) -> Result<Value, Value> {
    let ids = mailbox::strings(&args,"ids")?;
    let properties = mailbox::strings(&args,"properties")?;
    let account = known_account(scope, &args)?;
    let fields = if identity { IDENTITY_FIELDS } else { SUBMISSION_FIELDS };
    if let Some(key) = properties.into_iter().flatten()
        .map(|v| v.as_str().unwrap_or_default()).find(|p| !fields.contains(p))
    {
        return Err(invalid(&format!("unknown property {key}")));
    }
    if ids.is_some_and(|xs| xs.len() > IDS) { return Err(problem("requestTooLarge")); }
    let tx = db.unchecked_transaction().map_err(fail)?;
    let mut not_found = Vec::new();
    let mut rows = if identity { identity_rows(&tx, account)? } else { submissions(&tx, account, ids)? };
    if let Some(ids) = ids {
        let found: BTreeMap<_, _> = rows.iter().filter_map(|v| {
            Some((v["id"].as_str()?,v))
        }).collect();
        not_found.extend(ids.iter().map(|id| id.as_str().unwrap_or_default())
            .filter(|id| !found.contains_key(id)));
        if identity {
            // Identity/get preserves requested order and duplicates; the
            // submission SQL uses IN and orders by original row id instead.
            rows = ids.iter().filter_map(|id| found.get(id.as_str().unwrap_or_default()).map(|v| (**v).clone())).collect();
        }
    }
    let token = state(&tx, account, if identity { IDENTITY } else { SUBMISSION }).map_err(fail)?;
    tx.commit().map_err(fail)?;
    let rows: Vec<_> = rows.into_iter().map(|v| projection(v, properties)).collect();
    Ok(json!({"accountId":account,"state":token.to_string(),"list":rows,"notFound":not_found}))
}

pub(super) fn changes(
    db: &Connection, scope: &Scope<'_>, args: Value, identity: bool,
) -> Result<Value, Value> {
    let account = known_account(scope, &args)?;
    let kind = if identity { IDENTITY } else { SUBMISSION };
    let since = args["sinceState"].as_str().unwrap_or_default();
    let from = since.parse::<i64>().ok().filter(|v| *v >= 0)
        .ok_or_else(|| problem("cannotCalculateChanges"))?;
    let max = if args["maxChanges"].is_null() { STORED_LIMIT }
        else { args["maxChanges"].as_u64().filter(|n| *n > 0)
            .map(|n| n.min(STORED_LIMIT as u64) as usize)
            .ok_or_else(|| invalid("maxChanges must be positive"))? };
    let tx = db.unchecked_transaction().map_err(fail)?;
    if identity && !has_identities(&tx, account).map_err(fail)? { return Err(unavailable()); }
    let current = state(&tx, account, kind).map_err(fail)?;
    if from < floor(&tx, account, kind).map_err(fail)? || from > current {
        return Err(problem("cannotCalculateChanges"));
    }
    let mut first = BTreeMap::new();
    let mut last = BTreeMap::new();
    let mut order = Vec::new();
    let mut end = current;
    let mut more = false;
    {
        let mut q = tx.prepare("SELECT seq,object_id,kind FROM object_changes
            WHERE account_id=? AND type=? AND seq>? ORDER BY seq LIMIT ?").map_err(fail)?;
        let mut rows = q.query(params![account,kind,from,(max+1) as i64]).map_err(fail)?;
        for at in 0..=max {
            let Some(row) = rows.next().map_err(fail)? else { break; };
            if at == max { more = true; break; }
            end = row.get(0).map_err(fail)?;
            let id: String = row.get(1).map_err(fail)?;
            let status: String = row.get(2).map_err(fail)?;
            if !first.contains_key(&id) { first.insert(id.clone(), status.clone()); order.push(id.clone()); }
            last.insert(id,status);
        }
    }
    tx.commit().map_err(fail)?;
    let mut created = Vec::new();
    let mut updated = Vec::new();
    let mut destroyed = Vec::new();
    for id in order {
        match (first[id.as_str()].as_str(), last[id.as_str()].as_str()) {
            ("created","destroyed") => {}
            (_,"destroyed") => destroyed.push(id),
            ("created",_) => created.push(id),
            _ => updated.push(id),
        }
    }
    Ok(json!({"accountId":account,"oldState":since,"newState":if more{end}else{current}.to_string(),
        "hasMoreChanges":more,"created":created,"updated":updated,"destroyed":destroyed}))
}

struct Sortable {
    id: String,
    identity: String,
    email: String,
    thread: String,
    status: String,
    time: chrono::DateTime<chrono::FixedOffset>,
}

pub(super) fn query(db: &Connection, scope: &Scope<'_>, args: Value) -> Result<Value, Value> {
    let account = known_account(scope, &args)?;
    let filter = &args["filter"];
    if !(filter.is_null() || filter.is_object()) { return Err(invalid("filter must be an object")); }
    if !filter["operator"].is_null() {
        return Err(problem("unsupportedFilter"));
    }
    let id_filter = |field| -> Result<Option<BTreeSet<&str>>, Value> {
        Ok(mailbox::strings(filter, field)?.map(|xs| {
            xs.iter().map(|v| v.as_str().unwrap_or_default()).collect()
        }))
    };
    let identity = id_filter("identityIds")?;
    let email = id_filter("emailIds")?;
    let thread = id_filter("threadIds")?;
    let parse_date = |field: &str| {
        if filter[field].is_null() { return Ok(None); }
        let raw = filter[field].as_str().ok_or_else(|| invalid("expected UTCDate"))?;
        DateTime::parse_from_rfc3339(raw).map(Some)
            .map_err(|_| invalid(&format!("invalid UTCDate {raw}")))
    };
    let before = parse_date("before")?;
    let after = parse_date("after")?;
    let undo = filter["undoStatus"].as_str();
    if !filter["undoStatus"].is_null() && undo.is_none() {
        return Err(invalid("undoStatus must be a string"));
    }
    let mut sort = Vec::new();
    let comparators = match &args["sort"] {
        Value::Null => &[][..],
        Value::Array(rows) => rows.as_slice(),
        _ => return Err(invalid("sort must be an array")),
    };
    for row in comparators {
        let property = row["property"].as_str().unwrap_or_default();
        if !matches!(property, "emailId" | "threadId" | "sentAt") {
            return Err(problem("unsupportedSort"));
        }
        let asc = if row["isAscending"].is_null() { true } else {
            row["isAscending"].as_bool().ok_or_else(|| invalid("isAscending must be a boolean"))?
        };
        sort.push((property, asc));
    }

    let tx = db.unchecked_transaction().map_err(fail)?;
    let mut full = Vec::new();
    {
        let mut q = tx.prepare(
            "SELECT public_id,identity_id,email_id,thread_id,undo_status,send_at
             FROM email_submissions WHERE account_id=? ORDER BY id LIMIT 5001"
        ).map_err(fail)?;
        let mut rows = q.query([account]).map_err(fail)?;
        let mut loaded = 0;
        while let Some(row) = rows.next().map_err(fail)? {
            loaded += 1;
            if loaded > STORED_LIMIT { return Err(problem("requestTooLarge")); }
            let raw: String = row.get(5).map_err(fail)?;
            let moment = canonical(Some(&raw)).ok_or_else(|| problem("serverFail"))?;
            let row = Sortable {
                id:row.get(0).map_err(fail)?, identity:row.get(1).map_err(fail)?,
                email:row.get(2).map_err(fail)?, thread:row.get(3).map_err(fail)?,
                status:row.get(4).map_err(fail)?,
                time:DateTime::parse_from_rfc3339(&moment).map_err(fail)?,
            };
            let match_ids = |filter: &Option<BTreeSet<&str>>, value: &str| {
                filter.as_ref().is_none_or(|set| set.contains(value))
            };
            if !match_ids(&identity, &row.identity) || !match_ids(&email, &row.email) ||
                !match_ids(&thread, &row.thread) || undo.is_some_and(|v| v != row.status.as_str()) ||
                before.as_ref().is_some_and(|v| &row.time >= v) ||
                after.as_ref().is_some_and(|v| &row.time < v)
            {
                continue;
            }
            full.push(row);
        }
    }
    // Stable sorting preserves the old id-ascending tiebreaker.
    full.sort_by(|a,b| {
        for &(property, ascending) in &sort {
            let cmp = match property {
                "emailId" => a.email.cmp(&b.email),
                "threadId" => a.thread.cmp(&b.thread),
                _ => a.time.cmp(&b.time),
            };
            if !cmp.is_eq() { return if ascending { cmp } else { cmp.reverse() }; }
        }
        std::cmp::Ordering::Equal
    });
    let read_number = |key: &str| {
        if args[key].is_null() { Ok(0) }
        else { args[key].as_i64().ok_or_else(|| invalid(&format!("{key} must be an integer"))) }
    };
    let length = full.len() as i64;
    let position = if let Some(anchor) = args["anchor"].as_str() {
        let at = full.iter().position(|row| row.id == anchor).ok_or_else(|| problem("anchorNotFound"))?;
        (at as i64).saturating_add(read_number("anchorOffset")?)
    } else if !args["anchor"].is_null() { return Err(invalid("anchor must be a string")); }
      else {
          let pos = read_number("position")?;
          if pos < 0 { length.saturating_add(pos) } else { pos }
      }.clamp(0,length) as usize;
    let max = if args["limit"].is_null() { full.len() }
        else { args["limit"].as_u64().ok_or_else(|| invalid("limit must not be negative"))?
            .min(full.len() as u64) as usize };
    let ids: Vec<&str> = full[position..].iter().take(max).map(|row| row.id.as_str()).collect();
    let token = state(&tx,account,SUBMISSION).map_err(fail)?;
    tx.commit().map_err(fail)?;
    let mut output = json!({"accountId":account,"position":position,"ids":ids,
        "queryState":token.to_string(),"canCalculateChanges":false});
    match &args["calculateTotal"] {
        Value::Bool(true) => output["total"] = json!(length),
        Value::Bool(false) | Value::Null => {},
        _ => return Err(invalid("calculateTotal must be a boolean")),
    }
    Ok(output)
}
