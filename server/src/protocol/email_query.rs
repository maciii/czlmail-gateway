//! Email/query over the existing local SQLite index. Provider search is not
//! approximated by silently dropping conditions or scanning message bodies.
use super::catalog::Scope;
use crate::mailindex::{Error, email_query::Selection};
use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::types::Value as Bind;
use serde::Deserialize;
use serde_json::{Value, json};

const MAX_LIMIT: i64 = 10_000;
const MAX_DEPTH: u8 = 10;

#[derive(Default)]
struct Expression {
    sql: String,
    binds: Vec<Bind>,
}
impl Expression {
    fn new(sql: impl Into<String>, binds: Vec<Bind>) -> Self {
        Self {
            sql: sql.into(),
            binds,
        }
    }
    fn literal(sql: &str) -> Self {
        Self::new(sql, vec![])
    }
    fn join(items: Vec<Self>, separator: &str, default: &str) -> Self {
        if items.is_empty() {
            return Self::literal(default);
        }
        let (mut terms, mut params) = (Vec::new(), Vec::new());
        for item in items {
            terms.push(item.sql);
            params.extend(item.binds);
        }
        Self::new(terms.join(separator), params)
    }
    fn wrap(self, prefix: &str, suffix: &str) -> Self {
        Self::new(format!("{prefix}{}{suffix}", self.sql), self.binds)
    }
}
fn response(kind: &str) -> Value {
    json!({"type":kind})
}
fn describe(kind: &str, txt: &str) -> Value {
    json!({"type":kind,"description":txt})
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Query {
    account_id: Option<String>,
    filter: Option<Value>,
    sort: Option<Vec<Option<Comparator>>>,
    position: Option<i64>,
    anchor: Option<String>,
    anchor_offset: Option<i64>,
    limit: Option<i64>,
    calculate_total: Option<bool>,
    collapse_threads: Option<bool>,
}
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Comparator {
    property: Option<String>,
    is_ascending: Option<bool>,
    keyword: Option<String>,
    // Go decodes and type-checks collation, but the local sort ignores it.
    #[serde(rename = "collation")]
    _collation: Option<String>,
}
fn go_lower(s: &str) -> String {
    s.chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}
fn like(s: &str) -> String {
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('%');
    for c in go_lower(s).chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\')
        }
        out.push(c);
    }
    out.push('%');
    out
}
fn keyword(table: &str, kw: &str) -> Expression {
    let kw = go_lower(kw);
    if matches!(kw.as_str(), "$seen" | "$flagged" | "$draft" | "$answered") {
        Expression::new(format!("{table}.{} = 1", &kw[1..]), vec![])
    } else {
        Expression::new(
            format!("EXISTS (SELECT 1 FROM json_each({table}.keywords) WHERE key = ?)"),
            vec![kw.into()],
        )
    }
}
fn thread_keyword(kw: &str, condition: &str) -> Expression {
    let common = "(SELECT 1 FROM emails t WHERE t.thread_id = emails.thread_id AND t.orphaned_from = '' AND ";
    let e = keyword("t", kw);
    match condition {
        "some" => e.wrap(&format!("EXISTS {common}"), ")"),
        "all" => e.wrap(&format!("NOT EXISTS {common}NOT "), ")"),
        _ => e.wrap(&format!("NOT EXISTS {common}"), ")"),
    }
}
fn resolve<'a>(created: &'a Value, value: &'a str) -> &'a str {
    match value.strip_prefix('#').filter(|k| !k.is_empty()) {
        Some(key) => created[key].as_str().unwrap_or_default(),
        None => value,
    }
}
fn when(s: &str) -> Result<String, Value> {
    let utc = DateTime::parse_from_rfc3339(s)
        .map_err(|_| describe("invalidArguments", "invalid date"))?
        .with_timezone(&Utc);
    let parts = utc.to_rfc3339_opts(SecondsFormat::Nanos, true);
    let parts = parts
        .trim_end_matches('Z')
        .trim_end_matches('0')
        .trim_end_matches('.');
    Ok(format!("{}+00:00", parts.replacen('T', " ", 1)))
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Filter {
    operator: Option<String>,
    conditions: Option<Vec<Value>>,
    in_mailbox: Option<String>,
    in_mailbox_other_than: Option<Vec<Option<String>>>,
    before: Option<String>,
    after: Option<String>,
    min_size: Option<i64>,
    max_size: Option<i64>,
    all_in_thread_have_keyword: Option<String>,
    some_in_thread_have_keyword: Option<String>,
    none_in_thread_have_keyword: Option<String>,
    has_keyword: Option<String>,
    not_keyword: Option<String>,
    has_attachment: Option<bool>,
    from: Option<String>,
    to: Option<String>,
    cc: Option<String>,
    subject: Option<String>,
    text: Option<String>,
    bcc: Option<String>,
    body: Option<String>,
    header: Option<Vec<Option<String>>>,
}
fn decode_filter(v: &Value, depth: u8) -> Result<Filter, Value> {
    if depth > MAX_DEPTH {
        return Err(response("unsupportedFilter"));
    }
    let map = v.as_object().ok_or_else(|| response("unsupportedFilter"))?;
    for k in map.keys() {
        if !matches!(
            k.as_str(),
            "operator"
                | "conditions"
                | "inMailbox"
                | "inMailboxOtherThan"
                | "before"
                | "after"
                | "minSize"
                | "maxSize"
                | "allInThreadHaveKeyword"
                | "someInThreadHaveKeyword"
                | "noneInThreadHaveKeyword"
                | "hasKeyword"
                | "notKeyword"
                | "hasAttachment"
                | "from"
                | "to"
                | "cc"
                | "subject"
                | "text"
                | "bcc"
                | "body"
                | "header"
        ) {
            return Err(describe(
                "unsupportedFilter",
                &format!("unsupported filter property {k:?}"),
            ));
        }
    }
    let f =
        Filter::deserialize(v).map_err(|_| describe("invalidArguments", "invalid email filter"))?;
    // Go recursively decodes child field shapes before checking account access.
    if let Some(children) = &f.conditions {
        for child in children {
            decode_filter(child, depth + 1)?;
        }
    }
    Ok(f)
}
fn plan_filter(f: Filter, created: &Value, depth: u8) -> Result<Expression, Value> {
    if let Some(op) = f.operator.as_deref().filter(|s| !s.is_empty()) {
        if !matches!(op, "AND" | "OR" | "NOT") {
            return Err(response("unsupportedFilter"));
        }
        let mut out = Vec::new();
        if let Some(children) = f.conditions {
            for child in &children {
                out.push(
                    plan_filter(decode_filter(child, depth + 1)?, created, depth + 1)?
                        .wrap("(", ")"),
                );
            }
        }
        return Ok(match op {
            "AND" => Expression::join(out, " AND ", "1"),
            "OR" => Expression::join(out, " OR ", "0"),
            _ if out.is_empty() => Expression::literal("1"),
            _ => Expression::join(out, " OR ", "0").wrap("NOT (", ")"),
        });
    }
    if f.text.is_some()
        || f.body.is_some()
        || f.bcc.is_some()
        || f.header.as_ref().is_some_and(|h| !h.is_empty())
    {
        return Err(describe(
            "unsupportedFilter",
            "This search requires the mail provider.",
        ));
    }
    let mut out = Vec::new();
    let mut add = |sql: &str, value: Bind| out.push(Expression::new(sql, vec![value]));
    if let Some(mailbox) = f.in_mailbox {
        add(
            "EXISTS (SELECT 1 FROM memberships m WHERE m.email_id = emails.id AND m.mailbox_id = ?)",
            resolve(created, &mailbox).to_owned().into(),
        )
    }
    if let Some(ids) = f.in_mailbox_other_than {
        let ids = ids
            .iter()
            .map(|id| resolve(created, id.as_deref().unwrap_or_default()))
            .collect::<Vec<_>>();
        let raw = json!(ids).to_string();
        add(
            "EXISTS (SELECT 1 FROM memberships m WHERE m.email_id = emails.id AND m.mailbox_id NOT IN (SELECT value FROM json_each(?)))",
            raw.into(),
        )
    }
    if let Some(before) = f.before {
        add("emails.received_at < ?", when(&before)?.into())
    }
    if let Some(after) = f.after {
        add("emails.received_at >= ?", when(&after)?.into())
    }
    if let Some(min) = f.min_size {
        add("emails.size >= ?", min.into())
    }
    if let Some(max) = f.max_size {
        add("emails.size < ?", max.into())
    }
    if let Some(att) = f.has_attachment {
        add("emails.has_attachment = ?", i64::from(att).into())
    }
    for (sql, v) in [
        ("lower(emails.from_addr) LIKE ? ESCAPE '\\'", f.from),
        ("lower(emails.to_addr) LIKE ? ESCAPE '\\'", f.to),
        ("lower(emails.cc) LIKE ? ESCAPE '\\'", f.cc),
        ("lower(emails.subject) LIKE ? ESCAPE '\\'", f.subject),
    ] {
        if let Some(v) = v {
            add(sql, like(&v).into())
        }
    }
    if let Some(kw) = f.has_keyword {
        out.push(keyword("emails", &kw))
    }
    if let Some(kw) = f.not_keyword {
        out.push(keyword("emails", &kw).wrap("NOT ", ""))
    }
    for (mode, kw) in [
        ("all", f.all_in_thread_have_keyword),
        ("some", f.some_in_thread_have_keyword),
        ("none", f.none_in_thread_have_keyword),
    ] {
        if let Some(kw) = kw {
            out.push(thread_keyword(&kw, mode))
        }
    }
    Ok(Expression::join(out, " AND ", "1"))
}

fn sort(c: Comparator) -> Result<Expression, Value> {
    let term = match c.property.as_deref().unwrap_or_default() {
        "receivedAt" => Expression::literal("emails.received_at"),
        "sentAt" => Expression::literal("COALESCE(emails.sent_at, emails.received_at)"),
        "size" => Expression::literal("emails.size"),
        "subject" => Expression::literal("lower(emails.subject)"),
        "from" => Expression::literal(
            "lower(COALESCE(NULLIF(json_extract(emails.from_addr, '$[0].name'), ''), json_extract(emails.from_addr, '$[0].email'), ''))",
        ),
        "to" => Expression::literal(
            "lower(COALESCE(NULLIF(json_extract(emails.to_addr, '$[0].name'), ''), json_extract(emails.to_addr, '$[0].email'), ''))",
        ),
        "hasKeyword" | "someInThreadHaveKeyword" | "allInThreadHaveKeyword" => {
            let kw = c
                .keyword
                .as_deref()
                .filter(|p| !p.is_empty())
                .ok_or_else(|| response("unsupportedSort"))?;
            match c.property.as_deref() {
                Some("hasKeyword") => keyword("emails", kw).wrap("(", ")"),
                Some("someInThreadHaveKeyword") => thread_keyword(kw, "some"),
                _ => thread_keyword(kw, "all"),
            }
        }
        _ => return Err(response("unsupportedSort")),
    };
    Ok(term.wrap(
        "",
        if c.is_ascending.unwrap_or(true) {
            " ASC"
        } else {
            " DESC"
        },
    ))
}

pub(super) fn query(scope: &mut Scope<'_>, args: Value, created: &Value) -> Result<Value, Value> {
    let args_query = Query::deserialize(&args)
        .map_err(|_| describe("invalidArguments", "invalid email query"))?;
    let filter = args_query
        .filter
        .as_ref()
        .map(|f| decode_filter(f, 0))
        .transpose()?;
    if args_query.limit.is_some_and(|n| n < 0) {
        return Err(describe("invalidArguments", "limit must not be negative"));
    }
    let index = scope.lookup(&args["accountId"])?;
    let predicate = filter
        .map(|f| plan_filter(f, created, 0))
        .transpose()?
        .unwrap_or_else(|| Expression::literal("1"));
    let mut order = Vec::new();
    if let Some(sorts) = args_query.sort {
        for c in sorts {
            order.push(sort(c.unwrap_or_default())?)
        }
    }
    if order.is_empty() {
        order.push(Expression::literal("emails.received_at DESC"))
    }
    order.push(Expression::literal("emails.id DESC"));
    let order = Expression::join(order, ", ", "");
    let pos = args_query.position.unwrap_or_default();
    let limit = args_query.limit.unwrap_or(MAX_LIMIT).min(MAX_LIMIT);
    let calc = args_query.calculate_total.unwrap_or_default();
    let collapse = args_query.collapse_threads.unwrap_or_default();
    let fast = (!collapse && args_query.anchor.is_none() && pos >= 0).then_some((limit, pos, calc));
    let rows = index
        .query_emails(
            Selection {
                predicate: predicate.sql,
                filter_values: predicate.binds,
                order: order.sql,
                order_values: order.binds,
            },
            fast,
            collapse,
        )
        .map_err(|err| Error::Storage(err).method_error())?;
    let account = args_query.account_id.unwrap_or_default();
    if fast.is_some() {
        return Ok(envelope(
            &account,
            &rows.state,
            &rows.ids,
            rows.total.map_or(pos, |n| pos.min(n)),
            rows.total,
        ));
    }
    let count = rows.ids.len() as i64;
    let start = if let Some(anchor) = args_query.anchor {
        let i = rows
            .ids
            .iter()
            .position(|s| *s == anchor)
            .ok_or_else(|| response("anchorNotFound"))? as i64;
        i.saturating_add(args_query.anchor_offset.unwrap_or_default())
    } else if pos < 0 {
        count + pos
    } else {
        pos
    }
    .clamp(0, count);
    let end = start.saturating_add(limit).min(count);
    Ok(envelope(
        &account,
        &rows.state,
        &rows.ids[start as usize..end as usize],
        start,
        calc.then_some(count),
    ))
}
fn envelope(account: &str, state: &str, ids: &[String], pos: i64, total: Option<i64>) -> Value {
    let mut out = json!({"accountId":account,"queryState":state,"canCalculateChanges":false,"position":pos,"ids":ids});
    if let Some(n) = total {
        out["total"] = json!(n)
    }
    out
}
