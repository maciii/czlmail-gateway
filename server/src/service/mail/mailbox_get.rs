use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::{Row, SqlitePool};

use super::common::{
    GetArgs, check_ids, de_null, dedupe, nullable, pick_properties, resolve_id, to_changes_response,
};
use super::{Error, Service};
use crate::pkg::jmapserver::{Call, MethodError};
use crate::service::mailindex::{IndexMailbox, TYPE_MAILBOX};

const MAILBOX_PROPERTIES: &[&str] = &[
    "id",
    "name",
    "parentId",
    "role",
    "sortOrder",
    "totalEmails",
    "unreadEmails",
    "totalThreads",
    "unreadThreads",
    "myRights",
    "isSubscribed",
];

/// The properties that change when only the counts did (Mailbox/changes
/// updatedProperties).
const MAILBOX_COUNT_PROPERTIES: &[&str] = &[
    "totalEmails",
    "unreadEmails",
    "totalThreads",
    "unreadThreads",
];

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub(super) struct MailboxRights {
    #[serde(rename = "mayReadItems")]
    may_read_items: bool,
    #[serde(rename = "mayAddItems")]
    may_add_items: bool,
    #[serde(rename = "mayRemoveItems")]
    may_remove_items: bool,
    #[serde(rename = "maySetSeen")]
    may_set_seen: bool,
    #[serde(rename = "maySetKeywords")]
    may_set_keywords: bool,
    #[serde(rename = "mayCreateChild")]
    may_create_child: bool,
    #[serde(rename = "mayRename")]
    may_rename: bool,
    #[serde(rename = "mayDelete")]
    may_delete: bool,
    #[serde(rename = "maySubmit")]
    may_submit: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct MailboxCounts {
    total_emails: i64,
    unread_emails: i64,
    total_threads: i64,
    unread_threads: i64,
}

/// Counts every mailbox in one pass (RFC 8621 §2). An unread email has
/// neither $seen nor $draft. A thread is unread for a mailbox when it has an
/// unread email outside Trash and Junk; for Trash and Junk themselves unread
/// emails anywhere count. Orphans are not there.
///
/// The unread thread sets are tested with `IN (SELECT ...)`, which SQLite
/// builds once as an indexed list; a LEFT JOIN on the CTEs scanned them for
/// every membership row (quadratic: seconds for a few thousand messages).
const MAILBOX_COUNTS_SQL: &str = "
WITH bin AS (SELECT id FROM mailboxes WHERE role IN ('trash', 'junk')),
unread AS (SELECT id, thread_id FROM emails WHERE seen = 0 AND draft = 0 AND orphaned_from = ''),
ut_all AS (SELECT DISTINCT thread_id FROM unread),
ut AS (SELECT DISTINCT u.thread_id FROM unread u
       WHERE EXISTS (SELECT 1 FROM memberships m WHERE m.email_id = u.id AND m.mailbox_id NOT IN (SELECT id FROM bin)))
SELECT ms.mailbox_id AS mailbox_id,
       COUNT(*) AS total_emails,
       SUM(CASE WHEN e.seen = 0 AND e.draft = 0 THEN 1 ELSE 0 END) AS unread_emails,
       COUNT(DISTINCT e.thread_id) AS total_threads,
       COUNT(DISTINCT CASE WHEN ms.mailbox_id IN (SELECT id FROM bin)
                           THEN CASE WHEN e.thread_id IN (SELECT thread_id FROM ut_all) THEN e.thread_id END
                           ELSE CASE WHEN e.thread_id IN (SELECT thread_id FROM ut) THEN e.thread_id END END) AS unread_threads
FROM memberships ms
JOIN mailboxes b ON b.id = ms.mailbox_id AND b.hidden = 0
JOIN emails e ON e.id = ms.email_id AND e.orphaned_from = ''
GROUP BY ms.mailbox_id";

pub(super) async fn query_mailboxes(
    db: &SqlitePool,
    sql: &str,
) -> Result<Vec<IndexMailbox>, Error> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql.to_string()))
        .fetch_all(db)
        .await?;
    Ok(rows
        .iter()
        .map(IndexMailbox::from_row)
        .collect::<Result<_, _>>()?)
}

async fn load_mailboxes(
    db: &SqlitePool,
) -> Result<(Vec<IndexMailbox>, HashMap<String, MailboxCounts>), Error> {
    // Hidden rows (Gmail's All Mail) are synced folders, not mailboxes.
    let boxes = query_mailboxes(
        db,
        "SELECT * FROM mailboxes WHERE hidden = 0 ORDER BY sort_order, name",
    )
    .await?;
    let rows = sqlx::query(MAILBOX_COUNTS_SQL).fetch_all(db).await?;
    let mut counts = HashMap::with_capacity(rows.len());
    for r in rows {
        let get = |c: &str| -> Result<i64, sqlx::Error> {
            Ok(r.try_get::<Option<i64>, _>(c)?.unwrap_or(0))
        };
        counts.insert(
            r.try_get::<String, _>("mailbox_id")?,
            MailboxCounts {
                total_emails: get("total_emails")?,
                unread_emails: get("unread_emails")?,
                total_threads: get("total_threads")?,
                unread_threads: get("unread_threads")?,
            },
        );
    }
    Ok((boxes, counts))
}

/// The last level of an IMAP folder name.
pub(super) fn leaf_name(m: &IndexMailbox) -> &str {
    if !m.delimiter.is_empty()
        && let Some(i) = m.name.rfind(&m.delimiter)
    {
        return &m.name[i + m.delimiter.len()..];
    }
    &m.name
}

fn rights_of(m: &IndexMailbox) -> MailboxRights {
    if m.virtual_ && (m.label.is_empty() || m.label.starts_with('\\')) {
        // Gmail's system labels and Archive: usable, not renamable.
        return MailboxRights {
            may_read_items: true,
            may_add_items: true,
            may_remove_items: true,
            may_set_seen: true,
            may_set_keywords: true,
            may_submit: true,
            ..MailboxRights::default()
        };
    }
    if m.no_select {
        return MailboxRights {
            may_create_child: !m.delimiter.is_empty(),
            may_rename: true,
            may_delete: true,
            ..MailboxRights::default()
        };
    }
    let inbox = m.role == "inbox";
    MailboxRights {
        may_read_items: true,
        may_add_items: true,
        may_remove_items: true,
        may_set_seen: true,
        may_set_keywords: true,
        may_create_child: !m.delimiter.is_empty(),
        may_rename: !inbox,
        may_delete: !inbox,
        may_submit: true,
    }
}

pub(super) fn mailbox_object(
    m: &IndexMailbox,
    c: MailboxCounts,
    props: &HashSet<String>,
) -> Map<String, Value> {
    let mut o = Map::new();
    o.insert("id".to_string(), Value::String(m.id.clone()));
    let mut put = |name: &str, v: Value| {
        if props.contains(name) {
            o.insert(name.to_string(), v);
        }
    };
    put("name", Value::String(leaf_name(m).to_string()));
    put("parentId", nullable(&m.parent_id));
    put("role", nullable(&m.role));
    put("sortOrder", json!(m.sort_order));
    put("totalEmails", json!(c.total_emails));
    put("unreadEmails", json!(c.unread_emails));
    put("totalThreads", json!(c.total_threads));
    put("unreadThreads", json!(c.unread_threads));
    put("myRights", json!(rights_of(m)));
    put("isSubscribed", Value::Bool(m.subscribed));
    o
}

impl Service {
    pub(super) async fn mailbox_get(&self, call: Call) -> Result<Value, Error> {
        let args: GetArgs = call.decode()?;
        check_ids(args.ids.as_ref())?;
        let props = pick_properties(
            args.properties.as_ref(),
            MAILBOX_PROPERTIES,
            MAILBOX_PROPERTIES,
        )?;
        let a = self.open(&call, &args.account_id)?;
        let state = a.state(TYPE_MAILBOX);
        let (boxes, counts) = load_mailboxes(a.idx.db()).await?;
        let mut list = Vec::new();
        let mut not_found = Vec::new();
        let count = |id: &str| counts.get(id).copied().unwrap_or_default();
        match &args.ids {
            None => {
                for m in &boxes {
                    list.push(Value::Object(mailbox_object(m, count(&m.id), &props)));
                }
            }
            Some(ids) => {
                let by_id: HashMap<&str, &IndexMailbox> =
                    boxes.iter().map(|m| (m.id.as_str(), m)).collect();
                for id in dedupe(ids) {
                    let (real, _) = resolve_id(&call, &id);
                    match by_id.get(real.as_str()) {
                        Some(m) => {
                            list.push(Value::Object(mailbox_object(m, count(&m.id), &props)))
                        }
                        None => not_found.push(id),
                    }
                }
            }
        }
        Ok(json!({"accountId": a.id, "state": state, "list": list, "notFound": not_found}))
    }

    pub(super) async fn mailbox_changes(&self, call: Call) -> Result<Value, Error> {
        let (a, mut ch) = self.changes(&call, TYPE_MAILBOX).await?;
        // Hidden rows never reach clients, so neither do their changes.
        let hidden: Vec<String> = sqlx::query_scalar("SELECT id FROM mailboxes WHERE hidden = 1")
            .fetch_all(a.idx.db())
            .await?;
        if !hidden.is_empty() {
            let hidden: HashSet<&str> = hidden.iter().map(String::as_str).collect();
            for list in [&mut ch.created, &mut ch.updated, &mut ch.destroyed] {
                list.retain(|id| !hidden.contains(id.as_str()));
            }
        }
        let counts_only = ch.counts_only && ch.created.is_empty() && ch.destroyed.is_empty();
        let mut resp = serde_json::to_value(to_changes_response(&a.id, ch))
            .map_err(|e| Error::Other(Box::new(e)))?;
        if let Value::Object(o) = &mut resp {
            o.insert(
                "updatedProperties".to_string(),
                if counts_only {
                    json!(MAILBOX_COUNT_PROPERTIES)
                } else {
                    Value::Null
                },
            );
        }
        Ok(resp)
    }

    pub(super) async fn mailbox_query(&self, call: Call) -> Result<Value, Error> {
        #[derive(Deserialize)]
        struct Args {
            #[serde(rename = "accountId", default, deserialize_with = "de_null")]
            account_id: String,
            #[serde(default)]
            filter: Option<MailboxFilter>,
            #[serde(default, deserialize_with = "de_null")]
            sort: Vec<Comparator>,
            #[serde(default, deserialize_with = "de_null")]
            position: i64,
            #[serde(default)]
            anchor: Option<String>,
            #[serde(rename = "anchorOffset", default, deserialize_with = "de_null")]
            anchor_offset: i64,
            #[serde(default)]
            limit: Option<i64>,
            #[serde(rename = "calculateTotal", default, deserialize_with = "de_null")]
            calculate_total: bool,
            #[serde(rename = "sortAsTree", default, deserialize_with = "de_null")]
            sort_as_tree: bool,
            #[serde(rename = "filterAsTree", default, deserialize_with = "de_null")]
            filter_as_tree: bool,
        }
        let args: Args = call.decode()?;
        let a = self.open(&call, &args.account_id)?;
        let state = a.state(TYPE_MAILBOX);
        let mut boxes = query_mailboxes(
            a.idx.db(),
            "SELECT * FROM mailboxes WHERE hidden = 0 ORDER BY name",
        )
        .await?;
        for c in &args.sort {
            if c.property != "sortOrder" && c.property != "name" {
                return Err(MethodError::unsupported_sort().into());
            }
        }
        boxes.sort_by(|x, y| {
            for c in &args.sort {
                let mut d = if c.property == "sortOrder" {
                    x.sort_order.cmp(&y.sort_order)
                } else {
                    leaf_name(x)
                        .to_lowercase()
                        .cmp(&leaf_name(y).to_lowercase())
                };
                if !c.ascending() {
                    d = d.reverse();
                }
                if d.is_ne() {
                    return d;
                }
            }
            x.name.cmp(&y.name)
        });
        let by_id: HashMap<&str, &IndexMailbox> =
            boxes.iter().map(|m| (m.id.as_str(), m)).collect();
        let mut matched: HashMap<&str, bool> = HashMap::with_capacity(boxes.len());
        for m in &boxes {
            let ok = match &args.filter {
                Some(f) => f.matches(m)?,
                None => true,
            };
            matched.insert(m.id.as_str(), ok);
        }
        if args.filter_as_tree {
            // A mailbox only matches when all its ancestors match too.
            let snapshot = matched.clone();
            for m in &boxes {
                let mut ok = snapshot[m.id.as_str()];
                let mut p = m.parent_id.as_str();
                let mut depth = 0;
                while ok && !p.is_empty() && depth < boxes.len() {
                    let Some(pm) = by_id.get(p) else { break };
                    ok = snapshot[p];
                    p = pm.parent_id.as_str();
                    depth += 1;
                }
                matched.insert(m.id.as_str(), ok);
            }
        }
        let ordered: Vec<&IndexMailbox> = if args.sort_as_tree {
            tree_order(&boxes)
        } else {
            boxes.iter().collect()
        };
        let ids: Vec<String> = ordered
            .iter()
            .filter(|m| matched.get(m.id.as_str()).copied().unwrap_or(false))
            .map(|m| m.id.clone())
            .collect();
        page_ids(
            ids,
            args.position,
            args.anchor.as_deref(),
            args.anchor_offset,
            args.limit,
            args.calculate_total,
            &a.id,
            &state,
            false,
        )
    }
}

/// A Mailbox/query FilterOperator or FilterCondition.
#[derive(Debug, Default, Deserialize)]
struct MailboxFilter {
    #[serde(default, deserialize_with = "de_null")]
    operator: String,
    #[serde(default, deserialize_with = "de_null")]
    conditions: Vec<MailboxFilter>,
    /// String|null: absent, null and a value differ.
    #[serde(rename = "parentId", default)]
    parent_id: Option<Value>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    role: Option<Value>,
    #[serde(rename = "hasAnyRole", default)]
    has_any_role: Option<bool>,
    #[serde(rename = "isSubscribed", default)]
    is_subscribed: Option<bool>,
}

/// Decodes a String|null filter value: None when absent.
fn opt_string(v: &Option<Value>) -> Result<Option<String>, MethodError> {
    match v {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(String::new())),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(MethodError::unsupported_filter()),
    }
}

impl MailboxFilter {
    fn matches(&self, m: &IndexMailbox) -> Result<bool, MethodError> {
        if !self.operator.is_empty() {
            if !matches!(self.operator.as_str(), "AND" | "OR" | "NOT") {
                return Err(MethodError::unsupported_filter());
            }
            let (mut any, mut all) = (false, true);
            for c in &self.conditions {
                let ok = c.matches(m)?;
                any |= ok;
                all &= ok;
            }
            return Ok(match self.operator.as_str() {
                "AND" => all,
                "OR" => any,
                _ => !any,
            });
        }
        if let Some(v) = opt_string(&self.parent_id)?
            && v != m.parent_id
        {
            return Ok(false);
        }
        if let Some(v) = opt_string(&self.role)?
            && v != m.role
        {
            return Ok(false);
        }
        if let Some(n) = &self.name
            && !leaf_name(m).to_lowercase().contains(&n.to_lowercase())
        {
            return Ok(false);
        }
        if let Some(h) = self.has_any_role
            && h != !m.role.is_empty()
        {
            return Ok(false);
        }
        if let Some(s) = self.is_subscribed
            && s != m.subscribed
        {
            return Ok(false);
        }
        Ok(true)
    }
}

/// A sort Comparator.
#[derive(Debug, Default, Deserialize)]
pub(super) struct Comparator {
    #[serde(default, deserialize_with = "de_null")]
    pub(super) property: String,
    #[serde(rename = "isAscending", default)]
    pub(super) is_ascending: Option<bool>,
    #[serde(rename = "collation", default, deserialize_with = "de_null")]
    pub(super) _collation: String,
    #[serde(default, deserialize_with = "de_null")]
    pub(super) keyword: String,
}

impl Comparator {
    pub(super) fn ascending(&self) -> bool {
        self.is_ascending.unwrap_or(true)
    }
}

/// Lists parents before their children, siblings in the given order.
fn tree_order(boxes: &[IndexMailbox]) -> Vec<&IndexMailbox> {
    let ids: HashSet<&str> = boxes.iter().map(|m| m.id.as_str()).collect();
    let mut children: HashMap<&str, Vec<&IndexMailbox>> = HashMap::new();
    for m in boxes {
        let p = if ids.contains(m.parent_id.as_str()) {
            m.parent_id.as_str()
        } else {
            ""
        };
        children.entry(p).or_default().push(m);
    }
    let mut out = Vec::with_capacity(boxes.len());
    let mut stack: Vec<std::slice::Iter<'_, &IndexMailbox>> = Vec::new();
    if let Some(top) = children.get("") {
        stack.push(top.iter());
    }
    while let Some(it) = stack.last_mut() {
        match it.next() {
            Some(m) => {
                out.push(*m);
                if out.len() > boxes.len() {
                    break;
                }
                if let Some(kids) = children.get(m.id.as_str()) {
                    stack.push(kids.iter());
                }
            }
            None => {
                stack.pop();
            }
        }
    }
    out
}

/// Applies position / anchor / limit to a full result (RFC 8620 §5.5).
#[allow(clippy::too_many_arguments)]
pub(super) fn page_ids(
    ids: Vec<String>,
    position: i64,
    anchor: Option<&str>,
    anchor_offset: i64,
    limit: Option<i64>,
    calc_total: bool,
    account_id: &str,
    state: &str,
    can_calc: bool,
) -> Result<Value, Error> {
    if limit.is_some_and(|l| l < 0) {
        return Err(MethodError::invalid_arguments("limit must not be negative").into());
    }
    let len = ids.len() as i64;
    let mut start = position;
    if let Some(anchor) = anchor {
        let Some(i) = ids.iter().position(|id| id == anchor) else {
            return Err(MethodError::anchor_not_found().into());
        };
        start = (i as i64 + anchor_offset).max(0);
    } else if start < 0 {
        start = (len + start).max(0);
    }
    let start = start.min(len);
    let end = match limit {
        Some(l) => start.saturating_add(l).min(len),
        None => len,
    };
    let (s, e) = (start as usize, end as usize);
    let mut out = json!({"accountId": account_id, "queryState": state, "canCalculateChanges": can_calc,
        "position": start, "ids": &ids[s..e]});
    if calc_total && let Value::Object(o) = &mut out {
        o.insert("total".to_string(), json!(len));
    }
    Ok(out)
}
