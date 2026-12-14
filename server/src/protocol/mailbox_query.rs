//! The existing Mailbox list query, against the app-selected read-only index.
use super::catalog::Scope;
use crate::mailindex::{Error, mailbox::Mailbox};
use serde_json::{Value, json};
use std::{cmp::Ordering, collections::HashMap};

fn method_error(kind: &str) -> Value {
    json!({"type":kind})
}
fn invalid(description: &str) -> Value {
    json!({"type":"invalidArguments","description":description})
}
fn type_error(v: &Value, structure: &str, field: &str, target: &str) -> Value {
    let kind = match v {
        Value::Bool(_) => "bool",
        Value::Object(_) => "object",
        Value::Array(_) => "array",
        Value::String(_) => "string",
        Value::Number(_) => "number",
        Value::Null => "null",
    };
    let kind = if kind == "number" && target == "int" {
        format!("number {v}")
    } else {
        kind.to_owned()
    };
    invalid(&format!(
        "json: cannot unmarshal {kind} into Go struct field {structure}.{field} of type {target}"
    ))
}

fn lower(value: &str) -> String {
    value
        .chars()
        .map(|ch| ch.to_lowercase().next().unwrap_or(ch))
        .collect()
}

#[derive(Default)]
struct Query<'a> {
    account: &'a str,
    filter: Option<Filter<'a>>,
    sort: Vec<Comparator<'a>>,
    pos: i64,
    anchor: Option<&'a str>,
    offset: i64,
    limit: Option<i64>,
    total: bool,
    sort_tree: bool,
    filter_tree: bool,
}

struct Comparator<'a> {
    property: &'a str,
    asc: bool,
}
#[derive(Default)]
struct Filter<'a> {
    operator: &'a str,
    children: Vec<Filter<'a>>,
    parent: Option<&'a Value>,
    role: Option<&'a Value>,
    name: Option<String>,
    any_role: Option<bool>,
    subscribed: Option<bool>,
}

fn text<'a>(v: &'a Value, s: &str, f: &str) -> Result<Option<&'a str>, Value> {
    if v.is_null() {
        Ok(None)
    } else {
        v.as_str()
            .map(Some)
            .ok_or_else(|| type_error(v, s, f, "string"))
    }
}
fn boolean(v: &Value, s: &str, f: &str) -> Result<Option<bool>, Value> {
    if v.is_null() {
        Ok(None)
    } else {
        v.as_bool()
            .map(Some)
            .ok_or_else(|| type_error(v, s, f, "bool"))
    }
}
fn number(v: &Value, f: &str) -> Result<Option<i64>, Value> {
    if v.is_null() {
        Ok(None)
    } else {
        v.as_i64()
            .map(Some)
            .ok_or_else(|| type_error(v, "", f, "int"))
    }
}

impl<'a> Filter<'a> {
    fn decode(v: &'a Value, field: &str) -> Result<Self, Value> {
        let values = v
            .as_object()
            .ok_or_else(|| type_error(v, "", field, "mail.mailboxFilter"))?;
        let mut filter = Self::default();
        for (key, val) in values {
            let f = format!("{field}.{key}");
            match key.as_str() {
                "operator" => filter.operator = text(val, "mailboxFilter", &f)?.unwrap_or_default(),
                "conditions" if !val.is_null() => {
                    let arr = val.as_array().ok_or_else(|| {
                        type_error(val, "mailboxFilter", &f, "[]*mail.mailboxFilter")
                    })?;
                    filter.children = arr
                        .iter()
                        .map(|child| {
                            if child.is_null() {
                                return Err(method_error("unsupportedFilter"));
                            }
                            Self::decode(child, &f)
                        })
                        .collect::<Result<_, _>>()?;
                }
                "parentId" => filter.parent = Some(val),
                "role" => filter.role = Some(val),
                "name" => filter.name = text(val, "mailboxFilter", &f)?.map(lower),
                "hasAnyRole" => filter.any_role = boolean(val, "mailboxFilter", &f)?,
                "isSubscribed" => filter.subscribed = boolean(val, "mailboxFilter", &f)?,
                _ => {}
            }
        }
        Ok(filter)
    }

    fn matches(&self, b: &Mailbox) -> Result<bool, Value> {
        if !self.operator.is_empty() {
            if !matches!(self.operator, "AND" | "OR" | "NOT") {
                return Err(method_error("unsupportedFilter"));
            }
            let (mut any, mut all) = (false, true);
            for child in &self.children {
                let valid = child.matches(b)?;
                any |= valid;
                all &= valid;
            }
            return Ok(match self.operator {
                "AND" => all,
                "OR" => any,
                _ => !any,
            });
        }
        for (condition, current) in [
            (self.parent, b.parent.as_str()),
            (self.role, b.role.as_str()),
        ] {
            if let Some(condition) = condition {
                let expected = if condition.is_null() {
                    ""
                } else {
                    condition
                        .as_str()
                        .ok_or_else(|| method_error("unsupportedFilter"))?
                };
                if expected != current {
                    return Ok(false);
                }
            }
        }
        Ok(self
            .name
            .as_ref()
            .is_none_or(|n| lower(&b.name).contains(n))
            && self.any_role.is_none_or(|any| any != b.role.is_empty())
            && self.subscribed.is_none_or(|sub| sub == b.subscribed))
    }
}

impl<'a> Query<'a> {
    fn decode(args: &'a Value) -> Result<Self, Value> {
        let mut q = Self::default();
        if let Some(args) = args.as_object() {
            for (field, v) in args {
                match field.as_str() {
                    "accountId" => q.account = text(v, "", field)?.unwrap_or_default(),
                    "filter" if !v.is_null() => q.filter = Some(Filter::decode(v, field)?),
                    "sort" if !v.is_null() => {
                        let arr = v
                            .as_array()
                            .ok_or_else(|| type_error(v, "", field, "[]mail.comparator"))?;
                        for item in arr {
                            if item.is_null() {
                                q.sort.push(Comparator {
                                    property: "",
                                    asc: true,
                                });
                                continue;
                            }
                            let item = item
                                .as_object()
                                .ok_or_else(|| type_error(item, "", field, "mail.comparator"))?;
                            let mut c = Comparator {
                                property: "",
                                asc: true,
                            };
                            for (key, val) in item {
                                let f = format!("sort.{key}");
                                match key.as_str() {
                                    "property" => {
                                        c.property =
                                            text(val, "comparator", &f)?.unwrap_or_default()
                                    }
                                    "isAscending" => {
                                        c.asc = boolean(val, "comparator", &f)?.unwrap_or(true)
                                    }
                                    "collation" | "keyword" => {
                                        text(val, "comparator", &f)?;
                                    }
                                    _ => {}
                                }
                            }
                            q.sort.push(c);
                        }
                    }
                    "position" => q.pos = number(v, field)?.unwrap_or_default(),
                    "anchor" => q.anchor = text(v, "", field)?,
                    "anchorOffset" => q.offset = number(v, field)?.unwrap_or_default(),
                    "limit" => q.limit = number(v, field)?,
                    "calculateTotal" => q.total = boolean(v, "", field)?.unwrap_or_default(),
                    "sortAsTree" => q.sort_tree = boolean(v, "", field)?.unwrap_or_default(),
                    "filterAsTree" => q.filter_tree = boolean(v, "", field)?.unwrap_or_default(),
                    _ => {}
                }
            }
        }
        Ok(q)
    }
}

pub(super) fn query(scope: &mut Scope<'_>, args: Value) -> Result<Value, Value> {
    let q = Query::decode(&args)?;
    let index = scope.lookup(&args["accountId"])?;
    let mut snapshot = index
        .query_mailboxes()
        .map_err(|e| Error::Storage(e).method_error())?;
    if q.sort
        .iter()
        .any(|c| !matches!(c.property, "name" | "sortOrder"))
    {
        return Err(method_error("unsupportedSort"));
    }
    if !q.sort.is_empty() {
        // Precompute each leaf's normalized name once rather than on each comparison.
        let mut rows = snapshot
            .boxes
            .into_iter()
            .map(|b| {
                let name = lower(&b.name);
                (b, name)
            })
            .collect::<Vec<_>>();
        rows.sort_by(|(a, al), (b, bl)| {
            for c in &q.sort {
                let d = if c.property == "sortOrder" {
                    a.order.cmp(&b.order)
                } else {
                    al.cmp(bl)
                };
                if d != Ordering::Equal {
                    return if c.asc { d } else { d.reverse() };
                }
            }
            a.full_name.cmp(&b.full_name)
        });
        snapshot.boxes = rows.into_iter().map(|(b, _)| b).collect();
    }

    let boxes = &snapshot.boxes;
    let parents = if q.filter_tree || q.sort_tree {
        let by_id: HashMap<&str, usize> = boxes
            .iter()
            .enumerate()
            .map(|(i, b)| (b.id.as_str(), i))
            .collect();
        boxes
            .iter()
            .map(|b| by_id.get(b.parent.as_str()).copied())
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let matched = boxes
        .iter()
        .map(|b| q.filter.as_ref().map_or(Ok(true), |f| f.matches(b)))
        .collect::<Result<Vec<_>, _>>()?;
    let matched = if q.filter_tree {
        without_unmatched_ancestors(&parents, matched)
    } else {
        matched
    };
    let indexes = if q.sort_tree {
        tree_order(&parents)
    } else {
        (0..boxes.len()).collect()
    };
    let ids = indexes
        .into_iter()
        .filter(|&i| matched[i])
        .map(|i| boxes[i].id.as_str())
        .collect::<Vec<_>>();
    page(ids, q, snapshot.state)
}

fn without_unmatched_ancestors(parents: &[Option<usize>], local: Vec<bool>) -> Vec<bool> {
    // Memoize once per node. Invalid disconnected cycles in an existing DB
    // are excluded instead of spinning in the ancestor traversal.
    let mut marks = vec![0u8; parents.len()];
    for start in 0..parents.len() {
        let mut path = Vec::new();
        let mut next = Some(start);
        let accepted = loop {
            let Some(i) = next else { break true };
            match marks[i] {
                1 | 2 => break false,
                3 => break true,
                _ => {}
            }
            if !local[i] {
                marks[i] = 2;
                break false;
            }
            marks[i] = 1;
            path.push(i);
            next = parents[i];
        };
        for i in path {
            marks[i] = if accepted { 3 } else { 2 };
        }
    }
    marks.into_iter().map(|v| v == 3).collect()
}

fn tree_order(parents: &[Option<usize>]) -> Vec<usize> {
    let mut children = vec![Vec::new(); parents.len() + 1];
    let root = parents.len();
    for (i, p) in parents.iter().enumerate() {
        children[p.unwrap_or(root)].push(i);
    }
    let mut pending: Vec<_> = children[root].iter().copied().rev().collect();
    let mut order = Vec::with_capacity(parents.len());
    while let Some(i) = pending.pop() {
        order.push(i);
        pending.extend(children[i].iter().copied().rev());
    }
    order
}

fn page(ids: Vec<&str>, query: Query<'_>, state: String) -> Result<Value, Value> {
    if query.limit.is_some_and(|n| n < 0) {
        return Err(invalid("limit must not be negative"));
    }
    let count = ids.len() as i64;
    let start = if let Some(anchor) = query.anchor {
        let i = ids
            .iter()
            .position(|id| *id == anchor)
            .ok_or_else(|| method_error("anchorNotFound"))? as i64;
        i.saturating_add(query.offset)
    } else if query.pos < 0 {
        count + query.pos
    } else {
        query.pos
    };
    let start = start.clamp(0, count);
    let end = query
        .limit
        .map_or(count, |n| start.saturating_add(n).min(count));
    let mut out = json!({"accountId":query.account,"queryState":state,"canCalculateChanges":false,"position":start,"ids":&ids[start as usize..end as usize]});
    if query.total {
        out["total"] = json!(count);
    }
    Ok(out)
}

pub(super) fn changes(scope: &Scope<'_>, args: Value) -> Result<Value, Value> {
    let id = text(&args["accountId"], "", "accountId")?.unwrap_or_default();
    if !scope.has_account(id) {
        return Err(Error::InvalidAccount.method_error());
    }
    Err(method_error("cannotCalculateChanges"))
}
