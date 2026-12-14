use std::collections::HashMap;

use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::{AssertSqlSafe, Row};

use super::common::{GetArgs, check_ids, de_null, dedupe, pick_properties, to_changes_response};
use super::email_query::EmailFilter;
use super::message::{load_messages, placeholders};
use super::snippet::highlight;
use super::{Error, Service};
use crate::pkg::jmapserver::{Call, MAX_OBJECTS_IN_GET, MethodError};
use crate::service::mailindex::{TYPE_EMAIL, TYPE_THREAD};

const THREAD_PROPERTIES: &[&str] = &["id", "emailIds"];

impl Service {
    pub(super) async fn email_changes(&self, call: Call) -> Result<Value, Error> {
        let (a, ch) = self.changes(&call, TYPE_EMAIL).await?;
        serde_json::to_value(to_changes_response(&a.id, ch)).map_err(|e| Error::Other(Box::new(e)))
    }

    pub(super) async fn thread_changes(&self, call: Call) -> Result<Value, Error> {
        let (a, ch) = self.changes(&call, TYPE_THREAD).await?;
        serde_json::to_value(to_changes_response(&a.id, ch)).map_err(|e| Error::Other(Box::new(e)))
    }

    pub(super) async fn thread_get(&self, call: Call) -> Result<Value, Error> {
        let args: GetArgs = call.decode()?;
        let Some(req_ids) = &args.ids else {
            // Listing every thread is not useful and not required (RFC 8620
            // §5.1 allows a limit).
            return Err(MethodError::request_too_large().into());
        };
        check_ids(args.ids.as_ref())?;
        let props = pick_properties(
            args.properties.as_ref(),
            THREAD_PROPERTIES,
            THREAD_PROPERTIES,
        )?;
        let a = self.open(&call, &args.account_id)?;
        let state = a.state(TYPE_THREAD);
        let ids = dedupe(req_ids);
        let mut members: HashMap<String, Vec<String>> = HashMap::new();
        for part in ids.chunks(500) {
            let sql = format!(
                "SELECT id, thread_id FROM emails WHERE thread_id IN ({}) AND +orphaned_from = '' \
                 ORDER BY received_at, id",
                placeholders(part.len())
            );
            let mut q = sqlx::query(AssertSqlSafe(sql));
            for id in part {
                q = q.bind(id);
            }
            for r in q.fetch_all(a.idx.db()).await? {
                let id: String = r.try_get("id")?;
                let thread: String = r.try_get("thread_id")?;
                members.entry(thread).or_default().push(id);
            }
        }
        let mut list = Vec::new();
        let mut not_found = Vec::new();
        for id in ids {
            let Some(emails) = members.remove(&id) else {
                not_found.push(id);
                continue;
            };
            let mut o = Map::new();
            o.insert("id".to_string(), Value::String(id));
            if props.contains("emailIds") {
                o.insert("emailIds".to_string(), json!(emails));
            }
            list.push(Value::Object(o));
        }
        Ok(json!({"accountId": a.id, "state": state, "list": list, "notFound": not_found}))
    }

    /// SearchSnippet/get: subject and preview with the filter's terms marked,
    /// null when no term occurs. Highlighting the body would need its text,
    /// which is on the upstream; clients show the preview anyway.
    pub(super) async fn snippet_get(&self, call: Call) -> Result<Value, Error> {
        #[derive(Deserialize)]
        struct Args {
            #[serde(rename = "accountId", default, deserialize_with = "de_null")]
            account_id: String,
            #[serde(default)]
            filter: Option<Value>,
            #[serde(rename = "emailIds", default, deserialize_with = "de_null")]
            email_ids: Vec<String>,
        }
        let args: Args = call.decode()?;
        if args.email_ids.len() > MAX_OBJECTS_IN_GET {
            return Err(MethodError::request_too_large().into());
        }
        let a = self.open(&call, &args.account_id)?;
        let mut terms = Vec::new();
        if let Some(f) = &args.filter
            && !f.is_null()
        {
            let f = EmailFilter::from_value(f).map_err(|e| {
                let mut me = MethodError::unsupported_filter();
                me.description = e.description();
                me
            })?;
            snippet_terms(&f, &mut terms);
        }
        let msgs = load_messages(a.idx.db(), &args.email_ids).await?;
        let mut list = Vec::new();
        let mut not_found = Vec::new();
        for id in args.email_ids {
            let Some(m) = msgs.get(&id) else {
                not_found.push(id);
                continue;
            };
            list.push(json!({
                "emailId": id,
                "subject": highlight(&m.row.subject, &terms),
                "preview": highlight(&m.row.preview, &terms),
            }));
        }
        Ok(json!({"accountId": a.id, "list": list, "notFound": not_found}))
    }
}

/// Collects the free-text terms of a filter.
fn snippet_terms(f: &EmailFilter, out: &mut Vec<String>) {
    for v in [&f.text, &f.subject, &f.body].into_iter().flatten() {
        if !v.is_empty() {
            out.push(v.clone());
        }
    }
    if f.operator != "NOT" {
        for c in &f.conditions {
            snippet_terms(c, out);
        }
    }
}
