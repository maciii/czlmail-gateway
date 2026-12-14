use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::AssertSqlSafe;

use super::changes::{self, KIND_DESTROYED, TYPE_EMAIL_SUBMISSION};
use super::errors::{SetError, invalid_properties, unavailable};
use super::methods::{GetArgs, SetArgs, SetResponse, check_limit, project, valid_properties};
use super::on_success::{EmailPlan, Learner};
use super::submit::{CreateArgs, SendTarget};
use super::{Service, States};
use crate::database;
use crate::model::{EmailSubmission, GoTime};
use crate::pkg::jmapserver::{
    CODE_UPSTREAM_UNREACHABLE, Call, CallError, MAX_OBJECTS_IN_GET, MethodError,
    UPSTREAM_UNREACHABLE,
};
use crate::service::mailindex::TYPE_EMAIL;

/// How long filing a sent message may take; it may wait for the server's copy.
const APPLY_TIMEOUT: Duration = Duration::from_secs(120);

const SUBMISSION_PROPERTIES: &[&str] = &[
    "id",
    "identityId",
    "emailId",
    "threadId",
    "envelope",
    "sendAt",
    "undoStatus",
    "deliveryStatus",
    "dsnBlobIds",
    "mdnBlobIds",
];

/// RFC 3339 in UTC without fraction, as Go's time.RFC3339 formats it.
fn rfc3339(t: &GoTime) -> String {
    t.0.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn parse_json(s: &str) -> Value {
    serde_json::from_str(s).unwrap_or(Value::Null)
}

fn submission_view(r: &EmailSubmission) -> Map<String, Value> {
    let v = json!({
        "id": r.public_id, "identityId": r.identity_id, "emailId": r.email_id, "threadId": r.thread_id,
        "envelope": parse_json(&r.envelope), "sendAt": rfc3339(&r.send_at), "undoStatus": r.undo_status,
        "deliveryStatus": parse_json(&r.delivery_status), "dsnBlobIds": [], "mdnBlobIds": [],
    });
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

fn placeholders(n: usize) -> String {
    if n == 0 {
        return "NULL".to_owned();
    }
    vec!["?"; n].join(", ")
}

#[derive(Debug, Default, Deserialize)]
struct SubmissionFilter {
    #[serde(rename = "identityIds", default)]
    identity_ids: Option<Vec<String>>,
    #[serde(rename = "emailIds", default)]
    email_ids: Option<Vec<String>>,
    #[serde(rename = "threadIds", default)]
    thread_ids: Option<Vec<String>>,
    #[serde(rename = "undoStatus", default)]
    undo_status: Option<String>,
    #[serde(default)]
    before: Option<String>,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    operator: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Comparator {
    #[serde(default)]
    property: String,
    #[serde(rename = "isAscending", default)]
    is_ascending: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct QueryArgs {
    #[serde(rename = "accountId", default)]
    account_id: String,
    #[serde(default)]
    filter: Option<SubmissionFilter>,
    #[serde(default)]
    sort: Option<Vec<Comparator>>,
    #[serde(default)]
    position: i64,
    #[serde(default)]
    anchor: Option<String>,
    #[serde(rename = "anchorOffset", default)]
    anchor_offset: i64,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(rename = "calculateTotal", default)]
    calculate_total: bool,
}

/// One bound value of a dynamically built query.
enum Bind {
    Text(String),
    Time(GoTime),
}

impl Service {
    async fn submission_state(&self, account_id: &str) -> Result<String, CallError> {
        self.changes
            .state(account_id, TYPE_EMAIL_SUBMISSION)
            .await
            .map_err(CallError::internal)
    }

    pub(super) async fn submission_get(&self, call: Call) -> Result<Value, CallError> {
        let a: GetArgs = call.decode()?;
        call.account(&a.account_id)?;
        valid_properties(a.properties.as_deref(), SUBMISSION_PROPERTIES)?;
        let mut sql = "SELECT * FROM email_submissions WHERE account_id = ?".to_owned();
        if let Some(ids) = &a.ids {
            if ids.len() > MAX_OBJECTS_IN_GET {
                return Err(MethodError::request_too_large().into());
            }
            sql.push_str(&format!(" AND public_id IN ({})", placeholders(ids.len())));
        }
        sql.push_str(&format!(" ORDER BY id LIMIT {MAX_OBJECTS_IN_GET}"));
        let mut q = sqlx::query_as::<_, EmailSubmission>(AssertSqlSafe(sql)).bind(&a.account_id);
        for id in a.ids.iter().flatten() {
            q = q.bind(id);
        }
        let rows = q.fetch_all(&self.db).await.map_err(CallError::internal)?;
        let state = self.submission_state(&a.account_id).await?;
        let props = a.properties.as_deref();
        let list: Vec<Value> = rows
            .iter()
            .map(|r| project(submission_view(r), props))
            .collect();
        let not_found: Vec<&String> = a
            .ids
            .iter()
            .flatten()
            .filter(|id| !rows.iter().any(|r| r.public_id == **id))
            .collect();
        Ok(json!({"accountId": a.account_id, "state": state, "list": list, "notFound": not_found}))
    }

    pub(super) async fn submission_changes(&self, call: Call) -> Result<Value, CallError> {
        self.changes_of(&call, TYPE_EMAIL_SUBMISSION).await
    }

    pub(super) async fn submission_query(&self, call: Call) -> Result<Value, CallError> {
        let a: QueryArgs = call.decode()?;
        call.account(&a.account_id)?;
        let mut sql = "SELECT public_id FROM email_submissions WHERE account_id = ?".to_owned();
        let mut binds = vec![Bind::Text(a.account_id.clone())];
        if let Some(f) = &a.filter {
            if f.operator.is_some() {
                return Err(MethodError::unsupported_filter().into());
            }
            for (col, list) in [
                ("identity_id", &f.identity_ids),
                ("email_id", &f.email_ids),
                ("thread_id", &f.thread_ids),
            ] {
                if let Some(list) = list {
                    sql.push_str(&format!(" AND {col} IN ({})", placeholders(list.len())));
                    binds.extend(list.iter().cloned().map(Bind::Text));
                }
            }
            if let Some(s) = &f.undo_status {
                sql.push_str(" AND undo_status = ?");
                binds.push(Bind::Text(s.clone()));
            }
            for (v, op) in [(&f.before, "send_at < ?"), (&f.after, "send_at >= ?")] {
                let Some(v) = v else { continue };
                let t = DateTime::parse_from_rfc3339(v)
                    .map_err(|_| MethodError::invalid_arguments(format!("invalid UTCDate {v}")))?;
                sql.push_str(" AND ");
                sql.push_str(op);
                binds.push(Bind::Time(GoTime(t.with_timezone(&Utc))));
            }
        }
        let mut order = Vec::new();
        for c in a.sort.iter().flatten() {
            let col = match c.property.as_str() {
                "emailId" => "email_id",
                "threadId" => "thread_id",
                "sentAt" => "send_at",
                _ => return Err(MethodError::unsupported_sort().into()),
            };
            let dir = if c.is_ascending == Some(false) {
                "DESC"
            } else {
                "ASC"
            };
            order.push(format!("{col} {dir}"));
        }
        order.push("id ASC".to_owned());
        sql.push_str(" ORDER BY ");
        sql.push_str(&order.join(", "));
        let mut q = sqlx::query_scalar::<_, String>(AssertSqlSafe(sql));
        for b in binds {
            q = match b {
                Bind::Text(s) => q.bind(s),
                Bind::Time(t) => q.bind(t),
            };
        }
        let ids = q.fetch_all(&self.db).await.map_err(CallError::internal)?;
        let len = i64::try_from(ids.len()).unwrap_or(i64::MAX);
        let mut pos = a.position;
        if let Some(anchor) = &a.anchor {
            let Some(i) = ids.iter().position(|id| id == anchor) else {
                return Err(MethodError::anchor_not_found().into());
            };
            pos = (i64::try_from(i).unwrap_or(i64::MAX) + a.anchor_offset).max(0);
        } else if pos < 0 {
            pos = (len + pos).max(0);
        }
        pos = pos.min(len);
        let start = usize::try_from(pos).unwrap_or_default();
        let mut page = ids.get(start..).unwrap_or_default();
        if let Some(limit) = a.limit {
            if limit < 0 {
                return Err(MethodError::invalid_arguments("limit must not be negative").into());
            }
            let n = usize::try_from(limit).unwrap_or(usize::MAX).min(page.len());
            page = &page[..n];
        }
        let state = self.submission_state(&a.account_id).await?;
        let mut resp = json!({"accountId": a.account_id, "queryState": state,
            "canCalculateChanges": false, "position": pos, "ids": page});
        if a.calculate_total
            && let Value::Object(m) = &mut resp
        {
            m.insert("total".to_owned(), Value::from(ids.len()));
        }
        Ok(resp)
    }

    /// EmailSubmission/set. Once a message went out, what follows (recording
    /// it, filing it in Sent) must happen even when the client hangs up, so
    /// the call runs as its own task.
    pub(super) async fn submission_set(self: Arc<Self>, call: Call) -> Result<Value, CallError> {
        let s = Arc::clone(&self);
        self.tasks
            .spawn(async move { s.submission_set_task(call).await })
            .await
            .map_err(CallError::internal)?
    }

    async fn submission_set_task(&self, call: Call) -> Result<Value, CallError> {
        let a: SetArgs = call.decode()?;
        call.account(&a.account_id)?;
        check_limit(a.count())?;
        let acct = a.account_id.as_str();
        let old = self.submission_state(acct).await?;
        if a.if_in_state.as_ref().is_some_and(|s| *s != old) {
            return Err(MethodError::state_mismatch().into());
        }
        let mut resp = SetResponse::new(acct, old.clone());

        let creates = a.create.unwrap_or_default();
        let mut target = None;
        if !creates.is_empty() {
            let (up, uerr) = self.mgr.lookup(acct);
            if let Some(u) = uerr {
                return Err(MethodError::server_unavailable(&u).into());
            }
            let Some(up) = up else {
                return Err(CallError::internal("upstream lookup returned nothing"));
            };
            let sent_copy: String = sqlx::query_scalar(
                "SELECT sent_copy FROM upstreams WHERE public_id = ? ORDER BY id LIMIT 1",
            )
            .bind(acct)
            .fetch_one(&self.db)
            .await
            .map_err(CallError::internal)?;
            target = Some(SendTarget {
                account_id: acct.to_owned(),
                upstream: up,
                sent_copy,
            });
        }

        // Plans for the implicit Email/set, keyed by what the client used:
        // "#cid" or an id.
        let mut plans: HashMap<String, EmailPlan> = HashMap::new();
        for (key, patch) in a.on_success_update_email.unwrap_or_default() {
            plans.insert(key, EmailPlan::update(patch.unwrap_or_default()));
        }
        for key in a.on_success_destroy_email.unwrap_or_default() {
            plans.entry(key).or_insert_with(EmailPlan::destroy);
        }

        let mut done: Vec<EmailPlan> = Vec::new();
        if let Some(t) = &target {
            for (cid, raw) in &creates {
                let args = match raw {
                    Value::Null => Ok(CreateArgs::default()),
                    v => CreateArgs::deserialize(v),
                };
                let Ok(args) = args else {
                    resp.fail_create(
                        cid,
                        invalid_properties("The create object is not valid.", &[]),
                    );
                    continue;
                };
                let mut plan = plans.remove(&format!("#{cid}"));
                let (row, dup) = match self.create(t, &call, &args, plan.as_mut()).await {
                    Ok(r) => r,
                    Err(e) => {
                        resp.fail_create(cid, e);
                        continue;
                    }
                };
                call.set_created_id(cid, &row.public_id);
                let v = json!({"id": row.public_id, "threadId": row.thread_id,
                    "sendAt": rfc3339(&row.send_at), "undoStatus": row.undo_status,
                    "dsnBlobIds": [], "mdnBlobIds": [],
                    "deliveryStatus": parse_json(&row.delivery_status)});
                resp.create(cid, v);
                if plan.is_none() {
                    plan = plans.remove(&row.public_id);
                    if let Some(p) = &mut plan {
                        p.email_id.clone_from(&row.email_id);
                    }
                }
                // A duplicate is answered with the first submission, whose
                // request filed the email.
                if let Some(p) = plan
                    && !dup
                {
                    done.push(p);
                }
            }
        }

        for (id, patch) in a.update.iter().flatten() {
            let Some(row) = self.find_submission(acct, id).await? else {
                resp.fail_update(id, SetError::new("notFound", ""));
                continue;
            };
            let empty = Map::new();
            let patch = patch.as_ref().unwrap_or(&empty);
            let mut bad = "";
            for (k, v) in patch {
                if k != "undoStatus" {
                    bad = k;
                    break;
                }
                let st = v.as_str().unwrap_or_default();
                if st != "canceled" && st != row.undo_status {
                    bad = k;
                }
            }
            if !bad.is_empty() {
                resp.fail_update(id, invalid_properties("", &[bad]));
            } else if !patch.is_empty()
                && patch.get("undoStatus") != Some(&Value::String(row.undo_status.clone()))
            {
                resp.fail_update(
                    id,
                    SetError::new("cannotUnsend", "The message has already been sent."),
                );
            } else {
                resp.update(id, Value::Null);
            }
        }

        for id in a.destroy.iter().flatten() {
            let Some(row) = self.find_submission(acct, id).await? else {
                resp.fail_destroy(id, SetError::new("notFound", ""));
                continue;
            };
            self.destroy_submission(&row)
                .await
                .map_err(CallError::internal)?;
            resp.destroy(id);
        }

        resp.new_state = self.submission_state(acct).await?;
        if resp.new_state != old {
            self.mgr
                .publish(
                    acct,
                    States::from([(TYPE_EMAIL_SUBMISSION.to_owned(), resp.new_state.clone())]),
                )
                .await;
        }

        // The implicit Email/set (RFC 8621 §7.5) after every create was processed.
        if let Some(t) = &target
            && !done.is_empty()
        {
            let v = self.apply_plans(t, done).await.into_value()?;
            call.add_response("Email/set", v);
        }
        resp.into_value()
    }

    async fn find_submission(
        &self,
        account_id: &str,
        id: &str,
    ) -> Result<Option<EmailSubmission>, CallError> {
        sqlx::query_as(
            "SELECT * FROM email_submissions WHERE account_id = ? AND public_id = ? ORDER BY id LIMIT 1",
        )
        .bind(account_id)
        .bind(id)
        .fetch_optional(&self.db)
        .await
        .map_err(CallError::internal)
    }

    async fn destroy_submission(&self, row: &EmailSubmission) -> Result<(), super::Error> {
        let mut tx = database::begin_immediate(&self.db).await?;
        sqlx::query("DELETE FROM email_submissions WHERE id = ?")
            .bind(row.id)
            .execute(&mut *tx)
            .await?;
        changes::record(
            &mut tx,
            &row.account_id,
            TYPE_EMAIL_SUBMISSION,
            &row.public_id,
            KIND_DESTROYED,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Runs the onSuccess plans and builds the Email/set response.
    async fn apply_plans(&self, t: &SendTarget, plans: Vec<EmailPlan>) -> SetResponse {
        let idx = t.upstream.index();
        let old = idx.state(TYPE_EMAIL).unwrap_or_default();
        let mut resp = SetResponse::new(&t.account_id, old);
        let learner = Learner {
            db: self.db.clone(),
            tasks: self.tasks.clone(),
        };
        for mut p in plans {
            // The index's commit hook pushes the new Email / Mailbox / Thread states.
            let res = match tokio::time::timeout(
                APPLY_TIMEOUT,
                p.apply(t, &learner, self.opts.sent_copy_wait),
            )
            .await
            {
                Ok(r) => r,
                Err(_) => Err(unavailable(UPSTREAM_UNREACHABLE, CODE_UPSTREAM_UNREACHABLE)),
            };
            if let Err(e) = &res {
                // Clients rarely read the implicit Email/set: without this line
                // a sent message left in Drafts leaves no trace in the log.
                tracing::warn!(account = %t.account_id, email = %p.email_id, destroy = p.destroy,
                    r#type = e.type_(), description = e.description(), "onSuccess email change failed");
            }
            match (p.destroy, res) {
                (true, Ok(())) => resp.destroy(&p.email_id),
                (true, Err(e)) => resp.fail_destroy(&p.email_id, e),
                (false, Ok(())) => resp.update(&p.email_id, Value::Null),
                (false, Err(e)) => resp.fail_update(&p.email_id, e),
            }
        }
        resp.new_state = idx.state(TYPE_EMAIL).unwrap_or_default();
        resp
    }
}
