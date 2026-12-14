use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde_json::{Map, Value};
use sqlx::SqlitePool;
use tokio_util::task::TaskTracker;

use super::errors::{SetError, invalid_properties, upstream_set_error};
use super::submit::SendTarget;
use crate::model::GoTime;
use crate::service::mailindex::{self, parse_keywords};
use crate::service::upstream::{
    FileSentRequest, SENT_COPY_AUTO, SENT_COPY_GATEWAY, SENT_COPY_SERVER,
};

/// The onSuccessUpdateEmail patch or onSuccessDestroyEmail entry of one
/// submission. A patch that moves the draft into the Sent mailbox files it
/// there under its id (see [`crate::service::upstream::SentFiler`]).
pub(super) struct EmailPlan {
    pub patch: Map<String, Value>,
    pub destroy: bool,

    // Filled while sending.
    pub email_id: String,
    pub message_id: String,
    /// The delivered bytes to file when they differ from the draft.
    pub own_copy: Option<Vec<u8>>,
    cancel_prep: Option<Box<dyn FnOnce() + Send>>,
}

impl Drop for EmailPlan {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// A patch resolved against the email's current state.
struct EmailChange {
    /// "" when the mailbox does not change.
    target: String,
    target_role: String,
    add: Vec<String>,
    remove: Vec<String>,
}

/// Where a plan reports what a send showed about the server's Sent copy.
#[derive(Clone)]
pub(super) struct Learner {
    pub db: SqlitePool,
    pub tasks: TaskTracker,
}

impl EmailPlan {
    fn new(patch: Map<String, Value>, destroy: bool) -> Self {
        Self {
            patch,
            destroy,
            email_id: String::new(),
            message_id: String::new(),
            own_copy: None,
            cancel_prep: None,
        }
    }

    pub(super) fn update(patch: Map<String, Value>) -> Self {
        Self::new(patch, false)
    }

    pub(super) fn destroy() -> Self {
        Self::new(Map::new(), true)
    }

    /// Withdraws the announcement made by prepare.
    pub(super) fn cancel(&mut self) {
        if let Some(f) = self.cancel_prep.take() {
            f();
        }
    }

    /// Applies the patch to the email's mailboxes and keywords.
    async fn resolve_change(&mut self, idx: &mailindex::Store) -> Result<EmailChange, SetError> {
        resolve_change(&self.email_id, &self.patch, idx).await
    }

    /// Announces the draft to the upstream before sending when it will be
    /// filed in Sent by the server-copy strategy.
    pub(super) async fn prepare(&mut self, t: &SendTarget) {
        if self.destroy || self.message_id.is_empty() {
            return;
        }
        let Some(filer) = t.upstream.as_sent_filer() else {
            return;
        };
        if sent_mode(t) == SENT_COPY_GATEWAY {
            return;
        }
        let Ok(ch) = self.resolve_change(t.upstream.index()).await else {
            return;
        };
        if ch.target.is_empty() || ch.target_role != "sent" {
            return;
        }
        self.cancel_prep = Some(filer.prepare_sent(&self.email_id, &ch.target, &self.message_id));
    }

    /// Runs the plan after a successful send.
    pub(super) async fn apply(
        &mut self,
        t: &SendTarget,
        learner: &Learner,
        wait: Option<std::time::Duration>,
    ) -> Result<(), SetError> {
        let res = self.apply_inner(t, learner, wait).await;
        self.cancel();
        res
    }

    async fn apply_inner(
        &mut self,
        t: &SendTarget,
        learner: &Learner,
        wait: Option<std::time::Duration>,
    ) -> Result<(), SetError> {
        let up = &t.upstream;
        let ids = [self.email_id.clone()];
        if self.destroy {
            return up
                .destroy(&ids)
                .await
                .map(drop)
                .map_err(|e| upstream_set_error(&e));
        }
        let ch = self.resolve_change(up.index()).await?;
        if !ch.target.is_empty()
            && ch.target_role == "sent"
            && let Some(filer) = up.as_sent_filer()
        {
            // file_sent takes over the announcement (and keeps it for a late copy).
            drop(self.cancel_prep.take());
            let mode = sent_mode(t).to_owned();
            let learned = {
                let (learner, account, mode) =
                    (learner.clone(), t.account_id.clone(), mode.clone());
                Arc::new(move |server_saves: bool| {
                    let (db, account, mode) = (learner.db.clone(), account.clone(), mode.clone());
                    learner.tasks.spawn(async move {
                        learn_sent_copy(&db, &account, &mode, server_saves).await;
                    });
                })
            };
            let req = FileSentRequest {
                draft_id: self.email_id.clone(),
                sent_mailbox_id: ch.target.clone(),
                message_id: self.message_id.clone(),
                mode,
                add_keywords: ch.add.clone(),
                remove_keywords: ch.remove.clone(),
                own_copy: self.own_copy.clone(),
                wait,
                learned: Some(learned),
            };
            if let Err(e) = filer.file_sent(req).await {
                tracing::warn!(account = %t.account_id, email = %self.email_id, err = %e, "file sent message");
                return Err(upstream_set_error(&e));
            }
            return Ok(());
        }
        if !ch.target.is_empty() {
            up.move_emails(&ids, &ch.target)
                .await
                .map_err(|e| upstream_set_error(&e))?;
        }
        if !ch.add.is_empty() || !ch.remove.is_empty() {
            up.set_keywords(&ids, &ch.add, &ch.remove)
                .await
                .map_err(|e| upstream_set_error(&e))?;
        }
        Ok(())
    }
}

/// Applies a patch to the email's mailboxes and keywords.
async fn resolve_change(
    email_id: &str,
    patch: &Map<String, Value>,
    idx: &mailindex::Store,
) -> Result<EmailChange, SetError> {
    let keywords: Option<String> = sqlx::query_scalar(
        "SELECT keywords FROM emails WHERE id = ? AND orphaned_from = '' LIMIT 1",
    )
    .bind(email_id)
    .fetch_optional(idx.db())
    .await
    .ok()
    .flatten();
    let Some(keywords) = keywords else {
        return Err(SetError::new("notFound", ""));
    };
    let current: Vec<String> =
        sqlx::query_scalar("SELECT mailbox_id FROM memberships WHERE email_id = ?")
            .bind(email_id)
            .fetch_all(idx.db())
            .await
            .map_err(|_| SetError::new("serverFail", ""))?;
    let mut boxes: HashSet<String> = current.iter().cloned().collect();
    let before: HashSet<String> = on_keys(parse_keywords(&keywords).0);
    let mut kw = before.clone();
    for (key, raw) in patch {
        let bad = || invalid_properties("", &[key]);
        if key == "mailboxIds" {
            boxes = on_keys(bool_map(raw).ok_or_else(bad)?);
        } else if let Some(id) = key.strip_prefix("mailboxIds/") {
            match raw {
                Value::Bool(true) => {
                    boxes.insert(id.to_owned());
                }
                Value::Null | Value::Bool(false) => {
                    boxes.remove(id);
                }
                _ => return Err(bad()),
            }
        } else if key == "keywords" {
            kw = on_keys(bool_map(raw).ok_or_else(bad)?)
                .into_iter()
                .map(|k| k.to_lowercase())
                .collect();
        } else if let Some(k) = key.strip_prefix("keywords/") {
            let k = k.to_lowercase();
            match raw {
                Value::Bool(true) => {
                    kw.insert(k);
                }
                Value::Null | Value::Bool(false) => {
                    kw.remove(&k);
                }
                _ => return Err(bad()),
            }
        } else {
            return Err(invalid_properties(
                "Only mailboxIds and keywords can change after sending.",
                &[key],
            ));
        }
    }
    let mut add: Vec<String> = kw.difference(&before).cloned().collect();
    let mut remove: Vec<String> = before.difference(&kw).cloned().collect();
    add.sort();
    remove.sort();
    let mut ch = EmailChange {
        target: String::new(),
        target_role: String::new(),
        add,
        remove,
    };
    if boxes.len() > 1 {
        return Err(invalid_properties(
            "An email can be in one mailbox only.",
            &["mailboxIds"],
        ));
    }
    // No mailbox left (no Sent folder): the email stays where it is.
    if let Some(id) = boxes.into_iter().next()
        && !(current.len() == 1 && current[0] == id)
    {
        ch.target = id;
    }
    if !ch.target.is_empty() {
        let role: Option<Option<String>> =
            sqlx::query_scalar("SELECT role FROM mailboxes WHERE id = ? LIMIT 1")
                .bind(&ch.target)
                .fetch_optional(idx.db())
                .await
                .ok()
                .flatten();
        let Some(role) = role else {
            return Err(invalid_properties("Unknown mailbox.", &["mailboxIds"]));
        };
        ch.target_role = role.unwrap_or_default();
    }
    Ok(ch)
}

/// The keys set to true.
fn on_keys(m: HashMap<String, bool>) -> HashSet<String> {
    m.into_iter()
        .filter(|(_, on)| *on)
        .map(|(k, _)| k)
        .collect()
}

/// A JSON map of booleans; null is an empty one.
fn bool_map(v: &Value) -> Option<HashMap<String, bool>> {
    match v {
        Value::Null => Some(HashMap::new()),
        Value::Object(m) => m
            .iter()
            .map(|(k, v)| v.as_bool().map(|b| (k.clone(), b)))
            .collect(),
        _ => None,
    }
}

/// How this submission's copy reaches Sent.
fn sent_mode(t: &SendTarget) -> &str {
    match t.sent_copy.as_str() {
        SENT_COPY_GATEWAY => SENT_COPY_GATEWAY,
        SENT_COPY_SERVER => SENT_COPY_SERVER,
        _ => SENT_COPY_AUTO,
    }
}

/// Stores what a send showed about the server: an undecided upstream takes
/// the observed strategy; a server copy that turned up late switches the
/// upstream to the server strategy.
pub(super) async fn learn_sent_copy(
    db: &SqlitePool,
    account_id: &str,
    mode: &str,
    server_saves: bool,
) {
    let value = if server_saves {
        SENT_COPY_SERVER
    } else {
        SENT_COPY_GATEWAY
    };
    let q = if mode == SENT_COPY_AUTO && !server_saves {
        sqlx::query(
            "UPDATE upstreams SET sent_copy = ?, updated_at = ? WHERE public_id = ? AND sent_copy = ?",
        )
        .bind(value)
        .bind(GoTime::now())
        .bind(account_id)
        .bind(SENT_COPY_AUTO)
    } else {
        sqlx::query("UPDATE upstreams SET sent_copy = ?, updated_at = ? WHERE public_id = ?")
            .bind(value)
            .bind(GoTime::now())
            .bind(account_id)
    };
    if let Err(e) = q.execute(db).await {
        tracing::warn!(account = %account_id, err = %e, "save sent copy strategy");
        return;
    }
    tracing::info!(account = %account_id, sent_copy = value, "sent copy strategy learned");
}
