use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde_json::Value;

use super::common::{
    SetError, check_state, dedupe, err_not_found, invalid_props, keyword_set, resolve_id, set_err,
};
use super::message::load_messages;
use super::set::{RawObject, SetArgs, SetResponse, too_large};
use super::{Account, Error, Service};
use crate::pkg::jmapserver::{Call, CallError};
use crate::service::mailindex::TYPE_EMAIL;

impl Service {
    pub(super) async fn email_set(&self, call: Call) -> Result<Value, Error> {
        let args: SetArgs = call.decode()?;
        too_large(&args)?;
        let a = self.open(&call, &args.account_id)?;
        let state = a.state(TYPE_EMAIL);
        check_state(args.if_in_state.as_ref(), &state)?;
        let mut resp = SetResponse::new(&a.id, &state);
        if args.count() > 0 {
            a.online()?;
        }
        for (cid, props) in &args.create {
            self.create_email(&call, &a, &mut resp, cid, props).await?;
        }
        if !args.update.is_empty() {
            self.update_emails(&call, &a, &mut resp, &args.update)
                .await?;
        }
        if !args.destroy.is_empty() {
            self.destroy_emails(&call, &a, &mut resp, &args.destroy)
                .await?;
        }
        resp.new_state = a.state(TYPE_EMAIL);
        serde_json::to_value(&resp).map_err(|e| Error::Other(Box::new(e)))
    }

    /// Runs the update and destroy parts of an Email/set for another method
    /// (EmailSubmission/set onSuccessUpdateEmail and onSuccessDestroyEmail,
    /// RFC 8621 §7.5) and returns the Email/set response to add with
    /// `Call::add_response`. Ids may be "#creationId" references.
    pub async fn implicit_email_set(
        &self,
        call: &Call,
        account_id: &str,
        update: &BTreeMap<String, serde_json::Map<String, Value>>,
        destroy: &[String],
    ) -> Result<Value, CallError> {
        let run = async {
            let a = self.lookup(account_id)?;
            a.online()?;
            let mut resp = SetResponse::new(&a.id, &a.state(TYPE_EMAIL));
            if !update.is_empty() {
                self.update_emails(call, &a, &mut resp, update).await?;
            }
            if !destroy.is_empty() {
                self.destroy_emails(call, &a, &mut resp, destroy).await?;
            }
            resp.new_state = a.state(TYPE_EMAIL);
            serde_json::to_value(&resp).map_err(|e| Error::Other(Box::new(e)))
        };
        run.await.map_err(CallError::from)
    }

    /// Maps a mailbox id or "#creationId" to an existing, selectable mailbox.
    pub(super) async fn mailbox_resolver(&self, a: &Account) -> Result<HashSet<String>, Error> {
        let ids: Vec<String> =
            sqlx::query_scalar("SELECT id FROM mailboxes WHERE no_select = 0 AND hidden = 0")
                .fetch_all(a.idx.db())
                .await?;
        Ok(ids.into_iter().collect())
    }

    /// Applies Email/set updates, batching identical keyword changes and moves
    /// to the same mailbox into one upstream call each.
    async fn update_emails(
        &self,
        call: &Call,
        a: &Account,
        resp: &mut SetResponse,
        updates: &BTreeMap<String, RawObject>,
    ) -> Result<(), Error> {
        let known = self.mailbox_resolver(a).await?;
        let resolve = |id: &str| -> Option<String> {
            let (real, ok) = resolve_id(call, id);
            (ok && known.contains(&real)).then_some(real)
        };
        let mut real_of: HashMap<&str, String> = HashMap::new();
        let mut ids = Vec::with_capacity(updates.len());
        for id in updates.keys() {
            let (real, _) = resolve_id(call, id);
            real_of.insert(id.as_str(), real.clone());
            ids.push(real);
        }
        let msgs = load_messages(a.idx.db(), &ids).await?;
        let setter = a.up.as_mailbox_setter();
        let multi = setter.is_some();
        // Target mailbox → client ids.
        let mut moves: BTreeMap<String, Vec<String>> = BTreeMap::new();
        // (add, remove) mailboxes → client ids (MailboxSetter).
        let mut label_ops: BTreeMap<String, Batch> = BTreeMap::new();
        // Keyword change → client ids.
        let mut kw_ops: BTreeMap<String, Batch> = BTreeMap::new();
        let wrote_before = resp.wrote;
        for (id, patch) in updates {
            let Some(m) = real_of.get(id.as_str()).and_then(|r| msgs.get(r)) else {
                resp.not_updated(id, err_not_found());
                continue;
            };
            let cur = PatchState {
                keywords: keyword_set(&m.row.keywords).into_keys().collect(),
                mailboxes: m.mailboxes.clone(),
                multi,
            };
            let p = match apply_email_patch(&cur, patch, &resolve) {
                Ok(p) => p,
                Err(se) => {
                    resp.not_updated(id, se);
                    continue;
                }
            };
            if multi {
                let add: Vec<String> = p
                    .mailboxes
                    .iter()
                    .filter(|b| !m.mailboxes.contains(b))
                    .cloned()
                    .collect();
                let mut remove: Vec<String> = m
                    .mailboxes
                    .iter()
                    .filter(|b| !p.mailboxes.contains(b))
                    .cloned()
                    .collect();
                remove.sort();
                if !add.is_empty() || !remove.is_empty() {
                    let key = format!("{}|{}", add.join(" "), remove.join(" "));
                    label_ops
                        .entry(key)
                        .or_insert_with(|| (add, remove, Vec::new()))
                        .2
                        .push(id.clone());
                }
            } else if !m.mailboxes.contains(&p.mailbox_id) || m.mailboxes.len() != 1 {
                moves
                    .entry(p.mailbox_id.clone())
                    .or_default()
                    .push(id.clone());
            }
            let add: Vec<String> = p
                .keywords
                .iter()
                .filter(|k| !cur.keywords.contains(*k))
                .cloned()
                .collect();
            let remove: Vec<String> = cur
                .keywords
                .iter()
                .filter(|k| !p.keywords.contains(*k))
                .cloned()
                .collect();
            if !add.is_empty() || !remove.is_empty() {
                let key = format!("{}|{}", add.join(" "), remove.join(" "));
                kw_ops
                    .entry(key)
                    .or_insert_with(|| (add, remove, Vec::new()))
                    .2
                    .push(id.clone());
            }
            // Provisional: withdrawn below if an upstream call fails.
            resp.updated(id, Value::Null);
        }
        resp.wrote = wrote_before;
        let mut failed: HashSet<String> = HashSet::new();
        let mut moved: HashSet<String> = HashSet::new();
        let refused = set_err("forbidden", "the mail server refused the change", &[]);
        let reals = |ids: &[String]| -> Vec<String> {
            ids.iter()
                .map(|id| real_of.get(id.as_str()).cloned().unwrap_or_default())
                .collect()
        };
        for (target, client_ids) in &moves {
            match a.up.move_emails(&reals(client_ids), target).await {
                Ok(_) => {
                    moved.extend(client_ids.iter().cloned());
                    resp.wrote = true;
                }
                // The target mailbox (or an email) went away since the patch
                // was checked.
                Err(e) if e.is_not_found() => {
                    for id in client_ids {
                        resp.unupdate(id);
                        failed.insert(id.clone());
                        resp.not_updated(id, invalid_props("unknown mailbox", &["mailboxIds"]));
                    }
                }
                Err(e) => fail(resp, client_ids, &e, &refused, &mut failed, &moved)?,
            }
        }
        if let Some(setter) = setter {
            for (add, remove, client_ids) in label_ops.values() {
                match setter.set_mailboxes(&reals(client_ids), add, remove).await {
                    Ok(_) => {
                        moved.extend(client_ids.iter().cloned());
                        resp.wrote = true;
                    }
                    Err(e) if e.is_not_found() => {
                        for id in client_ids {
                            resp.unupdate(id);
                            failed.insert(id.clone());
                            resp.not_updated(id, invalid_props("unknown mailbox", &["mailboxIds"]));
                        }
                    }
                    Err(e) => fail(resp, client_ids, &e, &refused, &mut failed, &moved)?,
                }
            }
        }
        for (add, remove, ids) in kw_ops.values() {
            let client_ids: Vec<String> = ids
                .iter()
                .filter(|id| !failed.contains(*id))
                .cloned()
                .collect();
            if client_ids.is_empty() {
                continue;
            }
            match a.up.set_keywords(&reals(&client_ids), add, remove).await {
                Ok(_) => resp.wrote = true,
                Err(e) => fail(resp, &client_ids, &e, &refused, &mut failed, &moved)?,
            }
        }
        Ok(())
    }

    async fn destroy_emails(
        &self,
        call: &Call,
        a: &Account,
        resp: &mut SetResponse,
        destroy: &[String],
    ) -> Result<(), Error> {
        let mut client_ids = Vec::new();
        let mut ids = Vec::new();
        for id in dedupe(destroy) {
            let (real, _) = resolve_id(call, &id);
            client_ids.push(id);
            ids.push(real);
        }
        let msgs = load_messages(a.idx.db(), &ids).await?;
        let mut ok_client = Vec::new();
        let mut ok_real = Vec::new();
        for (i, id) in ids.iter().enumerate() {
            if !msgs.contains_key(id) {
                resp.not_destroyed(&client_ids[i], err_not_found());
                continue;
            }
            ok_client.push(client_ids[i].clone());
            ok_real.push(id.clone());
        }
        if ok_real.is_empty() {
            return Ok(());
        }
        if let Err(e) = a.up.destroy(&ok_real).await {
            let se = resp.upstream_failure(
                &e,
                set_err(
                    "forbidden",
                    "the mail server refused to delete the email",
                    &[],
                ),
            )?;
            for id in &ok_client {
                resp.not_destroyed(id, se.clone());
            }
            return Ok(());
        }
        for id in &ok_client {
            resp.destroyed(id);
        }
        Ok(())
    }
}

/// One upstream call for several emails: (add, remove, client ids).
type Batch = (Vec<String>, Vec<String>, Vec<String>);

/// Records a failed upstream write for its emails, or fails the whole call
/// (an outage before anything was written).
fn fail(
    resp: &mut SetResponse,
    client_ids: &[String],
    e: &crate::service::upstream::Error,
    refused: &SetError,
    failed: &mut HashSet<String>,
    moved: &HashSet<String>,
) -> Result<(), Error> {
    for id in client_ids {
        resp.unupdate(id);
    }
    let se = resp.upstream_failure(e, refused.clone())?;
    for id in client_ids {
        failed.insert(id.clone());
        let err = if moved.contains(id) {
            // The email did move; only its keywords are as before.
            SetError {
                type_: se.type_.clone(),
                description: "The email was moved, but its keywords were not changed.".to_string(),
                properties: vec!["keywords".to_string()],
            }
        } else {
            se.clone()
        };
        resp.not_updated(id, err);
    }
    Ok(())
}

/// The effect of an Email/set update on one email, resolved against the
/// index: the keywords and mailbox to end up with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct EmailPatch {
    pub(super) keywords: BTreeSet<String>,
    /// The one mailbox (servers with maxMailboxesPerEmail 1).
    pub(super) mailbox_id: String,
    /// Every mailbox, sorted.
    pub(super) mailboxes: Vec<String>,
}

/// One email's current keywords and mailboxes. multi: the upstream allows
/// several mailboxes per email (Gmail labels).
#[derive(Debug, Clone, Default)]
pub(super) struct PatchState {
    pub(super) keywords: BTreeSet<String>,
    pub(super) mailboxes: Vec<String>,
    pub(super) multi: bool,
}

fn err_too_many_mailboxes() -> SetError {
    set_err(
        "tooManyMailboxes",
        "an email is in exactly one mailbox on this server",
        &["mailboxIds"],
    )
}

/// Reads an object of true values (keywords, mailboxIds); null is empty.
fn true_map(v: &Value) -> Option<Vec<(String, bool)>> {
    match v {
        Value::Null => Some(Vec::new()),
        Value::Object(o) => o
            .iter()
            .map(|(k, v)| match v {
                Value::Bool(b) => Some((k.clone(), *b)),
                Value::Null => Some((k.clone(), false)),
                _ => None,
            })
            .collect(),
        _ => None,
    }
}

/// Applies an Email/set patch (RFC 8620 §5.3: whole keywords or mailboxIds,
/// or "keywords/<k>" and "mailboxIds/<id>" pointers) to an email's current
/// keywords and mailboxes. resolve maps a mailbox id or "#creationId" to an
/// existing mailbox id, None when there is none.
pub(super) fn apply_email_patch(
    cur: &PatchState,
    patch: &RawObject,
    resolve: &dyn Fn(&str) -> Option<String>,
) -> Result<EmailPatch, SetError> {
    let mut kw: BTreeSet<String> = cur.keywords.clone();
    let mut boxes: BTreeSet<String> = cur.mailboxes.iter().cloned().collect();
    // Whole replacements first, then pointers into them (a patch may not mix
    // both for one property, RFC 8620 §5.3; applying in this order is lenient).
    let mut keys: Vec<&String> = patch.keys().collect();
    keys.sort_by_key(|k| k.matches('/').count());
    for k in keys {
        let raw = &patch[k.as_str()];
        if k == "keywords" {
            let Some(m) = true_map(raw) else {
                return Err(invalid_props(
                    "keywords must be an object of true values",
                    &["keywords"],
                ));
            };
            kw.clear();
            for (name, on) in m {
                if !on || !valid_keyword(&name) {
                    return Err(invalid_props("invalid keyword", &["keywords"]));
                }
                kw.insert(name.to_lowercase());
            }
        } else if let Some(name) = k.strip_prefix("keywords/") {
            let name = unescape_pointer(name);
            if !valid_keyword(&name) {
                return Err(invalid_props("invalid keyword", &[k]));
            }
            match raw {
                Value::Bool(true) => {
                    kw.insert(name.to_lowercase());
                }
                Value::Null | Value::Bool(false) => {
                    kw.remove(&name.to_lowercase());
                }
                _ => {
                    return Err(invalid_props(
                        "a keyword is set with true and removed with null",
                        &[k],
                    ));
                }
            }
        } else if k == "mailboxIds" {
            let Some(m) = true_map(raw) else {
                return Err(invalid_props(
                    "mailboxIds must be an object of true values",
                    &["mailboxIds"],
                ));
            };
            boxes.clear();
            for (id, on) in m {
                match resolve(&id) {
                    Some(real) if on => {
                        boxes.insert(real);
                    }
                    _ => return Err(invalid_props("unknown mailbox", &["mailboxIds"])),
                }
            }
        } else if let Some(id) = k.strip_prefix("mailboxIds/") {
            let id = unescape_pointer(id);
            let real = resolve(&id);
            match raw {
                Value::Bool(true) => match real {
                    Some(real) => {
                        boxes.insert(real);
                    }
                    None => return Err(invalid_props("unknown mailbox", &[k])),
                },
                Value::Null | Value::Bool(false) => {
                    if let Some(real) = real {
                        boxes.remove(&real);
                    }
                }
                _ => {
                    return Err(invalid_props(
                        "a mailbox is added with true and removed with null",
                        &[k],
                    ));
                }
            }
        } else {
            return Err(invalid_props(
                "only keywords and mailboxIds can be changed",
                &[k],
            ));
        }
    }
    if boxes.is_empty() {
        return Err(invalid_props(
            "an email must be in a mailbox",
            &["mailboxIds"],
        ));
    }
    if boxes.len() > 1 && !cur.multi {
        return Err(err_too_many_mailboxes());
    }
    let mailboxes: Vec<String> = boxes.into_iter().collect();
    Ok(EmailPatch {
        keywords: kw,
        mailbox_id: mailboxes.last().cloned().unwrap_or_default(),
        mailboxes,
    })
}

pub(super) fn too_many_mailboxes() -> SetError {
    err_too_many_mailboxes()
}

fn unescape_pointer(s: &str) -> String {
    s.replace("~1", "/").replace("~0", "~")
}

/// Follows RFC 8621 §4.1.1 (IMAP atom characters, 1..255).
pub(super) fn valid_keyword(k: &str) -> bool {
    if k.is_empty() || k.len() > 255 {
        return false;
    }
    k.bytes()
        .all(|c| c > 0x20 && c < 0x7f && !b"()]{%*\"\\".contains(&c))
}
