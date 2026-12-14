use std::collections::{BTreeMap, HashSet};

use serde::Deserialize;
use serde_json::Value;

use super::common::{
    SetError, check_state, de_null, dedupe, err_forbid, err_not_found, invalid_props, resolve_id,
    set_err,
};
use super::mailbox_get::{MailboxCounts, leaf_name, mailbox_object};
use super::set::{RawObject, SetArgs, SetResponse, too_large};
use super::{Account, Error, Service};
use crate::pkg::jmapserver::Call;
use crate::service::mailindex::{IndexMailbox, TYPE_MAILBOX};

/// Matches maxSizeMailboxName in the account capability.
const MAX_MAILBOX_NAME: usize = 490;

impl Service {
    pub(super) async fn mailbox_set(&self, call: Call) -> Result<Value, Error> {
        #[derive(Deserialize)]
        struct Extra {
            #[serde(
                rename = "onDestroyRemoveEmails",
                default,
                deserialize_with = "de_null"
            )]
            on_destroy_remove_emails: bool,
        }
        let args: SetArgs = call.decode()?;
        let extra: Extra = call.decode()?;
        too_large(&args)?;
        let a = self.open(&call, &args.account_id)?;
        let state = a.state(TYPE_MAILBOX);
        check_state(args.if_in_state.as_ref(), &state)?;
        let mut resp = SetResponse::new(&a.id, &state);
        if args.count() > 0 {
            a.online()?;
        }
        let mut ms = MailboxSetter {
            call: &call,
            a: &a,
            resp: &mut resp,
        };
        // Parents are created before their children when the children refer to them.
        for cid in create_order(&args.create) {
            if let Some(props) = args.create.get(&cid) {
                ms.create(&cid, props).await?;
            }
        }
        for (id, patch) in &args.update {
            ms.update(id, patch).await?;
        }
        for id in dedupe(&args.destroy) {
            ms.destroy(&id, extra.on_destroy_remove_emails).await?;
        }
        resp.new_state = a.state(TYPE_MAILBOX);
        serde_json::to_value(&resp).map_err(|e| Error::Other(Box::new(e)))
    }
}

/// Sorts creation ids so a mailbox whose parentId is "#other" comes after
/// other; cycles keep their input order and fail on the unresolved reference.
fn create_order(create: &BTreeMap<String, RawObject>) -> Vec<String> {
    let mut out = Vec::with_capacity(create.len());
    let mut done = HashSet::new();
    for cid in create.keys() {
        // Walk up the "#parent" chain, then add from the top down.
        let mut chain = vec![cid.as_str()];
        let mut cur = cid.as_str();
        while chain.len() <= create.len() {
            let parent = create
                .get(cur)
                .and_then(|p| p.get("parentId"))
                .and_then(Value::as_str)
                .and_then(|p| p.strip_prefix('#'));
            match parent {
                Some(p) if create.contains_key(p) && !done.contains(p) => {
                    chain.push(create.get_key_value(p).map_or(p, |(k, _)| k.as_str()));
                    cur = p;
                }
                _ => break,
            }
        }
        for c in chain.into_iter().rev() {
            if done.insert(c.to_string()) {
                out.push(c.to_string());
            }
        }
    }
    out
}

struct MailboxSetter<'a> {
    call: &'a Call,
    a: &'a Account,
    resp: &'a mut SetResponse,
}

fn valid_name(raw: &Value) -> Result<String, SetError> {
    let name = match raw {
        Value::String(s) if !s.is_empty() => s.clone(),
        _ => return Err(invalid_props("name must be a non-empty string", &["name"])),
    };
    if name.chars().count() > MAX_MAILBOX_NAME || name.contains(['\r', '\n', '\0']) {
        return Err(invalid_props("invalid name", &["name"]));
    }
    Ok(name)
}

fn err_mailbox_refused() -> SetError {
    invalid_props("the mail server refused the change", &["name"])
}

impl MailboxSetter<'_> {
    async fn mailbox(&self, id: &str) -> Result<Option<IndexMailbox>, Error> {
        let rows = sqlx::query("SELECT * FROM mailboxes WHERE id = ? LIMIT 1")
            .bind(id)
            .fetch_optional(self.a.idx.db())
            .await?;
        match rows {
            Some(r) => {
                let m = IndexMailbox::from_row(&r)?;
                Ok((!m.id.is_empty()).then_some(m))
            }
            None => Ok(None),
        }
    }

    /// Decodes a parentId value ("" = top level), resolving "#creationId".
    async fn parent_of(&self, raw: &Value) -> Result<String, SetError> {
        let p = match raw {
            Value::Null => return Ok(String::new()),
            Value::String(s) => s,
            _ => return Err(invalid_props("invalid value", &["parentId"])),
        };
        let (real, ok) = resolve_id(self.call, p);
        if !ok {
            return Err(invalid_props("unknown creation id", &["parentId"]));
        }
        let m = match self.mailbox(&real).await {
            Ok(Some(m)) => m,
            _ => return Err(invalid_props("no such mailbox", &["parentId"])),
        };
        if m.delimiter.is_empty() {
            return Err(invalid_props(
                "the server has no folder hierarchy",
                &["parentId"],
            ));
        }
        Ok(real)
    }

    async fn create(&mut self, cid: &str, props: &RawObject) -> Result<(), Error> {
        let mut name = String::new();
        let mut parent = String::new();
        for (k, raw) in props {
            let res = match k.as_str() {
                "name" => valid_name(raw).map(|n| name = n),
                "parentId" => self.parent_of(raw).await.map(|p| parent = p),
                "role" if !raw.is_null() => {
                    Err(invalid_props("roles come from the mail server", &["role"]))
                }
                // The server subscribes new folders and orders them itself;
                // the created response reports the values it chose.
                "role" | "isSubscribed" | "sortOrder" => Ok(()),
                _ => Err(invalid_props("unknown or server-set property", &[k])),
            };
            if let Err(se) = res {
                self.resp.not_created(cid, se);
                return Ok(());
            }
        }
        if name.is_empty() {
            self.resp
                .not_created(cid, invalid_props("name is required", &["name"]));
            return Ok(());
        }
        let id = match self.a.up.create_mailbox(&parent, &name).await {
            Ok((id, _)) => id,
            Err(e) => {
                let se = self.resp.upstream_failure(&e, err_mailbox_refused())?;
                self.resp.not_created(cid, se);
                return Ok(());
            }
        };
        self.call.set_created_id(cid, &id);
        self.resp.wrote = true;
        let mut out = serde_json::Map::new();
        out.insert("id".to_string(), Value::String(id.clone()));
        match self.mailbox(&id).await {
            Err(e) => {
                tracing::warn!(account = %self.a.id, mailbox = %id, err = %e, "read created mailbox");
            }
            Ok(Some(m)) => {
                let props: HashSet<String> = [
                    "role",
                    "sortOrder",
                    "isSubscribed",
                    "myRights",
                    "totalEmails",
                    "unreadEmails",
                    "totalThreads",
                    "unreadThreads",
                ]
                .iter()
                .map(|s| (*s).to_string())
                .collect();
                out.extend(mailbox_object(&m, MailboxCounts::default(), &props));
            }
            Ok(None) => {}
        }
        self.resp.created(cid, Value::Object(out));
        Ok(())
    }

    async fn update(&mut self, raw_id: &str, patch: &RawObject) -> Result<(), Error> {
        let (id, ok) = resolve_id(self.call, raw_id);
        if !ok {
            self.resp.not_updated(raw_id, err_not_found());
            return Ok(());
        }
        let Some(m) = self.mailbox(&id).await? else {
            self.resp.not_updated(raw_id, err_not_found());
            return Ok(());
        };
        let mut name = leaf_name(&m).to_string();
        let mut parent = m.parent_id.clone();
        for (k, raw) in patch {
            let res = match k.as_str() {
                "name" => valid_name(raw).map(|n| name = n),
                "parentId" => match self.parent_of(raw).await {
                    Ok(p) if self.is_self_or_descendant(&m, &p).await => Err(invalid_props(
                        "a mailbox cannot move under itself",
                        &["parentId"],
                    )),
                    Ok(p) => {
                        parent = p;
                        Ok(())
                    }
                    Err(se) => Err(se),
                },
                "role" => {
                    let same = match raw {
                        Value::Null => m.role.is_empty(),
                        Value::String(s) => !m.role.is_empty() && *s == m.role,
                        _ => false,
                    };
                    if same {
                        Ok(())
                    } else {
                        Err(invalid_props("roles come from the mail server", &["role"]))
                    }
                }
                "isSubscribed" => {
                    let v = match raw {
                        Value::Bool(b) => Some(*b),
                        Value::Null => Some(false),
                        _ => None,
                    };
                    if v == Some(m.subscribed) {
                        Ok(())
                    } else {
                        Err(invalid_props(
                            "subscriptions cannot be changed through the gateway",
                            &["isSubscribed"],
                        ))
                    }
                }
                // Ordered by the server; ignored like on create.
                "sortOrder" => Ok(()),
                _ => Err(invalid_props("unknown or server-set property", &[k])),
            };
            if let Err(se) = res {
                self.resp.not_updated(raw_id, se);
                return Ok(());
            }
        }
        if name != leaf_name(&m) || parent != m.parent_id {
            if m.role == "inbox" {
                self.resp.not_updated(raw_id, err_forbid());
                return Ok(());
            }
            if let Err(e) = self.a.up.rename_mailbox(&id, &parent, &name).await {
                let se = self.resp.upstream_failure(&e, err_mailbox_refused())?;
                self.resp.not_updated(raw_id, se);
                return Ok(());
            }
        }
        self.resp.updated(raw_id, Value::Null);
        Ok(())
    }

    async fn is_self_or_descendant(&self, m: &IndexMailbox, parent: &str) -> bool {
        let mut p = parent.to_string();
        let mut depth = 0;
        while !p.is_empty() && depth < 1000 {
            if p == m.id {
                return true;
            }
            match self.mailbox(&p).await {
                Ok(Some(pm)) => p = pm.parent_id,
                _ => return false,
            }
            depth += 1;
        }
        false
    }

    async fn destroy(&mut self, raw_id: &str, remove_emails: bool) -> Result<(), Error> {
        let (id, ok) = resolve_id(self.call, raw_id);
        if !ok {
            self.resp.not_destroyed(raw_id, err_not_found());
            return Ok(());
        }
        let Some(m) = self.mailbox(&id).await? else {
            self.resp.not_destroyed(raw_id, err_not_found());
            return Ok(());
        };
        if m.role == "inbox" {
            self.resp.not_destroyed(raw_id, err_forbid());
            return Ok(());
        }
        let children: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM mailboxes WHERE parent_id = ?")
                .bind(&id)
                .fetch_one(self.a.idx.db())
                .await?;
        if children > 0 {
            self.resp
                .not_destroyed(raw_id, set_err("mailboxHasChild", "", &[]));
            return Ok(());
        }
        if !remove_emails {
            let n: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM memberships WHERE mailbox_id = ?")
                    .bind(&id)
                    .fetch_one(self.a.idx.db())
                    .await?;
            if n > 0 {
                self.resp
                    .not_destroyed(raw_id, set_err("mailboxHasEmail", "", &[]));
                return Ok(());
            }
        }
        // IMAP DELETE removes the folder's messages with it.
        if let Err(e) = self.a.up.delete_mailbox(&id).await {
            let se = self.resp.upstream_failure(
                &e,
                set_err(
                    "forbidden",
                    "the mail server refused to delete the mailbox",
                    &[],
                ),
            )?;
            self.resp.not_destroyed(raw_id, se);
            return Ok(());
        }
        self.resp.destroyed(raw_id);
        Ok(())
    }
}
