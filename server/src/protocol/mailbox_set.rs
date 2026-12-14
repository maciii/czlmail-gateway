//! Mailbox/set business path, not registered by the HTTP application.
//! Registry/ownership and an acknowledged provider must be supplied by the
//! caller. No default route, account opening, credentials, or network here.
use serde_json::{Map, Value, json};
use std::{collections::{BTreeMap, BTreeSet}, sync::Mutex};

pub enum MailboxFailure {
    Missing,
    Denied,
    Unavailable { state: &'static str, code: u16 },
    Internal,
}

pub struct Record {
    pub id: String,
    pub path: String,
    pub delimiter: String,
    pub parent: String,
    pub role: String,
    pub subscribed: bool,
    /// Safe created response fields from the same committed account index.
    pub created: Option<Value>,
}

impl Record {
    fn leaf(&self) -> &str {
        if self.delimiter.is_empty() {
            return &self.path;
        }
        self.path.rsplit_once(self.delimiter.as_str()).map(|(_, name)| name).unwrap_or(&self.path)
    }
}

pub trait OwnedMailboxPort {
    fn state(&mut self) -> Result<String, MailboxFailure>;
    fn online(&mut self) -> Result<(), MailboxFailure>;
    fn record(&mut self, id: &str) -> Result<Option<Record>, MailboxFailure>;
    fn has_children(&mut self, id: &str) -> Result<bool, MailboxFailure>;
    fn has_messages(&mut self, id: &str) -> Result<bool, MailboxFailure>;

    // A success is a provider acknowledgment and locally committed state.
    // A production implementation must reconcile uncertain results before
    // granting additional writes; this module does not retry any mutation.
    fn create(&mut self, parent: &str, name: &str) -> Result<String, MailboxFailure>;
    fn rename(&mut self, id: &str, parent: &str, name: &str) -> Result<(), MailboxFailure>;
    fn delete(&mut self, id: &str) -> Result<(), MailboxFailure>;
    fn delete_with_policy(&mut self,id:&str,_remove_messages:bool)->Result<(),MailboxFailure>{self.delete(id)}
}

pub struct MailboxService<B> {
    account: String,
    owner: Mutex<B>,
}

impl<B: OwnedMailboxPort> MailboxService<B> {
    /// Only a trusted account factory may pair the account and backend.
    pub fn from_owned_backend(account: String, backend: B) -> Self {
        Self { account, owner: Mutex::new(backend) }
    }

    pub fn set(&self, args: &Value, ids: &mut BTreeMap<String, String>) -> Result<Value, Value> {
        let mut backend = self.owner.lock().map_err(|_| json!({"type":"serverFail"}))?;
        set(&self.account, &mut *backend, args, ids)
    }
}

type Objects = BTreeMap<String, Map<String, Value>>;

fn invalid(detail: &str, key: &str) -> Value {
    json!({"type":"invalidProperties","description":detail,"properties":[key]})
}
fn decode(field: &str) -> Value {
    json!({"type":"invalidArguments","description":format!("Invalid {field}.")})
}
fn top(err: MailboxFailure) -> Value {
    match err {
        MailboxFailure::Unavailable { state, code } =>
            json!({"type":"serverUnavailable","czlUpstream":{"status":state,"code":code}}),
        _ => json!({"type":"serverFail"}),
    }
}
fn outcome(err: MailboxFailure, wrote: bool, denied: Value) -> Result<Value, Value> {
    match err {
        MailboxFailure::Missing => Ok(json!({"type":"notFound"})),
        MailboxFailure::Denied => Ok(denied),
        MailboxFailure::Unavailable { .. } if wrote =>
            Ok(json!({"type":"serverFail","description":"The mailbox server is unavailable."})),
        other => Err(top(other)),
    }
}
fn objects(args: &Value, key: &str) -> Result<Objects, Value> {
    let mut out = BTreeMap::new();
    if !args[key].is_null() {
        for (id, value) in args[key].as_object().ok_or_else(|| decode(key))? {
            out.insert(id.clone(), if value.is_null() { Map::new() }
                else { value.as_object().ok_or_else(|| decode(key))?.clone() });
        }
    }
    Ok(out)
}
fn resolve<'a>(id: &'a str, known: &'a BTreeMap<String, String>) -> Option<&'a str> {
    match id.strip_prefix('#') {
        Some(cid) => known.get(cid).map(String::as_str),
        None => Some(id),
    }
}
fn parent(
    backend: &mut impl OwnedMailboxPort, raw: &Value, ids: &BTreeMap<String, String>,
) -> Result<String, Value> {
    if raw.is_null() {
        return Ok(String::new());
    }
    let raw = raw.as_str().ok_or_else(|| invalid("invalid value", "parentId"))?;
    let id = resolve(raw, ids).ok_or_else(|| invalid("unknown creation id", "parentId"))?;
    let object = backend.record(id).ok().flatten().ok_or_else(|| invalid("no such mailbox", "parentId"))?;
    if object.delimiter.is_empty() {
        return Err(invalid("the server has no folder hierarchy", "parentId"));
    }
    Ok(object.id)
}
fn checked_name(raw: &Value) -> Result<String, Value> {
    let name = raw.as_str().filter(|s| !s.is_empty())
        .ok_or_else(|| invalid("name must be a non-empty string", "name"))?;
    if name.chars().count() > 490 || name.contains(['\r', '\n', '\0']) {
        return Err(invalid("invalid name", "name"));
    }
    Ok(name.into())
}
fn descendants(backend: &mut impl OwnedMailboxPort, id: &str, mut parent: String) -> bool {
    for _ in 0..1000 {
        if parent.is_empty() {
            break;
        }
        if parent == id {
            return true;
        }
        let Some(row) = backend.record(&parent).ok().flatten() else { break; };
        parent = row.parent;
    }
    false
}
fn order(create: &Objects) -> Vec<String> {
    fn visit(
        id: &str, level: usize, source: &Objects, done: &mut BTreeSet<String>,
        out: &mut Vec<String>,
    ) {
        if level > source.len() || done.contains(id) {
            return;
        }
        if let Some(parent) = source[id].get("parentId").and_then(Value::as_str)
            .and_then(|s| s.strip_prefix('#')).filter(|p| source.contains_key(*p))
        {
            visit(parent, level + 1, source, done, out);
        }
        if done.insert(id.into()) {
            out.push(id.into());
        }
    }
    let mut done = BTreeSet::new();
    let mut ordered = Vec::new();
    for key in create.keys() {
        visit(key, 0, create, &mut done, &mut ordered);
    }
    ordered
}

fn creation(
    backend: &mut impl OwnedMailboxPort, props: &Map<String, Value>,
    ids: &BTreeMap<String, String>,
) -> Result<(String, String), Value> {
    let mut name = None;
    let mut parent_id = String::new();
    for (key, raw) in props {
        match key.as_str() {
            "name" => name = Some(checked_name(raw)?),
            "parentId" => parent_id = parent(backend, raw, ids)?,
            "role" if !raw.is_null() => return Err(invalid("roles come from the mail server", key)),
            "role" | "isSubscribed" | "sortOrder" => {}
            _ => return Err(invalid("unknown or server-set property", key)),
        }
    }
    Ok((name.ok_or_else(|| invalid("name is required", "name"))?, parent_id))
}

fn replacement(
    backend: &mut impl OwnedMailboxPort, old: &Record, patch: &Map<String, Value>,
    ids: &BTreeMap<String, String>,
) -> Result<Option<(String, String)>, Value> {
    let mut name = old.leaf().to_owned();
    let mut parent_id = old.parent.clone();
    for (key, raw) in patch {
        match key.as_str() {
            "name" => name = checked_name(raw)?,
            "parentId" => {
                parent_id = parent(backend, raw, ids)?;
                if descendants(backend, &old.id, parent_id.clone()) {
                    return Err(invalid("a mailbox cannot move under itself", key));
                }
            }
            "role" => {
                if !(raw.is_null() && old.role.is_empty()
                    || raw.as_str().is_some_and(|role| !old.role.is_empty() && role == old.role))
                {
                    return Err(invalid("roles come from the mail server", key));
                }
            }
            "isSubscribed" => {
                // Go decodes null into the zero bool.
                let value = if raw.is_null() { Some(false) } else { raw.as_bool() };
                if value != Some(old.subscribed) {
                    return Err(invalid("subscriptions cannot be changed through the gateway", key));
                }
            }
            "sortOrder" => {}
            _ => return Err(invalid("unknown or server-set property", key)),
        }
    }
    if name == old.leaf() && parent_id == old.parent {
        return Ok(None);
    }
    if old.role == "inbox" {
        return Err(json!({"type":"forbidden"}));
    }
    Ok(Some((name, parent_id)))
}

fn set(
    account: &str, backend: &mut impl OwnedMailboxPort, args: &Value,
    ids: &mut BTreeMap<String, String>,
) -> Result<Value, Value> {
    let create = objects(args, "create")?;
    let update = objects(args, "update")?;
    let destroy = match &args["destroy"] {
        Value::Null => &[][..],
        Value::Array(xs) => xs.as_slice(),
        _ => return Err(decode("destroy")),
    };
    if destroy.iter().any(|v| !v.is_null() && !v.is_string()) {
        return Err(decode("destroy"));
    }
    let disabled = |k: &str| !args[k].is_null() && !args[k].is_string();
    for k in ["accountId", "ifInState"] {
        if disabled(k) {
            return Err(decode(k));
        }
    }
    let remove_messages = match &args["onDestroyRemoveEmails"] {
        Value::Null => false,
        Value::Bool(v) => *v,
        _ => return Err(decode("onDestroyRemoveEmails")),
    };
    let count = create.len().saturating_add(update.len()).saturating_add(destroy.len());
    if count > 500 {
        return Err(json!({"type":"requestTooLarge"}));
    }
    if args["accountId"].as_str() != Some(account) {
        return Err(json!({"type":"accountNotFound"}));
    }
    let old_state = backend.state().map_err(top)?;
    if args["ifInState"].as_str().is_some_and(|v| v != old_state.as_str()) {
        return Err(json!({"type":"stateMismatch"}));
    }
    if count != 0 {
        backend.online().map_err(top)?;
    }
    let mut ok_create = Map::new();
    let mut ok_update = Map::new();
    let mut ok_destroy = Vec::new();
    let mut no_create = Map::new();
    let mut no_update = Map::new();
    let mut no_destroy = Map::new();
    let mut wrote = false;
    let rename_denied = || invalid("the mail server refused the change", "name");
    for cid in order(&create) {
        let (name, parent_id) = match creation(backend, &create[&cid], ids) {
            Ok(props) => props,
            Err(err) => { no_create.insert(cid, err); continue; }
        };
        match backend.create(&parent_id, &name) {
            Ok(id) if !id.is_empty() => {
                let value = backend.record(&id).ok().flatten()
                    .and_then(|r| r.created).unwrap_or_else(|| json!({"id":id}));
                ids.insert(cid.clone(), id);
                ok_create.insert(cid, value);
                wrote = true;
            }
            Ok(_) => return Err(top(MailboxFailure::Internal)),
            Err(e) => { no_create.insert(cid, outcome(e, wrote, rename_denied())?); }
        }
    }
    for (raw, patch) in update {
        let row = match resolve(&raw, ids) {
            Some(id) => backend.record(id).map_err(top)?,
            None => None,
        };
        let Some(row) = row else {
            no_update.insert(raw, json!({"type":"notFound"}));
            continue;
        };
        match replacement(backend, &row, &patch, ids) {
            Ok(Some((name, parent_id))) => {
                if let Err(e) = backend.rename(&row.id, &parent_id, &name) {
                    no_update.insert(raw, outcome(e, wrote, rename_denied())?);
                    continue;
                }
            }
            Ok(None) => {}
            Err(e) => { no_update.insert(raw, e); continue; }
        }
        ok_update.insert(raw, Value::Null);
        // Matches Go setResponse.updated even for a no-op update.
        wrote = true;
    }
    let mut seen = BTreeSet::new();
    for raw in destroy.iter().map(|v| v.as_str().unwrap_or_default()) {
        if !seen.insert(raw) { continue; }
        let row = match resolve(raw, ids) {
            Some(id) => backend.record(id).map_err(top)?,
            None => None,
        };
        let Some(row) = row else { no_destroy.insert(raw.into(), json!({"type":"notFound"})); continue; };
        let refusal = if row.role == "inbox" {
            Some("forbidden")
        } else if backend.has_children(&row.id).map_err(top)? {
            Some("mailboxHasChild")
        } else if !remove_messages && backend.has_messages(&row.id).map_err(top)? {
            Some("mailboxHasEmail")
        } else {
            None
        };
        if let Some(kind) = refusal {
            no_destroy.insert(raw.into(), json!({"type":kind}));
            continue;
        }
        match backend.delete_with_policy(&row.id,remove_messages) {
            Ok(()) => { ok_destroy.push(raw); wrote = true; }
            Err(e) => {
                let denied = json!({"type":"forbidden","description":"the mail server refused to delete the mailbox"});
                no_destroy.insert(raw.into(), outcome(e, wrote, denied)?);
            }
        }
    }
    let present = |m: Map<String, Value>| (!m.is_empty()).then_some(m);
    Ok(json!({"accountId": account,"oldState":old_state,"newState":backend.state().map_err(top)?,
        "created":present(ok_create),"updated":present(ok_update),
        "destroyed":(!ok_destroy.is_empty()).then_some(ok_destroy),
        "notCreated":present(no_create),"notUpdated":present(no_update),"notDestroyed":present(no_destroy)}))
}
