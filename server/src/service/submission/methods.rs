use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::Service;
use super::changes::{ChangesError, TYPE_IDENTITY};
use super::errors::{SetError, invalid_properties};
use super::identities::{Address, IdentityError, IdentityInput, decode_addresses, text};
use crate::model::{IDENTITY_ALIAS, Identity};
use crate::pkg::jmapserver::{
    Call, CallError, MAX_OBJECTS_IN_GET, MAX_OBJECTS_IN_SET, MethodError,
};

#[derive(Debug, Deserialize)]
pub(super) struct GetArgs {
    #[serde(rename = "accountId", default)]
    pub account_id: String,
    #[serde(default)]
    pub ids: Option<Vec<String>>,
    #[serde(default)]
    pub properties: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub(super) struct ChangesArgs {
    #[serde(rename = "accountId", default)]
    pub account_id: String,
    #[serde(rename = "sinceState", default)]
    pub since_state: String,
    #[serde(rename = "maxChanges", default)]
    pub max_changes: Option<i64>,
}

/// A /set patch; null stands for an empty one.
pub(super) type Patch = Option<Map<String, Value>>;

#[derive(Debug, Deserialize)]
pub(super) struct SetArgs {
    #[serde(rename = "accountId", default)]
    pub account_id: String,
    #[serde(rename = "ifInState", default)]
    pub if_in_state: Option<String>,
    #[serde(default)]
    pub create: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    pub update: Option<BTreeMap<String, Patch>>,
    #[serde(default)]
    pub destroy: Option<Vec<String>>,
    // EmailSubmission/set only.
    #[serde(rename = "onSuccessUpdateEmail", default)]
    pub on_success_update_email: Option<HashMap<String, Patch>>,
    #[serde(rename = "onSuccessDestroyEmail", default)]
    pub on_success_destroy_email: Option<Vec<String>>,
}

impl SetArgs {
    pub(super) fn count(&self) -> usize {
        self.create.as_ref().map_or(0, BTreeMap::len)
            + self.update.as_ref().map_or(0, BTreeMap::len)
            + self.destroy.as_ref().map_or(0, Vec::len)
    }
}

/// A /set response; empty maps are sent as null (RFC 8620 §5.3).
#[derive(Debug, Default, Serialize)]
pub(super) struct SetResponse {
    #[serde(rename = "accountId")]
    pub account_id: String,
    #[serde(rename = "oldState")]
    pub old_state: Option<String>,
    #[serde(rename = "newState")]
    pub new_state: String,
    pub created: Option<BTreeMap<String, Value>>,
    pub updated: Option<BTreeMap<String, Value>>,
    pub destroyed: Option<Vec<String>>,
    #[serde(rename = "notCreated")]
    pub not_created: Option<BTreeMap<String, SetError>>,
    #[serde(rename = "notUpdated")]
    pub not_updated: Option<BTreeMap<String, SetError>>,
    #[serde(rename = "notDestroyed")]
    pub not_destroyed: Option<BTreeMap<String, SetError>>,
}

impl SetResponse {
    pub(super) fn new(account_id: &str, old_state: String) -> Self {
        Self {
            account_id: account_id.to_owned(),
            old_state: Some(old_state),
            ..Self::default()
        }
    }

    pub(super) fn create(&mut self, id: &str, v: Value) {
        self.created
            .get_or_insert_default()
            .insert(id.to_owned(), v);
    }

    pub(super) fn update(&mut self, id: &str, v: Value) {
        self.updated
            .get_or_insert_default()
            .insert(id.to_owned(), v);
    }

    pub(super) fn destroy(&mut self, id: &str) {
        self.destroyed.get_or_insert_default().push(id.to_owned());
    }

    pub(super) fn fail_create(&mut self, id: &str, e: SetError) {
        self.not_created
            .get_or_insert_default()
            .insert(id.to_owned(), e);
    }

    pub(super) fn fail_update(&mut self, id: &str, e: SetError) {
        self.not_updated
            .get_or_insert_default()
            .insert(id.to_owned(), e);
    }

    pub(super) fn fail_destroy(&mut self, id: &str, e: SetError) {
        self.not_destroyed
            .get_or_insert_default()
            .insert(id.to_owned(), e);
    }

    pub(super) fn into_value(self) -> Result<Value, CallError> {
        serde_json::to_value(self).map_err(CallError::internal)
    }
}

pub(super) fn check_limit(n: usize) -> Result<(), MethodError> {
    if n > MAX_OBJECTS_IN_SET {
        return Err(MethodError::request_too_large());
    }
    Ok(())
}

/// Keeps the requested properties (id always).
pub(super) fn project(obj: Map<String, Value>, props: Option<&[String]>) -> Value {
    let Some(props) = props else {
        return Value::Object(obj);
    };
    let mut out = Map::new();
    out.insert(
        "id".to_owned(),
        obj.get("id").cloned().unwrap_or(Value::Null),
    );
    for p in props {
        if let Some(v) = obj.get(p) {
            out.insert(p.clone(), v.clone());
        }
    }
    Value::Object(out)
}

pub(super) fn valid_properties(
    props: Option<&[String]>,
    known: &[&str],
) -> Result<(), MethodError> {
    for p in props.unwrap_or_default() {
        if !known.contains(&p.as_str()) {
            return Err(MethodError::invalid_arguments(format!(
                "unknown property {p}"
            )));
        }
    }
    Ok(())
}

impl Service {
    pub(super) async fn changes_of(&self, call: &Call, typ: &str) -> Result<Value, CallError> {
        let a: ChangesArgs = call.decode()?;
        call.account(&a.account_id)?;
        let max = match a.max_changes {
            Some(n) if n <= 0 => {
                return Err(MethodError::invalid_arguments("maxChanges must be positive").into());
            }
            Some(n) => usize::try_from(n).unwrap_or(usize::MAX),
            None => 0,
        };
        let cs = match self
            .changes
            .changes(&a.account_id, typ, &a.since_state, max)
            .await
        {
            Ok(cs) => cs,
            Err(ChangesError::CannotCalculate) => {
                return Err(MethodError::cannot_calculate_changes().into());
            }
            Err(ChangesError::Db(e)) => return Err(CallError::internal(e)),
        };
        Ok(json!({
            "accountId": a.account_id, "oldState": a.since_state, "newState": cs.new_state,
            "hasMoreChanges": cs.has_more, "created": cs.created, "updated": cs.updated,
            "destroyed": cs.destroyed,
        }))
    }

    pub(super) async fn identity_get(&self, call: Call) -> Result<Value, CallError> {
        let a: GetArgs = call.decode()?;
        call.account(&a.account_id)?;
        valid_properties(a.properties.as_deref(), IDENTITY_PROPERTIES)?;
        if a.ids
            .as_ref()
            .is_some_and(|ids| ids.len() > MAX_OBJECTS_IN_GET)
        {
            return Err(MethodError::request_too_large().into());
        }
        let rows = self
            .identities
            .list(&a.account_id)
            .await
            .map_err(CallError::internal)?;
        let state = self
            .identities
            .state(&a.account_id)
            .await
            .map_err(CallError::internal)?;
        let props = a.properties.as_deref();
        let mut list = Vec::new();
        let mut not_found: Vec<String> = Vec::new();
        match &a.ids {
            None => list.extend(rows.iter().map(|r| project(identity_view(r), props))),
            Some(ids) => {
                for id in ids {
                    match rows.iter().find(|r| r.public_id == *id) {
                        Some(r) => list.push(project(identity_view(r), props)),
                        None => not_found.push(id.clone()),
                    }
                }
            }
        }
        Ok(json!({"accountId": a.account_id, "state": state, "list": list, "notFound": not_found}))
    }

    pub(super) async fn identity_changes(&self, call: Call) -> Result<Value, CallError> {
        // Make sure the primary identity exists before answering.
        if let Ok(a) = call.decode::<ChangesArgs>()
            && !a.account_id.is_empty()
            && call.account(&a.account_id).is_ok()
        {
            let _ = self.identities.list(&a.account_id).await;
        }
        self.changes_of(&call, TYPE_IDENTITY).await
    }

    pub(super) async fn identity_set(&self, call: Call) -> Result<Value, CallError> {
        let a: SetArgs = call.decode()?;
        call.account(&a.account_id)?;
        check_limit(a.count())?;
        let acct = a.account_id.as_str();
        self.identities
            .list(acct)
            .await
            .map_err(CallError::internal)?;
        let old = self
            .identities
            .state(acct)
            .await
            .map_err(CallError::internal)?;
        if a.if_in_state.as_ref().is_some_and(|s| *s != old) {
            return Err(MethodError::state_mismatch().into());
        }
        let mut resp = SetResponse::new(acct, old);
        for (cid, raw) in a.create.iter().flatten() {
            let empty = Map::new();
            let obj = match raw {
                Value::Object(o) => o,
                Value::Null => &empty,
                _ => {
                    resp.fail_create(cid, invalid_properties("", &[]));
                    continue;
                }
            };
            let p = match decode_identity_patch(obj) {
                Ok(p) => p,
                Err(e) => {
                    resp.fail_create(cid, e);
                    continue;
                }
            };
            if p.id || p.may_delete {
                resp.fail_create(
                    cid,
                    invalid_properties("Server-set property.", &["id", "mayDelete"]),
                );
                continue;
            }
            match self.identities.create(acct, &p.input, false).await {
                Ok(row) => {
                    call.set_created_id(cid, &row.public_id);
                    resp.create(
                        cid,
                        json!({"id": row.public_id, "mayDelete": row.source == IDENTITY_ALIAS}),
                    );
                }
                Err(e) => resp.fail_create(cid, identity_set_error(&e, "email")),
            }
        }
        for (id, patch) in a.update.iter().flatten() {
            let p = match decode_identity_patch(patch.as_ref().unwrap_or(&Map::new())) {
                Ok(p) => p,
                Err(e) => {
                    resp.fail_update(id, e);
                    continue;
                }
            };
            if p.id || p.may_delete {
                resp.fail_update(
                    id,
                    invalid_properties("Server-set property.", &["id", "mayDelete"]),
                );
                continue;
            }
            if let Some(email) = &p.input.email {
                match self.identities.get(acct, id).await {
                    Err(e) => {
                        resp.fail_update(id, identity_set_error(&e, "email"));
                        continue;
                    }
                    Ok(cur) if *email != cur.email => {
                        resp.fail_update(
                            id,
                            invalid_properties(
                                "The email of an identity is immutable.",
                                &["email"],
                            ),
                        );
                        continue;
                    }
                    Ok(_) => {}
                }
            }
            match self.identities.update(acct, id, &p.input).await {
                Ok(_) => resp.update(id, Value::Null),
                Err(e) => resp.fail_update(id, identity_set_error(&e, "")),
            }
        }
        for id in a.destroy.iter().flatten() {
            match self.identities.delete(acct, id).await {
                Ok(()) => resp.destroy(id),
                Err(e) => resp.fail_destroy(id, identity_set_error(&e, "")),
            }
        }
        resp.new_state = self
            .identities
            .state(acct)
            .await
            .map_err(CallError::internal)?;
        resp.into_value()
    }
}

const IDENTITY_PROPERTIES: &[&str] = &[
    "id",
    "name",
    "email",
    "replyTo",
    "bcc",
    "textSignature",
    "htmlSignature",
    "mayDelete",
];

/// The Identity/set create object or update patch.
struct IdentityPatch {
    /// Server-set properties the client sent.
    id: bool,
    may_delete: bool,
    input: IdentityInput,
}

fn decode_identity_patch(raw: &Map<String, Value>) -> Result<IdentityPatch, SetError> {
    let mut p = IdentityPatch {
        id: false,
        may_delete: false,
        input: IdentityInput::default(),
    };
    let bad = |k: &str| invalid_properties("", &[k]);
    for (k, v) in raw {
        let string = || serde_json::from_value::<Option<String>>(v.clone()).map_err(|_| bad(k));
        let addresses = || {
            if v.is_null() {
                // null clears.
                return Ok(Some(Vec::new()));
            }
            serde_json::from_value::<Vec<Address>>(v.clone())
                .map(Some)
                .map_err(|_| bad(k))
        };
        match k.as_str() {
            "id" => p.id = string()?.is_some(),
            "mayDelete" => {
                p.may_delete = serde_json::from_value::<Option<bool>>(v.clone())
                    .map_err(|_| bad(k))?
                    .is_some();
            }
            "name" => p.input.name = string()?,
            "email" => p.input.email = string()?,
            "textSignature" => p.input.text_signature = string()?,
            "htmlSignature" => p.input.html_signature = string()?,
            "replyTo" => p.input.reply_to = addresses()?,
            "bcc" => p.input.bcc = addresses()?,
            _ => return Err(bad(k)),
        }
    }
    Ok(p)
}

fn identity_set_error(err: &IdentityError, prop: &str) -> SetError {
    match err {
        IdentityError::NotFound => SetError::new("notFound", ""),
        IdentityError::NotAllowed => SetError::new(
            "forbiddenFrom",
            "The address is not covered by this account's identities; add it in the gateway admin.",
        ),
        IdentityError::Managed => SetError::new(
            "forbidden",
            "This identity is managed by the mailbox and cannot be changed this way.",
        ),
        IdentityError::Invalid => invalid_properties("", &[prop]),
        _ => SetError::new("serverFail", ""),
    }
}

fn identity_view(r: &Identity) -> Map<String, Value> {
    let list = |s: &Option<String>| {
        let l = decode_addresses(text(s));
        if l.is_empty() {
            Value::Null
        } else {
            serde_json::to_value(l).unwrap_or(Value::Null)
        }
    };
    let v = json!({
        "id": r.public_id, "name": text(&r.name), "email": r.email, "replyTo": list(&r.reply_to),
        "bcc": list(&r.bcc), "textSignature": text(&r.text_signature),
        "htmlSignature": text(&r.html_signature), "mayDelete": r.source == IDENTITY_ALIAS,
    });
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}
