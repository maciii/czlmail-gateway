use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Deserializer, Serialize};

use super::{Account, Error, Service};
use crate::pkg::jmapserver::{
    CODE_UPSTREAM_SYNCING, Call, MAX_OBJECTS_IN_GET, MethodError, UPSTREAM_SYNCING, UpstreamError,
};
use crate::service::mailindex::{self, Changes};

/// A per-object /set failure (RFC 8620 §5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetError {
    #[serde(rename = "type")]
    pub type_: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<String>,
}

pub(super) fn set_err(typ: &str, desc: &str, props: &[&str]) -> SetError {
    SetError {
        type_: typ.to_string(),
        description: desc.to_string(),
        properties: props.iter().map(|p| (*p).to_string()).collect(),
    }
}

pub(super) fn err_not_found() -> SetError {
    set_err("notFound", "", &[])
}

pub(super) fn err_forbid() -> SetError {
    set_err("forbidden", "", &[])
}

pub(super) fn invalid_props(desc: &str, props: &[&str]) -> SetError {
    set_err("invalidProperties", desc, props)
}

/// Decodes a value where JSON null means the type's zero value, as for
/// non-pointer fields of the wire format.
pub(super) fn de_null<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// The standard /get arguments.
#[derive(Debug, Default, Deserialize)]
pub(super) struct GetArgs {
    #[serde(rename = "accountId", default, deserialize_with = "de_null")]
    pub(super) account_id: String,
    #[serde(default)]
    pub(super) ids: Option<Vec<String>>,
    #[serde(default)]
    pub(super) properties: Option<Vec<String>>,
}

/// The standard /changes arguments.
#[derive(Debug, Default, Deserialize)]
struct ChangesArgs {
    #[serde(rename = "accountId", default, deserialize_with = "de_null")]
    account_id: String,
    #[serde(rename = "sinceState", default, deserialize_with = "de_null")]
    since_state: String,
    #[serde(rename = "maxChanges", default)]
    max_changes: Option<i64>,
}

#[derive(Debug, Serialize)]
pub(super) struct ChangesResponse {
    #[serde(rename = "accountId")]
    pub(super) account_id: String,
    #[serde(rename = "oldState")]
    pub(super) old_state: String,
    #[serde(rename = "newState")]
    pub(super) new_state: String,
    #[serde(rename = "hasMoreChanges")]
    pub(super) has_more_changes: bool,
    pub(super) created: Vec<String>,
    pub(super) updated: Vec<String>,
    pub(super) destroyed: Vec<String>,
}

/// The most ids a /changes answer holds when the client sets no maxChanges.
const MAX_CHANGES_DEFAULT: i64 = 5000;

impl Service {
    /// Runs a /changes call on the index.
    pub(super) async fn changes(
        &self,
        call: &Call,
        typ: &str,
    ) -> Result<(Account, Changes), Error> {
        let args: ChangesArgs = call.decode()?;
        if args.max_changes.is_some_and(|n| n <= 0) {
            return Err(MethodError::invalid_arguments("maxChanges must be positive").into());
        }
        let a = self.open(call, &args.account_id)?;
        let limit = args
            .max_changes
            .map_or(MAX_CHANGES_DEFAULT, |n| n.min(MAX_CHANGES_DEFAULT));
        match a
            .idx
            .changes(typ, &args.since_state, usize::try_from(limit).unwrap_or(0))
            .await
        {
            Ok(ch) => Ok((a, ch)),
            Err(mailindex::Error::CannotCalculateChanges) => {
                Err(MethodError::cannot_calculate_changes().into())
            }
            Err(mailindex::Error::NotReady) => {
                Err(MethodError::server_unavailable(&UpstreamError {
                    status: UPSTREAM_SYNCING.to_string(),
                    code: CODE_UPSTREAM_SYNCING,
                })
                .into())
            }
            Err(e) => Err(e.into()),
        }
    }
}

pub(super) fn to_changes_response(account_id: &str, ch: Changes) -> ChangesResponse {
    ChangesResponse {
        account_id: account_id.to_string(),
        old_state: ch.old_state,
        new_state: ch.new_state,
        has_more_changes: ch.has_more_changes,
        created: ch.created,
        updated: ch.updated,
        destroyed: ch.destroyed,
    }
}

/// Enforces maxObjectsInGet on an explicit id list.
pub(super) fn check_ids(ids: Option<&Vec<String>>) -> Result<(), MethodError> {
    if ids.is_some_and(|ids| ids.len() > MAX_OBJECTS_IN_GET) {
        return Err(MethodError::request_too_large());
    }
    Ok(())
}

/// Validates a properties argument against the known ones; the id is always
/// returned.
pub(super) fn pick_properties(
    req: Option<&Vec<String>>,
    all: &[&str],
    defaults: &[&str],
) -> Result<HashSet<String>, MethodError> {
    let list: Vec<String> = match req {
        Some(r) => r.clone(),
        None => defaults.iter().map(|s| (*s).to_string()).collect(),
    };
    let mut out = HashSet::with_capacity(list.len() + 1);
    for p in list {
        if !all.contains(&p.as_str()) {
            return Err(MethodError::invalid_arguments(format!(
                "unknown property {p:?}"
            )));
        }
        out.insert(p);
    }
    out.insert("id".to_string());
    Ok(out)
}

/// Maps a "#creationId" reference to the id created earlier in the request.
pub(super) fn resolve_id(call: &Call, id: &str) -> (String, bool) {
    if id.len() > 1
        && let Some(cid) = id.strip_prefix('#')
    {
        return match call.created_id(cid) {
            Some(real) => (real, true),
            None => (String::new(), false),
        };
    }
    (id.to_string(), true)
}

/// Enforces ifInState on a /set call.
pub(super) fn check_state(if_in_state: Option<&String>, current: &str) -> Result<(), MethodError> {
    if if_in_state.is_some_and(|s| s != current) {
        return Err(MethodError::state_mismatch());
    }
    Ok(())
}

/// Drops repeated ids, keeping the first occurrence.
pub(super) fn dedupe(ids: &[String]) -> Vec<String> {
    let mut seen = HashSet::with_capacity(ids.len());
    ids.iter()
        .filter(|id| seen.insert(id.as_str()))
        .cloned()
        .collect()
}

/// Maps a JSON value through a nullable string.
pub(super) fn nullable(s: &str) -> serde_json::Value {
    if s.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::Value::String(s.to_string())
    }
}

/// The on keywords of a stored keyword set.
pub(super) fn keyword_set(js: &str) -> HashMap<String, bool> {
    mailindex::parse_keywords(js)
        .0
        .into_iter()
        .filter(|(_, on)| *on)
        .collect()
}
