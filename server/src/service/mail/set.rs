use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::common::{SetError, de_null, err_not_found, set_err};
use super::{Error, unavailable};
use crate::pkg::jmapserver::{MAX_OBJECTS_IN_SET, MethodError};
use crate::service::upstream::{self, ErrorKind};

/// A /set object or patch, kept raw for per-type decoding.
pub(super) type RawObject = Map<String, Value>;

/// The standard /set arguments.
#[derive(Debug, Default, Deserialize)]
pub(super) struct SetArgs {
    #[serde(rename = "accountId", default, deserialize_with = "de_null")]
    pub(super) account_id: String,
    #[serde(rename = "ifInState", default)]
    pub(super) if_in_state: Option<String>,
    #[serde(default, deserialize_with = "de_null")]
    pub(super) create: BTreeMap<String, RawObject>,
    #[serde(default, deserialize_with = "de_null")]
    pub(super) update: BTreeMap<String, RawObject>,
    #[serde(default, deserialize_with = "de_null")]
    pub(super) destroy: Vec<String>,
}

impl SetArgs {
    pub(super) fn count(&self) -> usize {
        self.create.len() + self.update.len() + self.destroy.len()
    }
}

/// A /set response; empty maps are null (RFC 8620 §5.3).
#[derive(Debug, Serialize)]
pub(super) struct SetResponse {
    #[serde(rename = "accountId")]
    pub(super) account_id: String,
    #[serde(rename = "oldState")]
    pub(super) old_state: String,
    #[serde(rename = "newState")]
    pub(super) new_state: String,
    pub(super) created: Option<BTreeMap<String, Value>>,
    pub(super) updated: Option<BTreeMap<String, Value>>,
    pub(super) destroyed: Option<Vec<String>>,
    #[serde(rename = "notCreated")]
    pub(super) not_created: Option<BTreeMap<String, SetError>>,
    #[serde(rename = "notUpdated")]
    pub(super) not_updated: Option<BTreeMap<String, SetError>>,
    #[serde(rename = "notDestroyed")]
    pub(super) not_destroyed: Option<BTreeMap<String, SetError>>,

    /// Set once one change reached the upstream: an outage after that is
    /// reported per object, before it the whole call is serverUnavailable.
    #[serde(skip)]
    pub(super) wrote: bool,
}

impl SetResponse {
    pub(super) fn new(account_id: &str, state: &str) -> Self {
        SetResponse {
            account_id: account_id.to_string(),
            old_state: state.to_string(),
            new_state: state.to_string(),
            created: None,
            updated: None,
            destroyed: None,
            not_created: None,
            not_updated: None,
            not_destroyed: None,
            wrote: false,
        }
    }

    pub(super) fn created(&mut self, cid: &str, v: Value) {
        self.created
            .get_or_insert_default()
            .insert(cid.to_string(), v);
        self.wrote = true;
    }

    pub(super) fn updated(&mut self, id: &str, v: Value) {
        self.updated
            .get_or_insert_default()
            .insert(id.to_string(), v);
        self.wrote = true;
    }

    pub(super) fn destroyed(&mut self, id: &str) {
        self.destroyed.get_or_insert_default().push(id.to_string());
        self.wrote = true;
    }

    pub(super) fn not_created(&mut self, cid: &str, e: SetError) {
        self.not_created
            .get_or_insert_default()
            .insert(cid.to_string(), e);
    }

    pub(super) fn not_updated(&mut self, id: &str, e: SetError) {
        self.not_updated
            .get_or_insert_default()
            .insert(id.to_string(), e);
    }

    pub(super) fn not_destroyed(&mut self, id: &str, e: SetError) {
        self.not_destroyed
            .get_or_insert_default()
            .insert(id.to_string(), e);
    }

    /// Withdraws a provisional update.
    pub(super) fn unupdate(&mut self, id: &str) {
        if let Some(u) = self.updated.as_mut() {
            u.remove(id);
        }
    }

    /// Handles an error from an upstream write: the SetError for the object,
    /// or an error that fails the whole call (an outage before anything was
    /// written).
    pub(super) fn upstream_failure(
        &self,
        e: &upstream::Error,
        rejected: SetError,
    ) -> Result<SetError, Error> {
        if e.is_not_found() {
            return Ok(err_not_found());
        }
        if let Some(me) = unavailable(e) {
            if !self.wrote {
                return Err(me.into());
            }
            return Ok(set_err(
                "serverFail",
                "The mailbox server is unavailable.",
                &[],
            ));
        }
        if e.kind == ErrorKind::Rejected {
            return Ok(rejected);
        }
        Err(Error::Other(format!("{e}").into()))
    }
}

pub(super) fn too_large(args: &SetArgs) -> Result<(), MethodError> {
    if args.count() > MAX_OBJECTS_IN_SET {
        return Err(MethodError::request_too_large());
    }
    Ok(())
}
