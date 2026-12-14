use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex};

use serde::de::DeserializeOwned;
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use serde_json::Value;

use super::api::Invocation;
use super::session::LoadedSession;
use super::{Account, BoxError, BoxFuture, CORE_CAPABILITY, Server, UpstreamError, UserSession};

/// What a method returns: the response arguments, or a [`CallError`].
pub(crate) type MethodFn =
    Arc<dyn Fn(Call) -> BoxFuture<'static, Result<Value, CallError>> + Send + Sync>;

pub(crate) struct Method {
    pub(crate) capability: String,
    pub(crate) f: MethodFn,
}

impl Server {
    /// Adds a method. The method is only callable when the request's `using`
    /// contains `capability`; otherwise the client gets unknownMethod. Register
    /// before serving.
    pub fn register<F, Fut>(&self, name: &str, capability: &str, f: F)
    where
        F: Fn(Call) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, CallError>> + Send + 'static,
    {
        let f: MethodFn = Arc::new(move |call| Box::pin(f(call)));
        let mut methods = self.methods.write().unwrap_or_else(|e| e.into_inner());
        methods.insert(
            name.to_string(),
            Method {
                capability: capability.to_string(),
                f,
            },
        );
    }
}

/// One method invocation with its references already resolved.
pub struct Call {
    pub user_id: String,
    /// The credential the request authenticated with, when the Authenticator
    /// reports one.
    pub credential_id: String,
    pub name: String,
    pub call_id: String,
    /// The resolved arguments, a JSON object.
    pub args: Value,

    pub(crate) created_ids: Arc<Mutex<BTreeMap<String, String>>>,
    pub(crate) capability: String,
    pub(crate) session: Arc<LoadedSession>,
    pub(crate) using: Arc<HashSet<String>>,
    pub(crate) extra: Arc<Mutex<Vec<Invocation>>>,
}

impl Call {
    /// Reports whether the request's `using` contains the capability.
    pub fn using(&self, uri: &str) -> bool {
        self.using.contains(uri)
    }

    /// Decodes the arguments; a failure is invalidArguments.
    pub fn decode<T: DeserializeOwned>(&self) -> Result<T, MethodError> {
        T::deserialize(&self.args).map_err(|e| MethodError::invalid_arguments(e.to_string()))
    }

    /// Returns the account named by the call, checking that the user has it and
    /// that it supports the method's capability.
    pub fn account(&self, account_id: &str) -> Result<&Account, MethodError> {
        let a = self
            .session
            .user
            .accounts
            .get(account_id)
            .ok_or_else(MethodError::account_not_found)?;
        if self.capability != CORE_CAPABILITY && !a.has_capability(&self.capability) {
            return Err(MethodError::account_not_supported_by_method());
        }
        Ok(a)
    }

    /// The user's session as loaded for this request.
    pub fn session(&self) -> &UserSession {
        &self.session.user
    }

    /// The server id a creation id of this request stands for (RFC 8620 §3.3),
    /// from the request's createdIds or an earlier /set call.
    pub fn created_id(&self, creation_id: &str) -> Option<String> {
        lock(&self.created_ids).get(creation_id).cloned()
    }

    /// Records the server id of an object this call created under creation_id.
    pub fn set_created_id(&self, creation_id: &str, id: &str) {
        lock(&self.created_ids).insert(creation_id.to_string(), id.to_string());
    }

    /// A copy of the request's creation id → server id map.
    pub fn created_ids(&self) -> BTreeMap<String, String> {
        lock(&self.created_ids).clone()
    }

    /// Appends an implicit response (such as the Email/set issued by
    /// EmailSubmission/set onSuccessUpdateEmail); it is sent after this call's
    /// own response, with the same call id.
    pub fn add_response(&self, name: &str, args: Value) {
        lock(&self.extra).push(Invocation {
            name: name.to_string(),
            args,
            call_id: self.call_id.clone(),
        });
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// How a method failed: a [`MethodError`] becomes an "error" response, anything
/// else is logged and answered with serverFail.
#[derive(Debug, thiserror::Error)]
pub enum CallError {
    #[error(transparent)]
    Method(MethodError),
    #[error(transparent)]
    Internal(BoxError),
}

impl CallError {
    pub fn internal(e: impl Into<BoxError>) -> Self {
        CallError::Internal(e.into())
    }
}

impl From<MethodError> for CallError {
    fn from(e: MethodError) -> Self {
        CallError::Method(e)
    }
}

/// A method-level error (RFC 8620 §3.6.2). Extra members are serialized next to
/// type and description.
#[derive(Debug, Clone, PartialEq)]
pub struct MethodError {
    pub type_: String,
    pub description: String,
    pub extra: BTreeMap<String, Value>,
}

impl fmt::Display for MethodError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.description.is_empty() {
            f.write_str(&self.type_)
        } else {
            write!(f, "{}: {}", self.type_, self.description)
        }
    }
}

impl std::error::Error for MethodError {}

impl Serialize for MethodError {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(None)?;
        for (k, v) in &self.extra {
            if k != "type" && !(k == "description" && !self.description.is_empty()) {
                m.serialize_entry(k, v)?;
            }
        }
        m.serialize_entry("type", &self.type_)?;
        if !self.description.is_empty() {
            m.serialize_entry("description", &self.description)?;
        }
        m.end()
    }
}

impl MethodError {
    /// An error of the given type without description.
    pub fn new(type_: &str) -> Self {
        MethodError {
            type_: type_.to_string(),
            description: String::new(),
            extra: BTreeMap::new(),
        }
    }

    fn with_description(type_: &str, description: impl Into<String>) -> Self {
        MethodError {
            description: description.into(),
            ..MethodError::new(type_)
        }
    }

    pub fn unknown_method() -> Self {
        Self::new("unknownMethod")
    }
    pub fn account_not_found() -> Self {
        Self::new("accountNotFound")
    }
    pub fn account_not_supported_by_method() -> Self {
        Self::new("accountNotSupportedByMethod")
    }
    pub fn account_read_only() -> Self {
        Self::new("accountReadOnly")
    }
    pub fn forbidden() -> Self {
        Self::new("forbidden")
    }
    pub fn server_fail() -> Self {
        Self::new("serverFail")
    }
    pub fn cannot_calculate_changes() -> Self {
        Self::new("cannotCalculateChanges")
    }
    pub fn state_mismatch() -> Self {
        Self::new("stateMismatch")
    }
    pub fn anchor_not_found() -> Self {
        Self::new("anchorNotFound")
    }
    pub fn unsupported_sort() -> Self {
        Self::new("unsupportedSort")
    }
    pub fn unsupported_filter() -> Self {
        Self::new("unsupportedFilter")
    }
    pub fn request_too_large() -> Self {
        Self::new("requestTooLarge")
    }
    pub fn too_many_changes() -> Self {
        Self::new("tooManyChanges")
    }

    /// The invalidArguments error with a description.
    pub fn invalid_arguments(description: impl Into<String>) -> Self {
        Self::with_description("invalidArguments", description)
    }

    pub(crate) fn invalid_result_reference(description: impl Into<String>) -> Self {
        Self::with_description("invalidResultReference", description)
    }

    /// serverUnavailable for a call that needs an upstream that cannot be
    /// reached; czlUpstream tells the client which state it is in.
    pub fn server_unavailable(u: &UpstreamError) -> Self {
        let mut e = Self::new("serverUnavailable");
        e.extra.insert(
            "czlUpstream".to_string(),
            serde_json::json!({"status": u.status, "code": u.code}),
        );
        e
    }
}

pub(crate) async fn echo(call: Call) -> Result<Value, CallError> {
    Ok(call.args)
}
