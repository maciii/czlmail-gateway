//! Explicit, detached Email/set mount. Only the caller that owns the
//! application runner and the synthetic, closed fixture may supply it.
//! Application::route remains read-only; no install, listener or default route.
use super::{
    RunnerLease,
    keyword_update::{KeywordMethodError, KeywordObjectError, KeywordWorkerError},
    keyword_writer::{KeywordRecoveryBackend, ScopedKeywordOwner},
};
use serde_json::{Value, json};

pub struct DetachedKeywordMount<B> {
    user: String,
    account: String,
    lease: RunnerLease,
    owner: ScopedKeywordOwner<B>,
}

impl<B: KeywordRecoveryBackend> DetachedKeywordMount<B> {
    /// Owner identity comes from the detached fixture's trusted setup, not
    /// request data. The application independently checks membership and lease.
    pub fn new(
        user: String, account: String, lease: RunnerLease, owner: ScopedKeywordOwner<B>,
    ) -> Self {
        Self { user, account, lease, owner }
    }
}

pub(super) trait DetachedMutationMount {
    fn user(&self) -> &str;
    fn account(&self) -> &str;
    fn lease(&self) -> &RunnerLease;
    fn accepts(&self, method: &str) -> bool;
    fn invoke(&self, args: &Value, request_ids: &mut Value) -> Result<Value, Value>;
    fn invoke_with_followup(&self,args:&Value,known:&mut Value,_:&mut Vec<(&'static str,Value)>)
        ->Result<Value,Value>{self.invoke(args,known)}
    fn write_blocked(&self)->bool {false}
    fn repair(&self) -> Result<bool, KeywordWorkerError> {
        Err(KeywordWorkerError::Unavailable)
    }
}

impl<B: KeywordRecoveryBackend> DetachedMutationMount for DetachedKeywordMount<B> {
    fn user(&self) -> &str { &self.user }
    fn account(&self) -> &str { &self.account }
    fn lease(&self) -> &RunnerLease { &self.lease }

    fn accepts(&self, method: &str) -> bool { method == "Email/set" }

    fn invoke(&self, args: &Value, request_ids: &mut Value) -> Result<Value, Value> {
        let unsupported = || json!({"type":"unknownMethod"});
        if !request_ids.is_null() { return Err(unsupported()); }
        if args["accountId"].as_str() != Some(self.account.as_str()) {
            return Err(json!({"type":"accountNotFound"}));
        }
        let updates = args["update"].as_object().filter(|m| m.len() == 1)
            .ok_or_else(unsupported)?;
        if !args["create"].is_null() || !args["destroy"].is_null() {
            return Err(unsupported());
        }
        let (message, patch) = updates.iter().next().ok_or_else(unsupported)?;
        if message.is_empty() || message.starts_with('#') {
            return Err(unsupported());
        }
        let condition = &args["ifInState"];
        if !condition.is_null() && !condition.is_string() {
            return Err(unsupported());
        }
        let patch = patch.as_object().ok_or_else(unsupported)?;
        let result = self.owner.update(message, condition.as_str(), patch)
            .map_err(|e| match e {
                KeywordMethodError::StateMismatch => json!({"type":"stateMismatch"}),
                KeywordMethodError::Unsupported => unsupported(),
                // Provider-specific errors require the real trusted mapping;
                // do not manufacture a legacy status from an uncertain write.
                KeywordMethodError::Worker(_) => json!({"type":"serverFail"}),
            })?;
        let mut wire = json!({
            "accountId":self.account,"oldState":result.old_state,"newState":result.new_state,
            "created":null,"updated":null,"destroyed":null,
            "notCreated":null,"notUpdated":null,"notDestroyed":null
        });
        if let Some(problem) = result.problem {
            let detail = match problem {
                KeywordObjectError::NotFound => json!({"type":"notFound"}),
                KeywordObjectError::Refused =>
                    json!({"type":"forbidden","description":"the mail server refused the change"}),
                KeywordObjectError::Invalid { property, description } =>
                    json!({"type":"invalidProperties","properties":[property],"description":description}),
            };
            wire["notUpdated"] = json!({message:detail});
        } else {
            wire["updated"] = json!({message:Value::Null});
        }
        Ok(wire)
    }

    fn write_blocked(&self)->bool {self.owner.write_blocked()}
    fn repair(&self) -> Result<bool, KeywordWorkerError> {
        self.owner.repair()
    }
}
