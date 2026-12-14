//! Explicit Mailbox/set counterpart of DetachedKeywordMount.
use super::{RunnerLease, keyword_mount::DetachedMutationMount,
    keyword_update::KeywordWorkerError, mailbox_set::{MailboxService, OwnedMailboxPort}};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub struct DetachedMailboxMount<B> {
    user: String,
    account: String,
    lease: RunnerLease,
    backend: MailboxService<B>,
}

impl<B: OwnedMailboxPort> DetachedMailboxMount<B> {
    pub fn new(user: String, account: String, lease: RunnerLease, backend: B) -> Self {
        Self { user, backend: MailboxService::from_owned_backend(account.clone(), backend),
            account, lease }
    }
}

impl<B: OwnedMailboxPort> DetachedMutationMount for DetachedMailboxMount<B> {
    fn user(&self) -> &str { &self.user }
    fn account(&self) -> &str { &self.account }
    fn lease(&self) -> &RunnerLease { &self.lease }
    fn accepts(&self, method: &str) -> bool { method == "Mailbox/set" }

    fn invoke(&self, args: &Value, request_ids: &mut Value) -> Result<Value, Value> {
        let mut ids: BTreeMap<String, String> = match request_ids.as_object() {
            Some(m) => m.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.into()))).collect(),
            None => BTreeMap::new(),
        };
        let response = self.backend.set(args, &mut ids)?;
        if request_ids.is_object() {
            *request_ids = json!(ids);
        }
        Ok(response)
    }
}
