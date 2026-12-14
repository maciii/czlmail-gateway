use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use rustls::pki_types::CertificateDer;
use serde_json::json;

use super::push_deliver::Pusher;
use super::push_netguard::new_push_client;
use super::{
    BoxError, CORE_CAPABILITY, DEFAULT_MAX_PUSH_PAYLOAD, EMAIL_PUSH_CAPABILITY, Error, NewMail,
    NewMailNotifier, PushStore, Server,
};

/// Reports whether push URLs may point at private, loopback and link-local addresses.
pub type AllowPrivateFn = Arc<dyn Fn() -> bool + Send + Sync>;
/// The clock for expiry.
pub type NowFn = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Enables PushSubscription and new-mail push.
pub struct PushOptions {
    pub store: Arc<dyn PushStore>,
    /// None means never.
    pub allow_private_networks: Option<AllowPrivateFn>,
    /// Trusted in addition to the system roots (tests pass their TLS server's).
    pub root_certificates: Vec<CertificateDer<'static>>,
    /// The plaintext budget of one message; zero means DEFAULT_MAX_PUSH_PAYLOAD.
    pub max_payload: usize,
    /// The first retry delay, doubled on each attempt; zero means 2 seconds.
    pub retry_base: Duration,
    /// The clock for expiry; None means the system clock.
    pub now: Option<NowFn>,
}

impl PushOptions {
    /// Options with every default.
    pub fn new(store: Arc<dyn PushStore>) -> Self {
        PushOptions {
            store,
            allow_private_networks: None,
            root_certificates: Vec::new(),
            max_payload: 0,
            retry_base: Duration::ZERO,
            now: None,
        }
    }
}

impl Server {
    /// Registers PushSubscription/get and /set and the emailpush capability, and
    /// makes the change bus also deliver to push subscriptions. Call it once,
    /// before serving.
    pub async fn enable_push(self: &Arc<Self>, o: PushOptions) -> Result<(), Error> {
        if self.push.get().is_some() {
            return Err(Error::PushEnabled);
        }
        let allow: AllowPrivateFn = o
            .allow_private_networks
            .unwrap_or_else(|| Arc::new(|| false));
        let client = new_push_client(&o.root_certificates, Arc::clone(&allow))?;
        let users = o.store.push_users().await.map_err(Error::PushUsers)?;
        let p = Pusher::new(
            o.store,
            client,
            allow,
            if o.max_payload == 0 {
                DEFAULT_MAX_PUSH_PAYLOAD
            } else {
                o.max_payload
            },
            if o.retry_base.is_zero() {
                Duration::from_secs(2)
            } else {
                o.retry_base
            },
            o.now.unwrap_or_else(|| Arc::new(Utc::now)),
            users,
        );
        if self.push.set(Arc::clone(&p)).is_err() {
            return Err(Error::PushEnabled);
        }
        self.register_capability(EMAIL_PUSH_CAPABILITY, &json!({}))?;
        let get = Arc::clone(&p);
        self.register("PushSubscription/get", CORE_CAPABILITY, move |call| {
            let p = Arc::clone(&get);
            async move { p.get(call).await }
        });
        let set = Arc::clone(&p);
        self.register("PushSubscription/set", CORE_CAPABILITY, move |call| {
            let p = Arc::clone(&set);
            async move { p.set(call).await }
        });
        self.bus.set_sink(p);
        Ok(())
    }

    /// Reports messages just delivered into the user's accounts. They are pushed
    /// to the subscriptions whose emailPush filter they match, batched with the
    /// user's other changes of the debounce window. The caller still publishes
    /// the Email state change on changes() as for any other change.
    pub fn new_mail(&self, user_id: &str, mails: Vec<NewMail>) {
        if self.push.get().is_none() || mails.is_empty() {
            return;
        }
        self.bus.publish_mail(user_id, mails);
    }

    /// Deletes the user's subscriptions created with the credential, or all of
    /// them when credential_id is empty (the user was disabled or deleted). A
    /// revoked device must not keep receiving mail summaries.
    pub async fn drop_push_subscriptions(
        &self,
        user_id: &str,
        credential_id: &str,
    ) -> Result<(), BoxError> {
        let Some(p) = self.push.get() else {
            return Ok(());
        };
        let subs = p.store.list_push(user_id).await?;
        let ids: Vec<String> = subs
            .into_iter()
            .filter(|s| credential_id.is_empty() || s.credential_id == credential_id)
            .map(|s| s.id)
            .collect();
        if ids.is_empty() {
            return Ok(());
        }
        p.store.delete_push(user_id, &ids).await?;
        p.forget(&ids);
        Ok(())
    }
}

impl NewMailNotifier for Server {
    fn new_mail(&self, user_id: &str, mails: Vec<NewMail>) {
        Server::new_mail(self, user_id, mails);
    }
}
