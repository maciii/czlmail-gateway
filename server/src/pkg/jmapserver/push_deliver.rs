//! Delivery of push messages. Each subscription has its own queue drained by
//! one task at a time, so messages to one device stay in order and a slow push
//! service never holds up other subscriptions or the change bus.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde::Serialize;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::bus::{Changes, PushSink, filter};
use super::eventsource::StateChange;
use super::push::{AllowPrivateFn, NowFn};
use super::push_crypto::encrypt_push;
use super::push_filter::parse_email_filter;
use super::push_netguard::{ERR_PRIVATE_ADDRESS, connect_allowed};
use super::push_payload::build_email_pushes;
use super::{BoxFuture, NewMail, PushStore, PushSubscription, go_marshal};

/// Per subscription; the oldest messages go first.
const PUSH_QUEUE_LIMIT: usize = 64;
const PUSH_MAX_ATTEMPTS: u32 = 5;
const PUSH_MAX_RETRY_WAIT: Duration = Duration::from_secs(600);
/// How long the push service may hold a message.
const PUSH_TTL_SECONDS: u64 = 86400;
const PUSH_LIST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
struct PushMsg {
    /// "verification", "state" or "email", for logs.
    kind: &'static str,
    /// JSON, encrypted when sent.
    body: Vec<u8>,
    urgency: String,
}

struct PushQueue {
    /// The latest snapshot: url and keys never change, the rest is not needed here.
    sub: PushSubscription,
    msgs: VecDeque<PushMsg>,
}

pub(crate) struct Pusher {
    pub(crate) store: Arc<dyn PushStore>,
    client: reqwest::Client,
    pub(crate) allow_private: AllowPrivateFn,
    pub(crate) max_payload: usize,
    retry_base: Duration,
    pub(crate) now: NowFn,
    cancel: CancellationToken,
    tracker: TaskTracker,
    me: std::sync::Weak<Pusher>,
    state: Mutex<PusherState>,
}

struct PusherState {
    closed: bool,
    /// The users that may have subscriptions, with a generation bumped on every
    /// create so a concurrent flush does not forget a new subscription.
    users: HashMap<String, u64>,
    /// By subscription id.
    queues: HashMap<String, PushQueue>,
}

#[derive(Serialize)]
struct PushVerification<'a> {
    #[serde(rename = "@type")]
    type_: &'static str,
    #[serde(rename = "pushSubscriptionId")]
    push_subscription_id: &'a str,
    #[serde(rename = "verificationCode")]
    verification_code: &'a str,
}

#[derive(PartialEq)]
enum Delivery {
    Ok,
    Dropped,
    Gone,
}

enum PostError {
    /// Encryption failed: retrying cannot fix the keys or the size.
    Rejected,
    Transport(String),
}

impl Pusher {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        store: Arc<dyn PushStore>,
        client: reqwest::Client,
        allow_private: AllowPrivateFn,
        max_payload: usize,
        retry_base: Duration,
        now: NowFn,
        users: Vec<String>,
    ) -> Arc<Pusher> {
        Arc::new_cyclic(|me| Pusher {
            store,
            client,
            allow_private,
            max_payload,
            retry_base,
            now,
            cancel: CancellationToken::new(),
            tracker: TaskTracker::new(),
            me: me.clone(),
            state: Mutex::new(PusherState {
                closed: false,
                users: users.into_iter().map(|u| (u, 0)).collect(),
                queues: HashMap::new(),
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, PusherState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn add_user(&self, user_id: &str) {
        *self.lock().users.entry(user_id.to_string()).or_insert(0) += 1;
    }

    /// Pushes one debounced batch of the user's changes and new messages to
    /// every verified, unexpired subscription.
    async fn flush_batch(&self, user_id: String, changes: Changes, mails: Vec<NewMail>) {
        if self.cancel.is_cancelled() {
            return;
        }
        let Some(generation) = self.lock().users.get(&user_id).copied() else {
            return;
        };
        let listed = tokio::select! {
            _ = self.cancel.cancelled() => return,
            r = tokio::time::timeout(PUSH_LIST_TIMEOUT, self.store.list_push(&user_id)) => r,
        };
        let subs = match listed {
            Ok(Ok(subs)) => subs,
            Ok(Err(e)) => {
                tracing::error!(user = %user_id, err = %e, "push: list subscriptions");
                return;
            }
            Err(_) => {
                tracing::error!(user = %user_id, err = "timeout", "push: list subscriptions");
                return;
            }
        };
        if subs.is_empty() {
            let mut st = self.lock();
            if st.users.get(&user_id) == Some(&generation) {
                st.users.remove(&user_id);
            }
            return;
        }

        let mut by_account: BTreeMap<&str, Vec<&NewMail>> = BTreeMap::new();
        for m in &mails {
            by_account.entry(m.account_id.as_str()).or_default().push(m);
        }
        let now = (self.now)();
        for sub in subs {
            if !sub.verified || sub.expires <= now {
                continue;
            }
            let types: Option<HashSet<String>> =
                sub.types.as_ref().map(|t| t.iter().cloned().collect());
            let c = filter(&changes, types.as_ref());
            if !c.is_empty()
                && let Ok(body) = go_marshal(&StateChange {
                    type_: "StateChange",
                    changed: &c,
                })
            {
                self.enqueue(
                    &sub,
                    PushMsg {
                        kind: "state",
                        body,
                        urgency: String::new(),
                    },
                );
            }
            let Some(email_push) = &sub.email_push else {
                continue;
            };
            for (account_id, cfg) in email_push {
                // Validated when stored; a stored filter that no longer parses pushes nothing.
                let Ok(filter) = parse_email_filter(cfg.filter.as_deref()) else {
                    continue;
                };
                let mut matched = Vec::new();
                let mut state = "";
                for m in by_account.get(account_id.as_str()).into_iter().flatten() {
                    if filter.as_ref().is_none_or(|f| f.matches(m)) {
                        matched.push(*m);
                    }
                    if !m.state.is_empty() {
                        state = &m.state;
                    }
                }
                if matched.is_empty() {
                    continue;
                }
                for body in build_email_pushes(
                    account_id,
                    state,
                    &matched,
                    &cfg.properties,
                    self.max_payload,
                ) {
                    self.enqueue(
                        &sub,
                        PushMsg {
                            kind: "email",
                            body,
                            urgency: cfg.urgency.clone(),
                        },
                    );
                }
            }
        }
    }

    /// Pushes the PushVerification of a new subscription.
    pub(crate) fn verify(&self, sub: &PushSubscription) {
        let Ok(body) = go_marshal(&PushVerification {
            type_: "PushVerification",
            push_subscription_id: &sub.id,
            verification_code: &sub.verification_code,
        }) else {
            return;
        };
        self.enqueue(
            sub,
            PushMsg {
                kind: "verification",
                body,
                urgency: String::new(),
            },
        );
    }

    fn enqueue(&self, sub: &PushSubscription, m: PushMsg) {
        let mut st = self.lock();
        if st.closed {
            return;
        }
        let start = !st.queues.contains_key(&sub.id);
        let q = st
            .queues
            .entry(sub.id.clone())
            .or_insert_with(|| PushQueue {
                sub: sub.clone(),
                msgs: VecDeque::new(),
            });
        q.sub = sub.clone();
        q.msgs.push_back(m);
        while q.msgs.len() > PUSH_QUEUE_LIMIT {
            q.msgs.pop_front();
        }
        if start && let Some(me) = self.me.upgrade() {
            let id = sub.id.clone();
            self.tracker.spawn(async move { me.drain(id).await });
        }
    }

    /// Drops the queues of destroyed subscriptions.
    pub(crate) fn forget(&self, ids: &[String]) {
        let mut st = self.lock();
        for id in ids {
            if let Some(q) = st.queues.get_mut(id) {
                q.msgs.clear();
            }
        }
    }

    async fn drain(&self, id: String) {
        loop {
            let (sub, m) = {
                let mut st = self.lock();
                let cancelled = self.cancel.is_cancelled();
                let next = st
                    .queues
                    .get_mut(&id)
                    .filter(|_| !cancelled)
                    .and_then(|q| q.msgs.pop_front().map(|m| (q.sub.clone(), m)));
                match next {
                    Some(next) => next,
                    None => {
                        st.queues.remove(&id);
                        return;
                    }
                }
            };
            if self.deliver(&sub, &m).await == Delivery::Gone {
                tracing::info!(user = %sub.user_id, subscription = %sub.id, "push: subscription gone, deleting it");
                let ids = [sub.id.clone()];
                match tokio::time::timeout(
                    PUSH_LIST_TIMEOUT,
                    self.store.delete_push(&sub.user_id, &ids),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        tracing::error!(subscription = %sub.id, err = %e, "push: delete gone subscription")
                    }
                    Err(_) => {
                        tracing::error!(subscription = %sub.id, err = "timeout", "push: delete gone subscription")
                    }
                }
                self.lock().queues.remove(&id);
                return;
            }
        }
    }

    /// Posts one message, retrying transient failures with exponential backoff.
    async fn deliver(&self, sub: &PushSubscription, m: &PushMsg) -> Delivery {
        let mut attempt: u32 = 0;
        loop {
            let res = self.post(sub, m).await;
            let (status, retry_after, err) = match res {
                Ok((status, retry_after)) => (status, retry_after, None),
                Err(PostError::Rejected) => (400, Duration::ZERO, None),
                Err(PostError::Transport(e)) => (0, Duration::ZERO, Some(e)),
            };
            if err.is_none() && (200..300).contains(&status) {
                return Delivery::Ok;
            }
            if status == 404 || status == 410 {
                return Delivery::Gone;
            }
            if err.is_none() && status != 429 && status < 500 {
                // 400, 403 (push disabled for now), 413 (too large) and the like: retrying sends the same thing.
                tracing::warn!(subscription = %sub.id, kind = m.kind, status, "push: message rejected");
                return Delivery::Dropped;
            }
            if self.cancel.is_cancelled() {
                return Delivery::Dropped;
            }
            if attempt + 1 >= PUSH_MAX_ATTEMPTS {
                tracing::warn!(subscription = %sub.id, kind = m.kind, status, err = err.as_deref().unwrap_or(""),
                    attempts = attempt + 1, "push: giving up on message");
                return Delivery::Dropped;
            }
            let wait = self
                .retry_base
                .saturating_mul(1 << attempt)
                .max(retry_after)
                .min(PUSH_MAX_RETRY_WAIT);
            tokio::select! {
                _ = self.cancel.cancelled() => return Delivery::Dropped,
                _ = tokio::time::sleep(wait) => {}
            }
            attempt += 1;
        }
    }

    /// Sends one message and returns the status and any Retry-After.
    async fn post(
        &self,
        sub: &PushSubscription,
        m: &PushMsg,
    ) -> Result<(u16, Duration), PostError> {
        let mut body = m.body.clone();
        let mut content_type = "application/json; charset=utf-8";
        let encrypted = sub.p256dh.is_some();
        if let Some(p256dh) = &sub.p256dh {
            match encrypt_push(p256dh, sub.auth.as_deref().unwrap_or_default(), &m.body) {
                Ok(enc) => {
                    body = enc;
                    content_type = "application/octet-stream";
                }
                Err(e) => {
                    tracing::error!(subscription = %sub.id, kind = m.kind, err = %e, "push: encrypt");
                    return Err(PostError::Rejected);
                }
            }
        }
        // Names are checked when resolved; an address literal skips the resolver.
        if !connect_allowed(&sub.url, &self.allow_private) {
            return Err(PostError::Transport(ERR_PRIVATE_ADDRESS.to_string()));
        }
        let mut req = self
            .client
            .post(&sub.url)
            .header(http::header::CONTENT_TYPE, content_type)
            .header("TTL", PUSH_TTL_SECONDS.to_string())
            .body(body);
        if encrypted {
            req = req.header(http::header::CONTENT_ENCODING, "aes128gcm");
        }
        if !m.urgency.is_empty() {
            req = req.header("Urgency", m.urgency.as_str());
        }
        let resp = tokio::select! {
            _ = self.cancel.cancelled() => return Err(PostError::Transport("shutting down".to_string())),
            r = req.send() => r.map_err(|e| PostError::Transport(error_chain(&e)))?,
        };
        let retry_after = resp
            .headers()
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|s| *s > 0)
            .map_or(Duration::ZERO, |s| Duration::from_secs(s as u64));
        Ok((resp.status().as_u16(), retry_after))
    }

    /// Stops deliveries and waits for the queues to wind down.
    pub(crate) async fn close(&self) {
        self.lock().closed = true;
        self.cancel.cancel();
        self.tracker.close();
        self.tracker.wait().await;
    }
}

/// An error with its causes, so a refused address shows in the log.
pub(crate) fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}

impl PushSink for Pusher {
    fn wants(&self, user_id: &str) -> bool {
        self.lock().users.contains_key(user_id)
    }

    fn flush(
        &self,
        user_id: String,
        changed: Changes,
        mails: Vec<NewMail>,
    ) -> BoxFuture<'static, ()> {
        let me = self.me.upgrade();
        Box::pin(async move {
            if let Some(me) = me {
                me.flush_batch(user_id, changed, mails).await;
            }
        })
    }
}
