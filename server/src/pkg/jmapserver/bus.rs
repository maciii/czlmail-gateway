use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::{BoxFuture, NewMail};

/// accountId → type name → new state, the "changed" member of a StateChange.
pub type Changes = BTreeMap<String, BTreeMap<String, String>>;

/// Where flushed batches go besides EventSource connections: the push
/// subscriptions of the user.
pub(crate) trait PushSink: Send + Sync {
    /// Whether the sink wants a user's changes (the user has push
    /// subscriptions); called with the bus locked, so it must not call back
    /// into the bus.
    fn wants(&self, user_id: &str) -> bool;
    /// Takes one flushed batch.
    fn flush(
        &self,
        user_id: String,
        changed: Changes,
        mails: Vec<NewMail>,
    ) -> BoxFuture<'static, ()>;
}

type Observer = Arc<dyn Fn(&str, usize) + Send + Sync>;

/// Collects state changes per user and delivers them to that user's
/// EventSource connections and, when push is enabled, to the sink feeding the
/// user's push subscriptions. Changes published within the debounce window are
/// merged into one StateChange, which may cover several accounts.
pub struct Bus {
    window: Duration,
    runtime: Handle,
    me: Weak<Bus>,
    state: Mutex<BusState>,
    observers: Mutex<Vec<Observer>>,
}

struct BusState {
    users: HashMap<String, UserHub>,
    next_id: u64,
    sink: Option<Arc<dyn PushSink>>,
}

/// Exists while the user has connections or a pending flush.
struct UserHub {
    id: u64,
    subs: HashMap<u64, Arc<Subscription>>,
    pending: Changes,
    mails: Vec<NewMail>,
    timer: Option<JoinHandle<()>>,
}

/// One EventSource connection.
pub(crate) struct Subscription {
    id: u64,
    user_id: String,
    /// None: all types.
    types: Option<HashSet<String>>,
    /// "pending has something"; holds at most one permit.
    pub(crate) notify: Notify,
    /// Cancelled by end_user / close_all.
    pub(crate) done: CancellationToken,
    pending: Mutex<Changes>,
}

/// A connection's registration; dropping it unsubscribes.
pub(crate) struct SubscriptionGuard {
    bus: Arc<Bus>,
    pub(crate) sub: Arc<Subscription>,
}

impl Drop for SubscriptionGuard {
    fn drop(&mut self) {
        self.bus.unsubscribe(&self.sub);
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Bus {
    /// A bus merging changes over window; its timers run on runtime.
    pub(crate) fn new(window: Duration, runtime: Handle) -> Arc<Bus> {
        Arc::new_cyclic(|me| Bus {
            window,
            runtime,
            me: me.clone(),
            state: Mutex::new(BusState {
                users: HashMap::new(),
                next_id: 0,
                sink: None,
            }),
            observers: Mutex::new(Vec::new()),
        })
    }

    /// Registers f to learn how many connections a user has after each connect
    /// and disconnect. f runs outside the bus lock and must not block.
    pub fn observe(&self, f: impl Fn(&str, usize) + Send + Sync + 'static) {
        lock(&self.observers).push(Arc::new(f));
    }

    fn notify_observers(&self, user_id: &str, n: usize) {
        let obs = lock(&self.observers).clone();
        for f in obs {
            f(user_id, n);
        }
    }

    /// Makes flushes also go to sink for the users it wants.
    pub(crate) fn set_sink(&self, sink: Arc<dyn PushSink>) {
        lock(&self.state).sink = Some(sink);
    }

    /// Records changed states of the user's accounts. With no connection open
    /// and no push subscription the changes are dropped: a client always
    /// resynchronises when it connects.
    pub fn publish(&self, user_id: &str, changed: Changes) {
        let mut st = lock(&self.state);
        let Some(hub) = self.hub_for_publish(&mut st, user_id) else {
            return;
        };
        merge(&mut hub.pending, &changed);
        self.arm(user_id, hub);
    }

    /// Queues new messages for the push sink; EventSource connections only see
    /// the accompanying state changes.
    pub(crate) fn publish_mail(&self, user_id: &str, mails: Vec<NewMail>) {
        let mut st = lock(&self.state);
        if !st.sink.as_ref().is_some_and(|s| s.wants(user_id)) {
            return;
        }
        let Some(hub) = self.hub_for_publish(&mut st, user_id) else {
            return;
        };
        hub.mails.extend(mails);
        self.arm(user_id, hub);
    }

    /// The hub collecting the user's changes, created when only the push sink
    /// wants them, or None when nobody does.
    fn hub_for_publish<'a>(&self, st: &'a mut BusState, user_id: &str) -> Option<&'a mut UserHub> {
        let active = st
            .users
            .get(user_id)
            .is_some_and(|h| !h.subs.is_empty() || h.timer.is_some());
        if !active && !st.sink.as_ref().is_some_and(|s| s.wants(user_id)) {
            return None;
        }
        let BusState { users, next_id, .. } = st;
        Some(users.entry(user_id.to_string()).or_insert_with(|| {
            *next_id += 1;
            UserHub::new(*next_id)
        }))
    }

    fn arm(&self, user_id: &str, hub: &mut UserHub) {
        if hub.timer.is_some() {
            return;
        }
        let me = self.me.clone();
        let window = self.window;
        let user_id = user_id.to_string();
        let hub_id = hub.id;
        hub.timer = Some(self.runtime.spawn(async move {
            tokio::time::sleep(window).await;
            if let Some(bus) = me.upgrade() {
                bus.flush(user_id, hub_id).await;
            }
        }));
    }

    async fn flush(&self, user_id: String, hub_id: u64) {
        let (pending, mails, subs, sink) = {
            let mut st = lock(&self.state);
            let Some(hub) = st.users.get_mut(&user_id).filter(|h| h.id == hub_id) else {
                return; // the hub was closed meanwhile
            };
            let pending = std::mem::take(&mut hub.pending);
            let mails = std::mem::take(&mut hub.mails);
            // This task is the timer: forget its handle without aborting it.
            hub.timer = None;
            let subs: Vec<Arc<Subscription>> = hub.subs.values().cloned().collect();
            if subs.is_empty() {
                st.users.remove(&user_id); // kept only for this flush
            }
            let sink = st.sink.clone().filter(|s| s.wants(&user_id));
            (pending, mails, subs, sink)
        };
        for s in &subs {
            s.deliver(&pending);
        }
        if let Some(sink) = sink
            && (!pending.is_empty() || !mails.is_empty())
        {
            sink.flush(user_id, pending, mails).await;
        }
    }

    pub(crate) fn subscribe(
        self: &Arc<Self>,
        user_id: &str,
        types: Option<HashSet<String>>,
    ) -> SubscriptionGuard {
        let (sub, n) = {
            let mut st = lock(&self.state);
            let BusState { users, next_id, .. } = &mut *st;
            *next_id += 1;
            let sub = Arc::new(Subscription {
                id: *next_id,
                user_id: user_id.to_string(),
                types,
                notify: Notify::new(),
                done: CancellationToken::new(),
                pending: Mutex::new(Changes::new()),
            });
            let hub = users.entry(user_id.to_string()).or_insert_with(|| {
                *next_id += 1;
                UserHub::new(*next_id)
            });
            hub.subs.insert(sub.id, Arc::clone(&sub));
            (sub, hub.subs.len())
        };
        self.notify_observers(user_id, n);
        SubscriptionGuard {
            bus: Arc::clone(self),
            sub,
        }
    }

    fn unsubscribe(&self, s: &Subscription) {
        let (had, n) = {
            let mut st = lock(&self.state);
            let Some(hub) = st.users.get_mut(&s.user_id) else {
                return;
            };
            let had = hub.subs.remove(&s.id).is_some();
            let n = hub.subs.len();
            if n == 0 && hub.timer.is_none() {
                st.users.remove(&s.user_id);
            }
            (had, n)
        };
        if had {
            self.notify_observers(&s.user_id, n);
        }
    }

    /// Closes all of the user's connections and returns how many there were. A
    /// pending flush still reaches the push sink.
    pub fn end_user(&self, user_id: &str) -> usize {
        let n = {
            let mut st = lock(&self.state);
            let Some(hub) = st.users.get_mut(user_id) else {
                return 0;
            };
            for s in hub.subs.values() {
                s.done.cancel();
            }
            let n = hub.subs.len();
            hub.subs.clear();
            if hub.timer.is_none() {
                st.users.remove(user_id);
            }
            n
        };
        if n > 0 {
            self.notify_observers(user_id, 0);
        }
        n
    }

    /// How many connections the user has open; "" counts every user's.
    pub fn count(&self, user_id: &str) -> usize {
        let st = lock(&self.state);
        if !user_id.is_empty() {
            return st.users.get(user_id).map_or(0, |h| h.subs.len());
        }
        st.users.values().map(|h| h.subs.len()).sum()
    }

    /// Closes every connection.
    pub fn close_all(&self) {
        let mut st = lock(&self.state);
        for (_, hub) in st.users.drain() {
            for s in hub.subs.values() {
                s.done.cancel();
            }
            if let Some(t) = hub.timer {
                t.abort();
            }
        }
    }
}

impl UserHub {
    fn new(id: u64) -> Self {
        UserHub {
            id,
            subs: HashMap::new(),
            pending: Changes::new(),
            mails: Vec::new(),
            timer: None,
        }
    }
}

impl Subscription {
    /// Merges the changes this connection asked for; it never blocks.
    fn deliver(&self, c: &Changes) {
        let f = filter(c, self.types.as_ref());
        if f.is_empty() {
            return;
        }
        merge(&mut lock(&self.pending), &f);
        self.notify.notify_one();
    }

    pub(crate) fn take(&self) -> Changes {
        std::mem::take(&mut *lock(&self.pending))
    }
}

/// Copies other into c; a later state for the same type wins.
pub(crate) fn merge(c: &mut Changes, other: &Changes) {
    for (acc, types) in other {
        if types.is_empty() {
            continue;
        }
        let dst = c.entry(acc.clone()).or_default();
        for (t, st) in types {
            dst.insert(t.clone(), st.clone());
        }
    }
}

/// A copy of c with only the given types; None keeps all.
pub(crate) fn filter(c: &Changes, types: Option<&HashSet<String>>) -> Changes {
    let mut out = Changes::new();
    for (acc, ts) in c {
        for (t, st) in ts {
            if types.is_some_and(|types| !types.contains(t)) {
                continue;
            }
            out.entry(acc.clone())
                .or_default()
                .insert(t.clone(), st.clone());
        }
    }
    out
}
