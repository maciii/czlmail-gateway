//! In-process JMAP EventSource framing and committed-state coalescing.
//! Requests authenticate through the owning Application. This code never
//! creates a network listener, timer, remote push client, or idle task.
use super::{RunnerLease, problem};
use http::{Response, StatusCode, header};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex, Weak},
};

const MAX_STREAMS: usize = 128;
const MAX_PENDING_ACCOUNTS: usize = 128;
const TYPES: &[&str] = &["Mailbox","Email","Thread","Identity","EmailSubmission"];
type StateMap = BTreeMap<String, BTreeMap<String, String>>;

pub struct EventOptions {
    types: Option<BTreeSet<String>>,
    once: bool,
    ping: u16,
}

pub(super) fn options(query: Option<&str>) -> Result<EventOptions, Response<Value>> {
    let bad = |detail| problem(StatusCode::BAD_REQUEST,"about:blank",40024,"invalid_query",detail);
    let mut values = BTreeMap::new();
    for item in query.unwrap_or_default().split('&') {
        let (k,v) = item.split_once('=').unwrap_or((item,""));
        if matches!(k,"types" | "closeafter" | "ping") && !values.contains_key(k) {
            values.insert(k, decode(v).ok_or_else(|| bad("invalid event query"))?);
        }
    }
    let once = match values.get("closeafter").map(String::as_str).unwrap_or_default() {
        "" | "no" => false,
        "state" => true,
        _ => return Err(bad("closeafter must be state or no")),
    };
    let ping = match values.get("ping").map(String::as_str).unwrap_or_default() {
        "" => 0,
        n => n.parse::<i64>().ok().filter(|v| *v >= 0).map(|v| v.min(300) as u16)
            .ok_or_else(|| bad("ping must be a non-negative integer"))?,
    };
    let raw = values.get("types").map(String::as_str).unwrap_or_default();
    let types = if raw.is_empty() || raw.split(',').any(|s| s.trim()=="*") { None }
    else { Some(raw.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect()) };
    Ok(EventOptions { types, once, ping })
}

fn decode(raw: &str) -> Option<String> {
    let mut bytes = raw.bytes();
    let mut out = Vec::with_capacity(raw.len());
    while let Some(b) = bytes.next() {
        let digit = |b: u8| (b as char).to_digit(16).map(|v| v as u8);
        out.push(match b {
            b'%' => (digit(bytes.next()?)? << 4) | digit(bytes.next()?)?,
            b'+' => b' ',
            _ => b,
        });
    }
    String::from_utf8(out).ok()
}

struct Viewer {
    credential:Option<String>,
    user: String,
    accounts: BTreeSet<String>,
    options: EventOptions,
    pending: StateMap,
    latest: StateMap,
    finished: bool,
}
#[derive(Default)]
struct HubState{
    closed:bool,
    viewers:Vec<Weak<Mutex<Viewer>>>,
}
#[derive(Clone, Default)]
pub struct DetachedEventHub {
    running: Arc<Mutex<HubState>>,
}
pub struct Subscription {
    viewer: Arc<Mutex<Viewer>>,
}
#[derive(Debug, thiserror::Error)]
#[error("detached event subscription unavailable")]
pub struct EventsUnavailable;

impl DetachedEventHub {
    pub(super) fn subscribe(
        &self, user: String, accounts: BTreeSet<String>, options: EventOptions,
    ) -> Result<Subscription, EventsUnavailable> {
        self.subscribe_credential(user,None,accounts,options)
    }
    pub(super) fn subscribe_credential(
        &self,user:String,credential:Option<String>,accounts:BTreeSet<String>,options:EventOptions,
    )->Result<Subscription,EventsUnavailable>{
        let mut running = self.running.lock().map_err(|_| EventsUnavailable)?;
        if running.closed {return Err(EventsUnavailable);}
        running.viewers.retain(|w| w.upgrade().is_some_and(|a| a.lock().is_ok_and(|v| !v.finished)));
        if running.viewers.len() >= MAX_STREAMS || accounts.len() > MAX_PENDING_ACCOUNTS { return Err(EventsUnavailable); }
        let viewer = Arc::new(Mutex::new(Viewer {
            user, credential, accounts, options, pending: BTreeMap::new(), latest: BTreeMap::new(), finished: false,
        }));
        running.viewers.push(Arc::downgrade(&viewer));
        Ok(Subscription { viewer })
    }

    /// Internal hook for entitlement/account changes or credential revocation.
    /// No HTTP method can invoke this function.
    pub fn online_count(&self)->usize{
        self.running.lock().map_or(0,|g|{
            if g.closed{return 0;}
            g.viewers.iter().filter(|weak|weak.upgrade().is_some_and(|v|v.lock().is_ok_and(|v|!v.finished))).count()
        })
    }

    pub(crate) fn end_credential(&self,user:&str,credential:&str)->Result<(),EventsUnavailable>{
        let running=self.running.lock().map_err(|_|EventsUnavailable)?;
        for weak in &running.viewers{
            if let Some(viewer)=weak.upgrade(){
                let mut v=viewer.lock().map_err(|_|EventsUnavailable)?;
                if v.user==user&&v.credential.as_deref()==Some(credential){
                    v.finished=true;
                    v.pending.clear();
                }
            }
        }
        Ok(())
    }

    pub fn end_user(&self, user: &str) -> Result<(), EventsUnavailable> {
        let running = self.running.lock().map_err(|_| EventsUnavailable)?;
        for weak in running.viewers.iter() {
            if let Some(v) = weak.upgrade() {
                let mut v = v.lock().map_err(|_| EventsUnavailable)?;
                if v.user == user { v.finished = true; v.pending.clear(); }
            }
        }
        Ok(())
    }


    /// Irreversibly stop subscribers and publishers in the owned graph.
    /// This does not run a thread or issue a network close itself.
    pub fn close(&self)->Result<(),EventsUnavailable>{
        let mut running=self.running.lock().map_err(|_|EventsUnavailable)?;
        running.closed=true;
        for weak in running.viewers.drain(..){
            if let Some(viewer)=weak.upgrade(){
                let mut v=viewer.lock().unwrap_or_else(|e|e.into_inner());
                v.finished=true;
                v.pending.clear();
                v.latest.clear();
            }
        }
        Ok(())
    }

    pub(super) fn emitter(
        &self, user: String, account: String, lease: RunnerLease,
    ) -> ScopedEventEmitter {
        ScopedEventEmitter { hub:self.clone(), user, account, lease }
    }
}

/// Minted by Application only after matching the live runner, account and
/// user catalogue. Retiring the runner disables already issued emitters.
pub struct ScopedEventEmitter {
    hub: DetachedEventHub,
    user: String,
    account: String,
    lease: RunnerLease,
}
impl ScopedEventEmitter {
    /// Only after the corresponding index transaction actually commits.
    /// Failure here must not imply the transaction should be retried.
    pub fn committed(
        &self, stamps: &BTreeMap<&'static str, String>,
    ) -> Result<(), EventsUnavailable> {
        if !self.lease.live() { return Err(EventsUnavailable); }
        let running = self.hub.running.lock().map_err(|_| EventsUnavailable)?;
        if running.closed||!self.lease.live(){return Err(EventsUnavailable);}
        for weak in running.viewers.iter() {
            let Some(viewer) = weak.upgrade() else { continue; };
            let mut v = viewer.lock().map_err(|_| EventsUnavailable)?;
            if v.finished || v.user != self.user || !v.accounts.contains(&self.account) {
                continue;
            }
            if v.pending.len() >= MAX_PENDING_ACCOUNTS && !v.pending.contains_key(&self.account) {
                v.finished = true;
                v.pending.clear();
                continue;
            }
            for (&kind, state) in stamps {
                if !TYPES.contains(&kind) || stamp(state).is_none()
                    || v.options.types.as_ref().is_some_and(|types| !types.contains(kind)) {
                    continue;
                }
                let latest = v.latest.entry(self.account.clone()).or_default();
                if latest.get(kind).and_then(|n| stamp(n)).is_none_or(|old| Some(old) < stamp(state)) {
                    latest.insert(kind.into(), state.clone());
                    v.pending.entry(self.account.clone()).or_default().insert(kind.into(),state.clone());
                }
            }
        }
        Ok(())
    }
}

fn stamp(value: &str) -> Option<(u64,u64)> {
    if value.len() > 40 { return None; }
    if let Some((generation,seq)) = value.split_once('-') {
        Some((generation.parse().ok()?, seq.parse().ok()?))
    } else {
        Some((0, value.parse().ok()?))
    }
}

impl Subscription {
    pub fn response_headers() -> Response<Vec<u8>> {
        let mut response = Response::new(Vec::new());
        response.headers_mut().insert(header::CONTENT_TYPE, header::HeaderValue::from_static("text/event-stream"));
        response.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-cache, no-store"));
        response.headers_mut().insert("x-accel-buffering", header::HeaderValue::from_static("no"));
        response
    }

    pub fn finished(&self) -> bool {
        self.viewer.lock().map_or(true, |v| v.finished)
    }

    /// The host controls delivery/heartbeat scheduling and disconnects.
    pub fn state_frame(&self) -> Result<Option<String>, EventsUnavailable> {
        let mut viewer = self.viewer.lock().map_err(|_| EventsUnavailable)?;
        if viewer.finished || viewer.pending.is_empty() { return Ok(None); }
        let pending = std::mem::take(&mut viewer.pending);
        viewer.finished = viewer.options.once;
        Ok(Some(format!("event: state\ndata: {}\n\n", json!({"@type":"StateChange","changed":pending}))))
    }
    pub fn heartbeat_interval(&self) -> Result<u16, EventsUnavailable> {
        let viewer = self.viewer.lock().map_err(|_| EventsUnavailable)?;
        Ok(if viewer.finished { 0 } else { viewer.options.ping })
    }
    pub fn heartbeat_frame(&self) -> Result<Option<String>, EventsUnavailable> {
        let interval = self.heartbeat_interval()?;
        Ok((interval > 0).then(|| format!("event: ping\ndata: {}\n\n", json!({"interval":interval}))))
    }
}
