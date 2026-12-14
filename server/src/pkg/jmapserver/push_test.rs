#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use chrono::{DateTime, Utc};
use http::HeaderMap;
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::helpers_test::*;
use super::push_crypto_test::{DeviceKeys, decrypt_like_ios};
use super::push_deliver::error_chain;
use super::push_netguard::{ERR_PRIVATE_ADDRESS, check_push_url, new_push_client};
use super::*;

/// An in-memory PushStore.
#[derive(Default)]
pub(super) struct MemPushStore {
    subs: Mutex<BTreeMap<String, PushSubscription>>,
}

impl PushStore for MemPushStore {
    fn list_push<'a>(
        &'a self,
        user_id: &'a str,
    ) -> BoxFuture<'a, Result<Vec<PushSubscription>, BoxError>> {
        Box::pin(async move {
            Ok(self
                .subs
                .lock()
                .unwrap()
                .values()
                .filter(|s| s.user_id == user_id)
                .cloned()
                .collect())
        })
    }

    fn create_push<'a>(&'a self, sub: &'a PushSubscription) -> BoxFuture<'a, Result<(), BoxError>> {
        Box::pin(async move {
            self.subs
                .lock()
                .unwrap()
                .insert(sub.id.clone(), sub.clone());
            Ok(())
        })
    }

    fn update_push<'a>(&'a self, sub: &'a PushSubscription) -> BoxFuture<'a, Result<(), BoxError>> {
        self.create_push(sub)
    }

    fn delete_push<'a>(
        &'a self,
        user_id: &'a str,
        ids: &'a [String],
    ) -> BoxFuture<'a, Result<(), BoxError>> {
        Box::pin(async move {
            let mut subs = self.subs.lock().unwrap();
            for id in ids {
                if subs.get(id).is_some_and(|s| s.user_id == user_id) {
                    subs.remove(id);
                }
            }
            Ok(())
        })
    }

    fn push_users(&self) -> BoxFuture<'_, Result<Vec<String>, BoxError>> {
        Box::pin(async move {
            let mut out: Vec<String> = self
                .subs
                .lock()
                .unwrap()
                .values()
                .map(|s| s.user_id.clone())
                .collect();
            out.dedup();
            Ok(out)
        })
    }
}

impl MemPushStore {
    fn count(&self) -> usize {
        self.subs.lock().unwrap().len()
    }
}

/// One message the fake CZL Connect relay received.
pub(super) struct RelayReq {
    headers: HeaderMap,
    body: Vec<u8>,
}

impl RelayReq {
    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }
}

/// Stands in for the CZL Connect push relay (POST /api/push/p/{id}), over TLS
/// on 127.0.0.1.
pub(super) struct Relay {
    addr: SocketAddr,
    cert: CertificateDer<'static>,
    reqs: tokio::sync::Mutex<mpsc::UnboundedReceiver<RelayReq>>,
    /// Answered in order; then 201.
    status: Arc<Mutex<VecDeque<u16>>>,
    task: JoinHandle<()>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Relay {
    pub(super) async fn new() -> Relay {
        let ck = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".to_string(),
            "localhost".to_string(),
        ])
        .unwrap();
        let cert = ck.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        let status: Arc<Mutex<VecDeque<u16>>> = Arc::default();
        let st = Arc::clone(&status);
        let app = Router::new().fallback(move |req: Request| {
            let tx = tx.clone();
            let st = Arc::clone(&st);
            async move {
                let (parts, body) = req.into_parts();
                let body = body.collect().await.unwrap().to_bytes().to_vec();
                let mut code = st.lock().unwrap().pop_front().unwrap_or(201);
                if parts.method != http::Method::POST
                    || !parts.uri.path().starts_with("/api/push/p/")
                {
                    code = 404;
                }
                let _ = tx.send(RelayReq {
                    headers: parts.headers,
                    body,
                });
                http::StatusCode::from_u16(code).unwrap()
            }
        });
        let task = tokio::spawn(async move {
            let mut conns = tokio::task::JoinSet::new();
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                conns.spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), TowerToHyperService::new(app))
                        .await;
                });
            }
        });
        Relay {
            addr,
            cert,
            reqs: tokio::sync::Mutex::new(rx),
            status,
            task,
        }
    }

    pub(super) fn url(&self, id: &str) -> String {
        format!("https://{}/api/push/p/{id}", self.addr)
    }

    pub(super) fn answer(&self, status: &[u16]) {
        self.status.lock().unwrap().extend(status);
    }

    pub(super) async fn next(&self) -> RelayReq {
        match tokio::time::timeout(Duration::from_secs(3), self.reqs.lock().await.recv()).await {
            Ok(Some(m)) => m,
            _ => panic!("no push message arrived"),
        }
    }

    pub(super) async fn none(&self, wait: Duration) {
        if let Ok(Some(m)) = tokio::time::timeout(wait, self.reqs.lock().await.recv()).await {
            panic!(
                "unexpected push message: {}",
                String::from_utf8_lossy(&m.body)
            );
        }
    }
}

#[derive(Clone)]
struct Clock(Arc<Mutex<DateTime<Utc>>>);

impl Clock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().unwrap()
    }
    fn advance(&self, d: Duration) {
        let mut t = self.0.lock().unwrap();
        *t += chrono::Duration::from_std(d).unwrap();
    }
}

struct PushEnv {
    e: Env,
    store: Arc<MemPushStore>,
    relay: Relay,
    clock: Clock,
    keys: DeviceKeys,
}

pub(super) const INBOX_ID: &str = "mInbox";
const ARCHIVE_ID: &str = "mArchive";

/// new_env with push enabled. Alice's a1 is a mail account; a2 is not.
async fn new_push_env() -> PushEnv {
    let e = new_env(Duration::from_millis(30));
    let mut us = alice_session(UPSTREAM_OK);
    us.accounts
        .get_mut("a1")
        .unwrap()
        .account_capabilities
        .insert(MAIL_CAPABILITY.to_string(), raw(&json!({})));
    e.accounts.set("usr_alice", us);
    e.srv
        .register_capability(MAIL_CAPABILITY, &json!({}))
        .unwrap();

    let relay = Relay::new().await;
    let clock = Clock(Arc::new(Mutex::new(Utc::now())));
    let store = Arc::new(MemPushStore::default());
    let c = clock.clone();
    e.srv
        .enable_push(PushOptions {
            store: Arc::clone(&store) as Arc<dyn PushStore>,
            // The fake relay listens on 127.0.0.1.
            allow_private_networks: Some(Arc::new(|| true)),
            root_certificates: vec![relay.cert.clone()],
            max_payload: 0,
            retry_base: Duration::from_millis(10),
            now: Some(Arc::new(move || c.now())),
        })
        .await
        .unwrap();
    PushEnv {
        e,
        store,
        relay,
        clock,
        keys: DeviceKeys::new(),
    }
}

/// What czlmail sends with PushSubscription calls (jmapx.uses).
const PUSH_USING: &str =
    r#"["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail","urn:ietf:params:jmap:emailpush"]"#;

fn rfc3339(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

impl PushEnv {
    async fn call(&self, method: &str, args: Value) -> Value {
        let r = self
            .e
            .post(format!(
                r#"{{"using":{PUSH_USING},"methodCalls":[["{method}",{args},"c0"]]}}"#
            ))
            .await;
        assert_eq!(r.status, 200, "{method}: {}", r.text());
        let inv = responses(&r.body);
        assert_eq!(inv[0].name, method, "{method} answered {}", inv[0].args);
        inv[0].args.clone()
    }

    /// Creates a subscription with the object czlmail's syncPush sends.
    async fn create_like_czlmail(&self, device: &str, expires: DateTime<Utc>) -> (String, Value) {
        let res = self
            .call(
                "PushSubscription/set",
                json!({"create": {"s": {
                    "deviceClientId": device,
                    "url": self.relay.url("r1"),
                    "keys": {"p256dh": self.keys.p256dh(), "auth": self.keys.auth_b64()},
                    "types": [],
                    "expires": rfc3339(expires),
                    "emailPush": {"a1": {
                        "filter": czlmail_filter(&["alice@example.com"]),
                        "properties": ["id", "from", "subject", "preview"],
                        "urgency": "high",
                    }},
                }}}),
            )
            .await;
        let s = res["created"]["s"].clone();
        assert!(s.is_object(), "not created: {}", res["notCreated"]);
        (s["id"].as_str().unwrap().to_string(), s)
    }

    /// Decrypts a relay message like the iOS app and checks the headers.
    fn open_message(&self, m: &RelayReq) -> Value {
        assert!(
            m.header("content-encoding") == "aes128gcm" && !m.header("ttl").is_empty(),
            "headers {:?}",
            m.headers
        );
        let plain = decrypt_like_ios(&m.body, &self.keys).unwrap();
        serde_json::from_slice(&plain).unwrap()
    }

    /// Does what czlmail's awaitVerification does.
    async fn verify(&self, id: &str) {
        let v = self.open_message(&self.relay.next().await);
        assert!(
            v["@type"] == "PushVerification"
                && v["pushSubscriptionId"] == id
                && v["verificationCode"] != "",
            "verification {v}"
        );
        let res = self
            .call(
                "PushSubscription/set",
                json!({"update": {id: {"verificationCode": v["verificationCode"]}}}),
            )
            .await;
        assert!(
            res["updated"].get(id).is_some(),
            "verification rejected: {res}"
        );
    }
}

/// The filter czlmail's pushTargets builds: inbox, not from one of my addresses.
fn czlmail_filter(own: &[&str]) -> Value {
    let not: Vec<Value> = own.iter().map(|a| json!({"from": a})).collect();
    json!({"operator": "AND", "conditions": [
        {"inMailbox": INBOX_ID},
        {"operator": "NOT", "conditions": not},
    ]})
}

pub(super) fn new_mail(
    id: &str,
    mailbox: &str,
    from_name: &str,
    from_addr: &str,
    subject: &str,
    preview: &str,
) -> NewMail {
    let from = vec![EmailAddress {
        name: from_name.to_string(),
        email: from_addr.to_string(),
    }];
    let email = json!({"id": id, "threadId": format!("T{id}"), "from": from, "subject": subject,
        "preview": preview, "receivedAt": "2026-11-26T08:00:00Z"});
    NewMail {
        account_id: "a1".to_string(),
        mailbox_ids: vec![mailbox.to_string()],
        from,
        subject: subject.to_string(),
        to: vec![EmailAddress {
            name: String::new(),
            email: "alice@example.com".to_string(),
        }],
        email: serde_json::from_value(email).unwrap(),
        state: format!("s-{id}"),
        ..NewMail::default()
    }
}

/// czlmail-mobile's MailNotice.parse (CzlKit/Sources/CzlPush/MailPush.swift):
/// @type, accountId and emails are required; the notification shows the first email.
#[derive(Debug, PartialEq)]
pub(super) struct MailNotice {
    pub(super) title: String,
    pub(super) body: String,
    pub(super) action_id: String,
    pub(super) account_id: String,
}

pub(super) fn parse_mail_notice(plain: &[u8], sign_in: &str) -> Option<MailNotice> {
    let obj: Value = serde_json::from_slice(plain).ok()?;
    if obj["@type"] != "EmailPush" || !obj["accountId"].is_string() {
        return None;
    }
    let emails = obj["emails"].as_array()?;
    let email = emails.first()?;
    let s = |v: &Value| v.as_str().unwrap_or("").trim().to_string();
    let mut title = "新邮件".to_string();
    if let Some(sender) = email["from"].as_array().and_then(|f| f.first()) {
        for c in [s(&sender["name"]), s(&sender["email"])] {
            if !c.is_empty() {
                title = c;
                break;
            }
        }
    }
    let mut subject = s(&email["subject"]);
    if subject.is_empty() {
        subject = "(无主题)".to_string();
    }
    let mut body = subject;
    let preview = s(&email["preview"]);
    if !preview.is_empty() {
        body = format!("{body}\n{preview}");
    }
    if emails.len() > 1 {
        body = format!("{body}\n另有 {} 封新邮件", emails.len() - 1);
    }
    let mut account = obj["accountId"].as_str().unwrap().to_string();
    if !sign_in.is_empty() {
        account = format!("{sign_in}~{account}");
    }
    let id = email["id"].as_str().unwrap_or("");
    let action_id = if id.is_empty() {
        String::new()
    } else {
        format!("{account}/{id}")
    };
    Some(MailNotice {
        title,
        body,
        action_id,
        account_id: account,
    })
}

#[tokio::test]
async fn test_push_session_capabilities() {
    let p = new_push_env().await;
    let r = p.e.get("/jmap/session", "alice").await;
    let sess: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(sess["capabilities"][EMAIL_PUSH_CAPABILITY], json!({}));
    let acc = &sess["accounts"]["a1"]["accountCapabilities"][EMAIL_PUSH_CAPABILITY];
    let conds: Vec<&str> = acc["filterConditions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        conds.contains(&"inMailbox")
            && conds.contains(&"from")
            && acc["maxFilterDepth"].as_u64().unwrap() >= 3
            && acc["countProperties"] == json!([]),
        "a1 emailpush {acc}"
    );
    assert!(
        sess["accounts"]["a2"]["accountCapabilities"]
            .get(EMAIL_PUSH_CAPABILITY)
            .is_none(),
        "a2 has no mail but announces emailpush"
    );
}

#[tokio::test]
async fn test_push_subscription_lifecycle() {
    let p = new_push_env().await;
    let (id, created) = p
        .create_like_czlmail("dev1", p.clock.now() + chrono::Duration::days(7))
        .await;
    assert!(
        id.starts_with('P') && created["expires"].is_string(),
        "created {created}"
    );

    // Nothing but the verification goes out before the client confirms it.
    p.e.srv.new_mail(
        "usr_alice",
        vec![new_mail(
            "e0",
            INBOX_ID,
            "Bob",
            "bob@example.net",
            "Early",
            "",
        )],
    );
    p.e.srv.changes().publish(
        "usr_alice",
        serde_json::from_value(json!({"a1": {"Email": "s1"}})).unwrap(),
    );
    let first = p.relay.next().await;
    let v = p.open_message(&first);
    assert_eq!(v["@type"], "PushVerification", "first message {v}");
    p.relay.none(Duration::from_millis(150)).await;

    // get: no url, no keys, no code until verified.
    let got = p.call("PushSubscription/get", json!({"ids": null})).await;
    let list = got["list"].as_array().unwrap();
    assert_eq!(list.len(), 1, "list {got}");
    let sub = &list[0];
    assert!(
        sub["id"] == id.as_str()
            && sub["deviceClientId"] == "dev1"
            && sub["verificationCode"].is_null()
            && sub.get("url").is_none()
            && sub["keys"].is_null(),
        "get {sub}"
    );
    assert_eq!(sub["types"], json!([]), "types");
    assert_eq!(sub["emailPush"]["a1"]["urgency"], "high", "emailPush");

    // A wrong code is refused; the pushed one verifies.
    let res = p
        .call(
            "PushSubscription/set",
            json!({"update": {&id: {"verificationCode": "nope"}}}),
        )
        .await;
    assert_eq!(
        res["notUpdated"][&id]["type"], "invalidProperties",
        "wrong code {res}"
    );
    let res = p
        .call(
            "PushSubscription/set",
            json!({"update": {&id: {"verificationCode": v["verificationCode"]}}}),
        )
        .await;
    assert!(res["updated"].get(&id).is_some(), "verify {res}");

    // New inbox mail from someone else is pushed; types [] means no StateChange.
    p.e.srv.new_mail(
        "usr_alice",
        vec![
            new_mail(
                "e1",
                INBOX_ID,
                "Bob",
                "bob@example.net",
                "Lunch?",
                "Are you free at noon",
            ),
            // From me: not pushed.
            new_mail("e2", INBOX_ID, "", "alice@example.com", "Note to self", ""),
            // Not in the inbox.
            new_mail("e3", ARCHIVE_ID, "Carol", "carol@example.net", "Filed", ""),
        ],
    );
    p.e.srv.changes().publish(
        "usr_alice",
        serde_json::from_value(json!({"a1": {"Email": "s-e3"}})).unwrap(),
    );
    let m = p.relay.next().await;
    assert_eq!(m.header("urgency"), "high");
    let plain = decrypt_like_ios(&m.body, &p.keys).unwrap();
    let notice = parse_mail_notice(&plain, "").expect("iOS cannot parse");
    assert_eq!(
        notice,
        MailNotice {
            title: "Bob".to_string(),
            body: "Lunch?\nAre you free at noon".to_string(),
            action_id: "a1/e1".to_string(),
            account_id: "a1".to_string(),
        }
    );
    let push: Value = serde_json::from_slice(&plain).unwrap();
    assert!(
        push["state"] == "s-e3" && push["emails"].as_array().unwrap().len() == 1,
        "payload {push}"
    );
    assert!(
        push["emails"][0].get("threadId").is_none(),
        "pushed a property that was not asked for"
    );
    p.relay.none(Duration::from_millis(150)).await;

    // Renewal as czlmail does it.
    let res = p
        .call(
            "PushSubscription/set",
            json!({"update": {&id: {
                "emailPush": {"a1": {"filter": {"inMailbox": INBOX_ID}, "properties": ["id", "from"]}},
                "expires": rfc3339(p.clock.now() + chrono::Duration::days(30)),
            }}}),
        )
        .await;
    let exp: DateTime<Utc> = res["updated"][&id]["expires"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        exp <= p.clock.now() + chrono::Duration::from_std(MAX_PUSH_TTL).unwrap(),
        "expires not capped: {res}"
    );

    // Destroy.
    let res = p
        .call(
            "PushSubscription/set",
            json!({"destroy": [&id, "Pmissing"]}),
        )
        .await;
    assert_eq!(res["destroyed"], json!([&id]), "destroy {res}");
    assert!(
        !res["notDestroyed"]["Pmissing"].is_null() && p.store.count() == 0,
        "destroy {res}"
    );
    p.e.srv.new_mail(
        "usr_alice",
        vec![new_mail(
            "e4",
            INBOX_ID,
            "Bob",
            "bob@example.net",
            "Again",
            "",
        )],
    );
    p.relay.none(Duration::from_millis(150)).await;
}

#[tokio::test]
async fn test_push_state_change_and_types() {
    let p = new_push_env().await;
    let res = p
        .call(
            "PushSubscription/set",
            json!({"create": {"s": {
                "deviceClientId": "web", "url": p.relay.url("r2"),
                "keys": {"p256dh": p.keys.p256dh(), "auth": p.keys.auth_b64()},
                "types": ["Mailbox"],
            }}}),
        )
        .await;
    let id = res["created"]["s"]["id"].as_str().unwrap().to_string();
    p.verify(&id).await;
    p.e.srv.changes().publish(
        "usr_alice",
        serde_json::from_value(
            json!({"a1": {"Email": "s2", "Mailbox": "m2"}, "a2": {"Email": "x"}}),
        )
        .unwrap(),
    );
    let sc = p.open_message(&p.relay.next().await);
    assert_eq!(
        sc,
        json!({"@type": "StateChange", "changed": {"a1": {"Mailbox": "m2"}}})
    );
    // Mail does not reach a subscription without emailPush.
    p.e.srv.new_mail(
        "usr_alice",
        vec![new_mail("e1", INBOX_ID, "Bob", "bob@example.net", "Hi", "")],
    );
    p.relay.none(Duration::from_millis(150)).await;
}

#[tokio::test]
async fn test_push_expiry() {
    let p = new_push_env().await;
    let res = p
        .call(
            "PushSubscription/set",
            json!({"create": {"past": {"deviceClientId": "d", "url": p.relay.url("x"),
                "expires": rfc3339(p.clock.now() - chrono::Duration::minutes(1))}}}),
        )
        .await;
    assert_eq!(
        res["notCreated"]["past"]["type"], "invalidProperties",
        "past expiry {res}"
    );

    let (id, created) = p
        .create_like_czlmail("dev1", p.clock.now() + chrono::Duration::days(60))
        .await;
    let exp: DateTime<Utc> = created["expires"].as_str().unwrap().parse().unwrap();
    let d = (exp - p.clock.now()).to_std().unwrap();
    assert!(
        d <= MAX_PUSH_TTL && d >= MAX_PUSH_TTL - Duration::from_secs(60),
        "expires {d:?} from now"
    );
    p.verify(&id).await;

    p.clock.advance(MAX_PUSH_TTL + Duration::from_secs(1));
    let list = p.call("PushSubscription/get", json!({})).await;
    assert_eq!(list["list"], json!([]), "expired subscription listed");
    p.e.srv.new_mail(
        "usr_alice",
        vec![new_mail(
            "e1",
            INBOX_ID,
            "Bob",
            "bob@example.net",
            "Late",
            "",
        )],
    );
    p.relay.none(Duration::from_millis(150)).await;
    let res = p
        .call(
            "PushSubscription/set",
            json!({"update": {&id: {"expires": null}}}),
        )
        .await;
    assert_eq!(
        res["notUpdated"][&id]["type"], "notFound",
        "renewed an expired subscription: {res}"
    );
}

#[tokio::test]
async fn test_push_gone_and_retry() {
    let p = new_push_env().await;
    // The relay fails twice before accepting the verification.
    p.relay.answer(&[503, 429]);
    let (id, _) = p
        .create_like_czlmail("dev1", p.clock.now() + chrono::Duration::days(1))
        .await;
    p.relay.next().await;
    p.relay.next().await;
    p.verify(&id).await;

    // 410: the device is gone (app removed); the subscription is deleted.
    p.relay.answer(&[410]);
    p.e.srv.new_mail(
        "usr_alice",
        vec![new_mail("e1", INBOX_ID, "Bob", "bob@example.net", "Hi", "")],
    );
    p.relay.next().await;
    wait_for(|| p.store.count() == 0).await;

    // 413 drops the message without retrying and keeps the subscription.
    let (id, _) = p
        .create_like_czlmail("dev2", p.clock.now() + chrono::Duration::days(1))
        .await;
    p.verify(&id).await;
    p.relay.answer(&[413]);
    p.e.srv.new_mail(
        "usr_alice",
        vec![new_mail("e2", INBOX_ID, "Bob", "bob@example.net", "Hi", "")],
    );
    p.relay.next().await;
    p.relay.none(Duration::from_millis(100)).await;
    assert_eq!(p.store.count(), 1, "413 deleted the subscription");
}

#[tokio::test]
async fn test_push_drop_by_credential() {
    let p = new_push_env().await;
    let (id, _) = p
        .create_like_czlmail("dev1", p.clock.now() + chrono::Duration::days(1))
        .await;
    p.relay.next().await;
    let mut sub = p.store.list_push("usr_alice").await.unwrap().remove(0);
    sub.credential_id = "ap1".to_string();
    p.store.update_push(&sub).await.unwrap();
    p.e.srv
        .drop_push_subscriptions("usr_alice", "ap2")
        .await
        .unwrap();
    assert_eq!(
        p.store.count(),
        1,
        "another credential's revocation dropped {id}"
    );
    p.e.srv
        .drop_push_subscriptions("usr_alice", "ap1")
        .await
        .unwrap();
    assert_eq!(p.store.count(), 0, "revocation kept the subscription");
}

fn deep_filter(depth: usize) -> Value {
    let mut f = json!({"inMailbox": INBOX_ID});
    for _ in 0..depth - 1 {
        f = json!({"operator": "AND", "conditions": [f]});
    }
    f
}

#[tokio::test]
async fn test_push_set_validation() {
    let p = new_push_env().await;
    let keys = json!({"p256dh": p.keys.p256dh(), "auth": p.keys.auth_b64()});
    let base = |extra: Value| {
        let mut o = json!({"deviceClientId": "d", "url": p.relay.url("x"), "keys": keys});
        for (k, v) in extra.as_object().unwrap() {
            if v.is_null() {
                o.as_object_mut().unwrap().remove(k);
            } else {
                o[k] = v.clone();
            }
        }
        o
    };
    let cases: Vec<(&str, Value, Vec<&str>)> = vec![
        (
            "http",
            base(json!({"url": "http://relay.example/p/1"})),
            vec!["url"],
        ),
        (
            "creds",
            base(json!({"url": "https://u:p@relay.example/p/1"})),
            vec!["url"],
        ),
        (
            "badKey",
            base(json!({"keys": {"p256dh": "AAAA", "auth": p.keys.auth_b64()}})),
            vec!["keys"],
        ),
        (
            "shortAuth",
            base(json!({"keys": {"p256dh": p.keys.p256dh(), "auth": "AAAA"}})),
            vec!["keys"],
        ),
        (
            "code",
            base(json!({"verificationCode": "x"})),
            vec!["verificationCode"],
        ),
        (
            "noURL",
            base(json!({"url": null})),
            vec!["deviceClientId", "url"],
        ),
        ("unknown", base(json!({"color": "red"})), vec!["color"]),
        (
            "emailCount",
            base(json!({"emailCount": {}})),
            vec!["emailCount"],
        ),
        (
            "pushNoKeys",
            {
                let mut o = base(json!({"emailPush": {"a1": {}}}));
                o["keys"] = Value::Null;
                o
            },
            vec!["emailPush", "keys"],
        ),
        (
            "pushAccount",
            base(json!({"emailPush": {"a2": {}}})),
            vec!["emailPush", "emailPush/a2"],
        ),
        (
            "pushFilter",
            base(json!({"emailPush": {"a1": {"filter": {"text": "x"}}}})),
            vec!["emailPush", "emailPush/a1/filter"],
        ),
        (
            "pushDepth",
            base(json!({"emailPush": {"a1": {"filter": deep_filter(5)}}})),
            vec!["emailPush", "emailPush/a1/filter"],
        ),
        (
            "pushBodies",
            base(json!({"emailPush": {"a1": {"properties": ["id", "bodyValues"]}}})),
            vec!["emailPush", "emailPush/a1/properties"],
        ),
        (
            "pushUrgency",
            base(json!({"emailPush": {"a1": {"urgency": "now"}}})),
            vec!["emailPush", "emailPush/a1/urgency"],
        ),
        ("pushTypeless", base(json!({"types": [""]})), vec!["types"]),
    ];
    let mut create = serde_json::Map::new();
    for (name, obj, _) in &cases {
        create.insert(name.to_string(), obj.clone());
    }
    let res = p
        .call("PushSubscription/set", json!({"create": create}))
        .await;
    assert!(res["created"].is_null(), "created {}", res["created"]);
    for (name, _, props) in &cases {
        let se = &res["notCreated"][name];
        let got: Vec<&str> = se["properties"]
            .as_array()
            .map(|a| a.iter().map(|p| p.as_str().unwrap()).collect())
            .unwrap_or_default();
        assert!(
            se["type"] == "invalidProperties" && got == *props,
            "{name}: {se}, want properties {props:?}"
        );
    }
    assert_eq!(p.store.count(), 0, "an invalid subscription was stored");

    // emailPush is unknown without the capability in using.
    let body = json!({"create": {"s": base(json!({"emailPush": {"a1": {}}}))}});
    let r = p
        .e
        .post(format!(
            r#"{{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["PushSubscription/set",{body},"c0"]]}}"#
        ))
        .await;
    assert!(
        !responses(&r.body)[0].args["notCreated"].is_null(),
        "emailPush accepted without the capability: {}",
        r.text()
    );

    // Immutable properties.
    let (id, _) = p
        .create_like_czlmail("dev1", p.clock.now() + chrono::Duration::hours(1))
        .await;
    let res = p
        .call(
            "PushSubscription/set",
            json!({"update": {&id: {"url": p.relay.url("y")}}}),
        )
        .await;
    assert_eq!(
        res["notUpdated"][&id]["type"], "invalidProperties",
        "url changed: {res}"
    );
}

#[tokio::test]
async fn test_push_quota() {
    let p = new_push_env().await;
    let mut create = serde_json::Map::new();
    for i in 0..MAX_PUSH_SUBSCRIPTIONS + 2 {
        create.insert(
            format!("s{i:02}"),
            json!({"deviceClientId": "d", "url": p.relay.url("x")}),
        );
    }
    let res = p
        .call("PushSubscription/set", json!({"create": create}))
        .await;
    assert_eq!(
        res["created"].as_object().unwrap().len(),
        MAX_PUSH_SUBSCRIPTIONS,
        "created"
    );
    for se in res["notCreated"].as_object().unwrap().values() {
        assert_eq!(se["type"], "overQuota", "notCreated {se}");
    }
    // Subscriptions without keys get an unencrypted verification.
    let m = p.relay.next().await;
    assert!(
        m.header("content-encoding").is_empty()
            && String::from_utf8_lossy(&m.body).contains(r#""PushVerification""#),
        "plain verification {:?} {}",
        m.headers,
        String::from_utf8_lossy(&m.body)
    );
}

#[tokio::test]
async fn test_push_url_guard() {
    for u in [
        "https://127.0.0.1/p",
        "https://[::1]/p",
        "https://10.1.2.3/p",
        "https://192.168.1.1/p",
        "https://169.254.169.254/latest",
        "https://100.64.0.1/p",
        "https://[fd00::1]/p",
        "https://[2002:7f00:1::1]/p",
        "https://[::ffff:127.0.0.1]/p",
        "https://localhost/p",
        "https://a.localhost/p",
        "http://connect.czl.net/api/push/p/1",
        "https:///p",
        "ftp://connect.czl.net/x",
    ] {
        assert!(check_push_url(u, false).is_err(), "{u} accepted");
    }
    for u in [
        "https://connect.czl.net/api/push/p/abc",
        "https://8.8.8.8/p",
        "https://[2606:4700::1111]/p",
    ] {
        assert!(
            check_push_url(u, false).is_ok(),
            "{u}: {:?}",
            check_push_url(u, false)
        );
    }
    assert!(
        check_push_url("https://127.0.0.1/p", true).is_ok(),
        "private address refused although allowed"
    );

    // The connect-time check catches names that resolve to private addresses.
    let r = Relay::new().await;
    let host = format!("https://localhost:{}", r.addr.port());
    let client = new_push_client(std::slice::from_ref(&r.cert), Arc::new(|| false)).unwrap();
    let err = client
        .post(format!("{host}/api/push/p/1"))
        .body("x")
        .send()
        .await
        .expect_err("dial to loopback");
    assert!(
        error_chain(&err).contains(ERR_PRIVATE_ADDRESS),
        "dial to loopback: {}",
        error_chain(&err)
    );
    assert!(
        r.reqs.lock().await.try_recv().is_err(),
        "the request reached a loopback server"
    );
}
