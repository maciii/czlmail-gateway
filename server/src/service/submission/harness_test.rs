//! A gateway user with one fake mailbox: a JMAP server with the submission
//! methods, gateway.sqlite with the upstream row, and an upstream whose index
//! is real and whose server (folders, SMTP, Sent filing) is simulated.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use chrono::Utc;
use http_body_util::BodyExt;
use serde_json::{Map, Value, json};
use sqlx::SqlitePool;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

use super::{Manager, Options, SUBMISSION_CAPABILITY, Service};
use crate::database;
use crate::pkg::jmapserver::{
    self, AccountSource, AuthError, Authenticated, Authenticator, BoxError, BoxFuture,
    CODE_UPSTREAM_AUTH_REQUIRED, Server, UPSTREAM_AUTH_REQUIRED, UpstreamError, UserSession,
};
use crate::service::mailindex::{self, IndexEmail, IndexMailbox, Keywords, States, Store};
use crate::service::upstream::{
    self, Capabilities, DeliveryResult, ErrorKind, FileSentRequest, FileSentResult, Hint,
    IdentitySource, LearnedFn, Outgoing, RecipientResult, SENT_COPY_GATEWAY, SENT_COPY_SERVER,
    SENT_COPY_WAIT, STAGE_CONNECT, STAGE_DATA, STAGE_MAIL, STAGE_RCPT, SearchQuery, SendError,
    Sender, SentCopyTester, SentFiler, SyncOutcome, SyncRequest, Upstream,
};

pub(super) const CORE_URI: &str = "urn:ietf:params:jmap:core";
pub(super) const MAIL_URI: &str = "urn:ietf:params:jmap:mail";

/// Answers an SMTP command (verb, argument) with a reply line, or None for
/// the normal answer.
pub(super) type ReplyFn = Box<dyn Fn(&str, &str) -> Option<String> + Send + Sync>;

/// A Sent copy the server saved after the gateway filed its own.
struct LateCopy {
    draft_id: String,
    message_id: String,
    learned: Option<LearnedFn>,
}

/// The simulated mailbox server.
pub(super) struct FakeUpstream {
    idx: Arc<Store>,
    next_uid: AtomicU32,
    raws: Mutex<HashMap<String, Vec<u8>>>,
    /// SMTP replies other than 250.
    pub reply: Mutex<Option<ReplyFn>>,
    /// MAIL commands seen.
    pub mails: AtomicUsize,
    /// Accepted deliveries.
    pub sent: Mutex<Vec<Outgoing>>,
    /// Re-saves every draft under a new UID when DATA is sent (Exchange).
    pub resave_on_data: AtomicBool,
    /// Makes the next file_sent fail.
    pub file_error: Mutex<Option<upstream::Error>>,
    late: Mutex<Option<LateCopy>>,
    /// Announcements made by prepare_sent and still standing.
    pub prepared: Arc<Mutex<Vec<String>>>,
    /// Listed send-as identities; None: the upstream does not list them.
    pub provider_identities: Mutex<Option<Vec<upstream::Identity>>>,
    /// What test_sent_copy reports.
    pub test_saves: AtomicBool,
}

fn unsupported(op: &str) -> upstream::Error {
    upstream::Error::new(ErrorKind::Rejected, op, "not supported by the fake")
}

fn index_err(e: mailindex::Error) -> upstream::Error {
    upstream::Error::new(ErrorKind::Unreachable, "index", e)
}

/// The value of a header field (first occurrence, unfolded lines only).
fn header_value(raw: &[u8], name: &str) -> String {
    let text = String::from_utf8_lossy(raw);
    let head = text.split("\r\n\r\n").next().unwrap_or_default();
    let prefix = format!("{}:", name.to_ascii_lowercase());
    for line in head.split("\r\n") {
        if line.to_ascii_lowercase().starts_with(&prefix) {
            return line[prefix.len()..].trim().to_owned();
        }
    }
    String::new()
}

impl FakeUpstream {
    async fn new(idx: Arc<Store>) -> Arc<Self> {
        idx.write(async |tx| {
            for (name, role) in [("INBOX", "inbox"), ("Drafts", "drafts"), ("Sent", "sent")] {
                let mut m = IndexMailbox {
                    name: name.into(),
                    role: role.into(),
                    attrs: "[]".into(),
                    ..Default::default()
                };
                tx.create_mailbox(&mut m).await?;
            }
            tx.set_ready();
            Ok::<(), mailindex::Error>(())
        })
        .await
        .unwrap();
        Arc::new(Self {
            idx,
            next_uid: AtomicU32::new(1),
            raws: Mutex::default(),
            reply: Mutex::default(),
            mails: AtomicUsize::new(0),
            sent: Mutex::default(),
            resave_on_data: AtomicBool::new(false),
            file_error: Mutex::default(),
            late: Mutex::default(),
            prepared: Arc::default(),
            provider_identities: Mutex::default(),
            test_saves: AtomicBool::new(false),
        })
    }

    pub(super) async fn mailbox_id(&self, role: &str) -> String {
        sqlx::query_scalar("SELECT id FROM mailboxes WHERE role = ?")
            .bind(role)
            .fetch_one(self.idx.db())
            .await
            .unwrap()
    }

    /// Stores a message in a folder as the server would and indexes it.
    pub(super) async fn store(&self, role: &str, raw: &[u8], keywords: &[&str]) -> String {
        let mbox = self.mailbox_id(role).await;
        let uid = self.next_uid.fetch_add(1, Ordering::SeqCst);
        let mut kw = Keywords::default();
        for k in keywords {
            kw.set(*k);
        }
        let mut e = IndexEmail {
            message_id: header_value(raw, "Message-ID")
                .trim_matches(['<', '>'])
                .to_owned(),
            subject: header_value(raw, "Subject"),
            keywords: kw.json(),
            seen: kw.has("$seen"),
            draft: kw.has("$draft"),
            received_at: Utc::now(),
            size: i64::try_from(raw.len()).unwrap(),
            ..Default::default()
        };
        self.idx
            .write(async |tx| tx.create_email(&mut e, &[], &mbox, uid, 0).await)
            .await
            .unwrap();
        self.raws.lock().unwrap().insert(e.id.clone(), raw.to_vec());
        e.id
    }

    async fn locate(&self, email_id: &str) -> Option<(String, u32)> {
        sqlx::query_as("SELECT mailbox_id, uid FROM memberships WHERE email_id = ? LIMIT 1")
            .bind(email_id)
            .fetch_optional(self.idx.db())
            .await
            .unwrap()
    }

    /// Moves an email to another folder under a new UID, keeping its id.
    async fn move_one(&self, email_id: &str, to: &str) -> Result<States, upstream::Error> {
        let Some((from, uid)) = self.locate(email_id).await else {
            return Err(upstream::Error::not_found("move"));
        };
        let new_uid = self.next_uid.fetch_add(1, Ordering::SeqCst);
        self.idx
            .write(async |tx| tx.rebind(email_id, &from, uid, to, new_uid).await)
            .await
            .map(Option::unwrap_or_default)
            .map_err(index_err)
    }

    async fn change_keywords(
        &self,
        email_id: &str,
        add: &[String],
        remove: &[String],
    ) -> Result<States, upstream::Error> {
        let Some((mbox, uid)) = self.locate(email_id).await else {
            return Err(upstream::Error::not_found("store"));
        };
        let current: String = sqlx::query_scalar("SELECT keywords FROM emails WHERE id = ?")
            .bind(email_id)
            .fetch_one(self.idx.db())
            .await
            .unwrap();
        let mut kw = mailindex::parse_keywords(&current);
        for k in add {
            kw.set(k.clone());
        }
        for k in remove {
            kw.0.remove(k);
        }
        self.idx
            .write(async |tx| tx.set_keywords(&mbox, uid, &kw, 0).await)
            .await
            .map(Option::unwrap_or_default)
            .map_err(index_err)
    }

    /// The draft's own copy goes to Sent.
    async fn file_own(&self, req: &FileSentRequest) -> Result<(), upstream::Error> {
        if let Some(own) = &req.own_copy {
            self.raws
                .lock()
                .unwrap()
                .insert(req.draft_id.clone(), own.clone());
        }
        self.move_one(&req.draft_id, &req.sent_mailbox_id).await?;
        self.change_keywords(&req.draft_id, &req.add_keywords, &req.remove_keywords)
            .await?;
        Ok(())
    }

    /// The server's Sent copy of message_id, other than the draft.
    async fn server_copy(&self, draft_id: &str, message_id: &str) -> Option<String> {
        let sent = self.mailbox_id("sent").await;
        sqlx::query_scalar(
            "SELECT e.id FROM emails e JOIN memberships m ON m.email_id = e.id \
             WHERE m.mailbox_id = ? AND e.message_id = ? AND e.id <> ? LIMIT 1",
        )
        .bind(sent)
        .bind(message_id)
        .bind(draft_id)
        .fetch_optional(self.idx.db())
        .await
        .unwrap()
    }

    /// The server's copy takes over the draft's id; the draft is gone.
    async fn take_over(&self, copy_id: &str, draft_id: &str) -> Result<(), upstream::Error> {
        let (sent, copy_uid) = self.locate(copy_id).await.unwrap();
        let (from, uid) = self.locate(draft_id).await.unwrap();
        self.idx
            .write(async |tx| {
                tx.destroy_email(copy_id).await?;
                tx.rebind(draft_id, &from, uid, &sent, copy_uid).await
            })
            .await
            .map_err(index_err)?;
        let mut raws = self.raws.lock().unwrap();
        if let Some(raw) = raws.remove(copy_id) {
            raws.insert(draft_id.to_owned(), raw);
        }
        Ok(())
    }

    /// Lets a late server copy (stored with [`FakeUpstream::store`]) replace
    /// the gateway's, as the upstream does when a sync round sees it.
    pub(super) async fn late_copy(&self) {
        let late = self.late.lock().unwrap().take().unwrap();
        let copy = self
            .server_copy(&late.draft_id, &late.message_id)
            .await
            .unwrap();
        self.take_over(&copy, &late.draft_id).await.unwrap();
        if let Some(f) = late.learned {
            f(true);
        }
    }

    /// Email ids in a folder.
    pub(super) async fn uids(&self, role: &str) -> Vec<String> {
        let mbox = self.mailbox_id(role).await;
        sqlx::query_scalar("SELECT email_id FROM memberships WHERE mailbox_id = ? ORDER BY uid")
            .bind(mbox)
            .fetch_all(self.idx.db())
            .await
            .unwrap()
    }

    /// Email id → mailbox roles for a Message-ID.
    pub(super) async fn emails_by_message_id(&self, msg_id: &str) -> HashMap<String, Vec<String>> {
        let rows: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT e.id, mb.role FROM emails e LEFT JOIN memberships ms ON ms.email_id = e.id \
             LEFT JOIN mailboxes mb ON mb.id = ms.mailbox_id \
             WHERE e.message_id = ? AND e.orphaned_from = ''",
        )
        .bind(msg_id)
        .fetch_all(self.idx.db())
        .await
        .unwrap();
        let mut out: HashMap<String, Vec<String>> = HashMap::new();
        for (id, role) in rows {
            out.entry(id).or_default().push(role.unwrap_or_default());
        }
        out
    }

    pub(super) async fn keywords(&self, email_id: &str) -> HashMap<String, bool> {
        let kw: String = sqlx::query_scalar("SELECT keywords FROM emails WHERE id = ?")
            .bind(email_id)
            .fetch_one(self.idx.db())
            .await
            .unwrap();
        mailindex::parse_keywords(&kw).0
    }

    pub(super) fn raw(&self, email_id: &str) -> Vec<u8> {
        self.raws.lock().unwrap().get(email_id).cloned().unwrap()
    }

    fn smtp(&self, verb: &str, arg: &str) -> Option<(u16, String)> {
        let reply = self.reply.lock().unwrap();
        let line = reply.as_ref()?(verb, arg)?;
        let code = line.get(..3)?.parse().ok()?;
        Some((code, line))
    }

    /// Exchange stores a draft again under a new UID when another client
    /// touches it; the sync binds the new UID to the same email.
    async fn resave_drafts(&self) {
        let drafts = self.mailbox_id("drafts").await;
        for id in self.uids("drafts").await {
            self.move_one(&id, &drafts).await.unwrap();
        }
    }
}

fn refused(stage: &'static str, code: u16, reply: String) -> SendError {
    SendError {
        stage,
        code,
        reply,
        ..SendError::default()
    }
}

#[async_trait]
impl Sender for FakeUpstream {
    async fn send(&self, msg: &Outgoing) -> Result<DeliveryResult, SendError> {
        if let Some((code, r)) = self.smtp("AUTH", "") {
            return Err(refused(STAGE_CONNECT, code, r));
        }
        self.mails.fetch_add(1, Ordering::SeqCst);
        if let Some((code, r)) = self.smtp("MAIL", &msg.mail_from) {
            return Err(refused(STAGE_MAIL, code, r));
        }
        let mut res = DeliveryResult::default();
        let mut rejected = HashMap::new();
        for rcpt in &msg.rcpt_to {
            match self.smtp("RCPT", rcpt) {
                Some((code, r)) if code >= 500 => {
                    let rr = RecipientResult {
                        accepted: false,
                        code,
                        reply: r,
                    };
                    rejected.insert(rcpt.clone(), rr);
                }
                Some((code, r)) => return Err(refused(STAGE_RCPT, code, r)),
                None => {
                    let rr = RecipientResult {
                        accepted: true,
                        code: 250,
                        reply: "250 OK".into(),
                    };
                    res.recipients.insert(rcpt.clone(), rr);
                }
            }
        }
        if let Some(r) = rejected.values().next() {
            let mut e = refused(STAGE_RCPT, r.code, r.reply.clone());
            e.rejected = rejected;
            return Err(e);
        }
        if self.resave_on_data.load(Ordering::SeqCst) {
            self.resave_drafts().await;
        }
        if let Some((code, r)) = self.smtp("DATA", "") {
            return Err(refused(STAGE_DATA, code, r));
        }
        self.sent.lock().unwrap().push(msg.clone());
        res.reply = "250 2.0.0 queued".into();
        Ok(res)
    }
}

#[async_trait]
impl SentFiler for FakeUpstream {
    fn prepare_sent(&self, draft_id: &str, _: &str, _: &str) -> Box<dyn FnOnce() + Send> {
        self.prepared.lock().unwrap().push(draft_id.to_owned());
        let (prepared, id) = (Arc::clone(&self.prepared), draft_id.to_owned());
        Box::new(move || prepared.lock().unwrap().retain(|x| *x != id))
    }

    async fn file_sent(&self, req: FileSentRequest) -> Result<FileSentResult, upstream::Error> {
        self.prepared.lock().unwrap().retain(|x| *x != req.draft_id);
        if let Some(e) = self.file_error.lock().unwrap().take() {
            return Err(e);
        }
        if req.mode == SENT_COPY_GATEWAY {
            self.file_own(&req).await?;
            return Ok(FileSentResult::default());
        }
        let deadline = tokio::time::Instant::now() + req.wait.unwrap_or(SENT_COPY_WAIT);
        loop {
            if let Some(copy) = self.server_copy(&req.draft_id, &req.message_id).await {
                self.take_over(&copy, &req.draft_id).await?;
                self.change_keywords(&req.draft_id, &req.add_keywords, &req.remove_keywords)
                    .await?;
                if req.mode != SENT_COPY_SERVER
                    && let Some(f) = &req.learned
                {
                    f(true);
                }
                return Ok(FileSentResult {
                    server_copy: true,
                    states: States::new(),
                });
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.file_own(&req).await?;
        if req.mode != SENT_COPY_SERVER
            && let Some(f) = &req.learned
        {
            f(false);
        }
        *self.late.lock().unwrap() = Some(LateCopy {
            draft_id: req.draft_id.clone(),
            message_id: req.message_id.clone(),
            learned: req.learned.clone(),
        });
        Ok(FileSentResult::default())
    }
}

#[async_trait]
impl SentCopyTester for FakeUpstream {
    async fn test_sent_copy(&self, wait: Duration) -> Result<bool, upstream::Error> {
        tokio::time::sleep(wait.min(Duration::from_millis(20))).await;
        Ok(self.test_saves.load(Ordering::SeqCst))
    }
}

#[async_trait]
impl IdentitySource for FakeUpstream {
    async fn identities(&self) -> Result<Vec<upstream::Identity>, upstream::Error> {
        Ok(self
            .provider_identities
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_default())
    }
}

#[async_trait]
impl Upstream for FakeUpstream {
    async fn probe(&self) -> Result<Capabilities, upstream::Error> {
        Ok(Capabilities::default())
    }

    async fn sync(&self, _: SyncRequest) -> SyncOutcome {
        (States::new(), Ok(()))
    }

    async fn watch(
        &self,
        stop: &CancellationToken,
        _: &(dyn Fn(Hint) + Send + Sync),
    ) -> Result<(), upstream::Error> {
        stop.cancelled().await;
        Ok(())
    }

    fn index(&self) -> &Arc<Store> {
        &self.idx
    }

    async fn fetch_raw(
        &self,
        email_id: &str,
        w: &mut (dyn AsyncWrite + Unpin + Send),
    ) -> Result<(), upstream::Error> {
        let raw = self.raws.lock().unwrap().get(email_id).cloned();
        let raw = raw.ok_or_else(|| upstream::Error::not_found("fetch"))?;
        w.write_all(&raw)
            .await
            .map_err(|e| upstream::Error::new(ErrorKind::Unreachable, "fetch", e))
    }

    async fn fetch_section(
        &self,
        _: &str,
        _: &str,
        _: &mut (dyn AsyncWrite + Unpin + Send),
    ) -> Result<(), upstream::Error> {
        Err(unsupported("fetch section"))
    }

    async fn search(&self, _: &str, _: &SearchQuery) -> Result<Vec<String>, upstream::Error> {
        Err(unsupported("search"))
    }

    async fn set_keywords(
        &self,
        email_ids: &[String],
        add: &[String],
        remove: &[String],
    ) -> Result<States, upstream::Error> {
        let mut states = States::new();
        for id in email_ids {
            states.extend(self.change_keywords(id, add, remove).await?);
        }
        Ok(states)
    }

    async fn move_emails(&self, email_ids: &[String], to: &str) -> Result<States, upstream::Error> {
        let mut states = States::new();
        for id in email_ids {
            states.extend(self.move_one(id, to).await?);
        }
        Ok(states)
    }

    async fn copy_emails(
        &self,
        _: &[String],
        _: &str,
    ) -> Result<(Vec<String>, States), upstream::Error> {
        Err(unsupported("copy"))
    }

    async fn append(
        &self,
        _: &str,
        _: &[u8],
        _: &[String],
        _: Option<chrono::DateTime<Utc>>,
    ) -> Result<(String, States), upstream::Error> {
        Err(unsupported("append"))
    }

    async fn destroy(&self, email_ids: &[String]) -> Result<States, upstream::Error> {
        let mut states = States::new();
        for id in email_ids {
            let st = self
                .idx
                .write(async |tx| tx.destroy_email(id).await)
                .await
                .map_err(index_err)?;
            states.extend(st.unwrap_or_default());
        }
        Ok(states)
    }

    async fn create_mailbox(&self, _: &str, _: &str) -> Result<(String, States), upstream::Error> {
        Err(unsupported("create mailbox"))
    }

    async fn rename_mailbox(&self, _: &str, _: &str, _: &str) -> Result<States, upstream::Error> {
        Err(unsupported("rename mailbox"))
    }

    async fn delete_mailbox(&self, _: &str) -> Result<States, upstream::Error> {
        Err(unsupported("delete mailbox"))
    }

    fn close(&self) {}

    fn as_identity_source(&self) -> Option<&dyn IdentitySource> {
        let listed = self.provider_identities.lock().unwrap().is_some();
        listed.then_some(self as &dyn IdentitySource)
    }

    fn as_sender(&self) -> Option<&dyn Sender> {
        Some(self)
    }

    fn as_sent_filer(&self) -> Option<&dyn SentFiler> {
        Some(self)
    }

    fn as_sent_copy_tester(&self) -> Option<&dyn SentCopyTester> {
        Some(self)
    }
}

/// The upstream manager with one running upstream.
pub(super) struct FakeManager {
    pub up: Arc<FakeUpstream>,
    pub status: Mutex<Option<UpstreamError>>,
    pub published: Mutex<Vec<(String, States)>>,
}

#[async_trait]
impl Manager for FakeManager {
    fn lookup(&self, _: &str) -> (Option<Arc<dyn Upstream>>, Option<UpstreamError>) {
        let up: Arc<dyn Upstream> = self.up.clone();
        (Some(up), self.status.lock().unwrap().clone())
    }

    async fn publish(&self, account_id: &str, states: States) {
        self.published
            .lock()
            .unwrap()
            .push((account_id.to_owned(), states));
    }

    fn fail(&self, _: &str, err: upstream::Error) {
        if err.is_kind(ErrorKind::Auth) {
            *self.status.lock().unwrap() = Some(UpstreamError {
                status: UPSTREAM_AUTH_REQUIRED.into(),
                code: CODE_UPSTREAM_AUTH_REQUIRED,
            });
        }
    }
}

/// Every request is the test user's.
struct AnyAuth;

impl Authenticator for AnyAuth {
    fn authenticate<'a>(
        &'a self,
        _: &'a http::request::Parts,
    ) -> BoxFuture<'a, Result<Authenticated, AuthError>> {
        Box::pin(async {
            Ok(Authenticated {
                user_id: "usr_test".into(),
                credential_id: String::new(),
            })
        })
    }
}

struct OneAccount(String);

impl AccountSource for OneAccount {
    fn user_session<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<UserSession, BoxError>> {
        Box::pin(async move {
            let caps = [MAIL_URI, SUBMISSION_CAPABILITY]
                .into_iter()
                .map(|c| {
                    let v = serde_json::value::to_raw_value(&json!({})).unwrap();
                    (c.to_owned(), v)
                })
                .collect();
            let account = jmapserver::Account {
                name: "user@example.com".into(),
                is_personal: true,
                is_read_only: false,
                account_capabilities: caps,
            };
            Ok(UserSession {
                username: "user@example.com".into(),
                accounts: [(self.0.clone(), account)].into(),
                primary_accounts: Default::default(),
                state: String::new(),
            })
        })
    }
}

#[derive(Default)]
pub(super) struct HarnessOptions {
    pub sent_copy: Option<&'static str>,
    pub wait: Option<Duration>,
}

pub(super) struct Harness {
    pub svc: Arc<Service>,
    pub srv: Arc<Server>,
    router: Router,
    pub db: SqlitePool,
    pub fake: Arc<FakeUpstream>,
    pub mgr: Arc<FakeManager>,
    pub acct: String,
    /// The upstream's address.
    pub email: String,
    _dir: tempfile::TempDir,
}

pub(super) async fn new_harness(o: HarnessOptions) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let db = database::open(dir.path()).await.unwrap();
    let acct = "a0test".to_owned();
    let email = "user@example.com".to_owned();
    sqlx::query(
        "INSERT INTO upstreams (public_id, user_id, kind, name, email, sent_copy) \
         VALUES (?, 1, 'imap', ?, ?, ?)",
    )
    .bind(&acct)
    .bind(&email)
    .bind(&email)
    .bind(o.sent_copy.unwrap_or("auto"))
    .execute(&db)
    .await
    .unwrap();
    let idx = Arc::new(Store::open(dir.path(), &acct).await.unwrap());
    let fake = FakeUpstream::new(idx).await;
    let mgr = Arc::new(FakeManager {
        up: Arc::clone(&fake),
        status: Mutex::default(),
        published: Mutex::default(),
    });
    let svc = Service::new(
        db.clone(),
        Arc::clone(&mgr) as Arc<dyn Manager>,
        Options {
            sent_copy_wait: Some(o.wait.unwrap_or(Duration::from_secs(2))),
            retry_delays: Some(vec![Duration::from_millis(20), Duration::from_millis(20)]),
        },
    );
    let srv = Server::new(jmapserver::Options {
        base_url: "http://gw.example.com".into(),
        data_dir: dir.path().to_path_buf(),
        auth: Arc::new(AnyAuth),
        accounts: Arc::new(OneAccount(acct.clone())),
        trace_id: None,
        push_debounce: Duration::ZERO,
    })
    .unwrap();
    for cap in [MAIL_URI, SUBMISSION_CAPABILITY] {
        srv.register_capability(cap, &json!({})).unwrap();
    }
    svc.register(&srv);
    let router = srv.router();
    Harness {
        svc,
        srv,
        router,
        db,
        fake,
        mgr,
        acct,
        email,
        _dir: dir,
    }
}

/// Returns the arguments of a response, failing on another response.
pub(super) fn args<'a>(r: &'a Value, name: &str) -> &'a Map<String, Value> {
    assert_eq!(r[0], name, "response {r}");
    r[1].as_object().unwrap()
}

impl Harness {
    /// Runs one JMAP request of raw invocations and returns the responses.
    pub(super) async fn api(&self, calls: Value) -> Vec<Value> {
        let body = json!({
            "using": [CORE_URI, MAIL_URI, SUBMISSION_CAPABILITY], "methodCalls": calls,
        });
        let req = http::Request::post("/jmap/api")
            .header("content-type", "application/json")
            .header("authorization", "Basic dXNlckBleGFtcGxlLmNvbTp4")
            .body(Body::from(body.to_string()))
            .unwrap();
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(status, 200, "jmap api: {}", String::from_utf8_lossy(&bytes));
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        v["methodResponses"].as_array().unwrap().clone()
    }

    pub(super) async fn identity_id(&self) -> String {
        let r = self
            .api(json!([["Identity/get", {"accountId": self.acct}, "0"]]))
            .await;
        let list = args(&r[0], "Identity/get")["list"].as_array().unwrap();
        for m in list {
            if m["email"]
                .as_str()
                .unwrap()
                .eq_ignore_ascii_case(&self.email)
            {
                return m["id"].as_str().unwrap().to_owned();
            }
        }
        panic!("no identity for {} in {list:?}", self.email);
    }

    /// Builds a message from the upstream's address.
    pub(super) fn draft(&self, msg_id: &str, to: &str, cc: &str, bcc: &str) -> Vec<u8> {
        let mut b = Vec::new();
        write!(b, "From: Sender <{}>\r\nTo: <{to}>\r\n", self.email).unwrap();
        if !cc.is_empty() {
            write!(b, "Cc: <{cc}>\r\n").unwrap();
        }
        if !bcc.is_empty() {
            // Folded on purpose: the continuation line must go too.
            write!(b, "Bcc: Hidden\r\n <{bcc}>\r\n").unwrap();
        }
        write!(
            b,
            "Subject: test {msg_id}\r\nDate: {}\r\nMessage-ID: <{msg_id}>\r\nMIME-Version: 1.0\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n",
            Utc::now().format("%a, %d %b %Y %H:%M:%S %z")
        )
        .unwrap();
        b
    }

    /// Stores raw in Drafts as the server would.
    pub(super) async fn append_draft(&self, raw: &[u8]) -> String {
        self.fake.store("drafts", raw, &["$draft", "$seen"]).await
    }

    /// Sends email_id with the czlmail patch (Drafts → Sent, $draft off) and
    /// returns created, notCreated and the implicit Email/set.
    pub(super) async fn submit(
        &self,
        email_id: &str,
        envelope: Option<Value>,
    ) -> (Map<String, Value>, Map<String, Value>, Option<Value>) {
        let mut sub = json!({"identityId": self.identity_id().await, "emailId": email_id});
        if let Some(env) = envelope {
            sub["envelope"] = env;
        }
        let drafts = self.fake.mailbox_id("drafts").await;
        let sent = self.fake.mailbox_id("sent").await;
        let r = self
            .api(json!([["EmailSubmission/set", {
                "accountId": self.acct,
                "create": {"sub": sub},
                "onSuccessUpdateEmail": {"#sub": {
                    "keywords/$draft": null, format!("mailboxIds/{drafts}"): null,
                    format!("mailboxIds/{sent}"): true,
                }},
            }, "0"]]))
            .await;
        let a = args(&r[0], "EmailSubmission/set");
        let created = a["created"].as_object().cloned().unwrap_or_default();
        let not_created = a["notCreated"].as_object().cloned().unwrap_or_default();
        let email_set = r
            .get(1)
            .map(|x| Value::Object(args(x, "Email/set").clone()));
        (created, not_created, email_set)
    }

    pub(super) async fn upstream_sent_copy(&self) -> String {
        sqlx::query_scalar("SELECT sent_copy FROM upstreams WHERE public_id = ?")
            .bind(&self.acct)
            .fetch_one(&self.db)
            .await
            .unwrap()
    }
}

fn unique(tag: &str, domain: &str) -> String {
    use std::sync::atomic::AtomicU64;
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    format!(
        "{tag}.{}{n}@{domain}",
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    )
}

/// A unique Message-ID.
pub(super) fn unique_id(tag: &str) -> String {
    unique(tag, "sender.test")
}

/// A unique recipient address.
pub(super) fn unique_address(tag: &str) -> String {
    unique(tag, "example.net")
}

/// Waits until cond holds (10 s at most).
pub(super) async fn wait_for(mut cond: impl AsyncFnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !cond().await {
        assert!(tokio::time::Instant::now() < deadline, "condition not met");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
