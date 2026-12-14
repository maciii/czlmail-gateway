#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Gmail scenarios driven on the upstream itself, against the in-memory Gmail
//! (gmailtest) with OAuth tokens from oauthtest, over a real index.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use tokio::io::AsyncWrite;
use tokio::sync::oneshot;

use super::dovecot_test::config;
use super::gmail::{Gmail, new_gmail};
use super::{Options, new_with_options};
use crate::pkg::gmailtest::{self, TokenValidator};
use crate::pkg::imaptest::{sample, sample_from};
use crate::pkg::{imapc, oauthtest};
use crate::service::mailindex::{
    Changes, IndexEmail, IndexMailbox, Store, TYPE_EMAIL, TYPE_MAILBOX,
};
use crate::service::upstream::{
    self as up, Config, ErrorKind, KIND_GMAIL, SearchFilter, SendOptions, SyncRequest,
    Upstream as _,
};

const ACCOUNT: &str = "me@gmail.test";

/// A temporary index with the queries the tests ask.
pub(super) struct Index {
    pub(super) idx: Arc<Store>,
    _dir: tempfile::TempDir,
}

impl Index {
    pub(super) async fn open(account_id: &str) -> Index {
        let dir = tempfile::tempdir().unwrap();
        let idx = Arc::new(Store::open(dir.path(), account_id).await.unwrap());
        Index { idx, _dir: dir }
    }

    pub(super) async fn mailbox(&self, name: &str) -> IndexMailbox {
        let row = sqlx::query("SELECT * FROM mailboxes WHERE name = ? LIMIT 1")
            .bind(name)
            .fetch_one(self.idx.db())
            .await
            .unwrap_or_else(|e| panic!("mailbox {name}: {e}"));
        IndexMailbox::from_row(&row).unwrap()
    }

    /// The email id at (folder, uid).
    pub(super) async fn email_in(&self, folder: &str, uid: u32) -> String {
        let mb = self.mailbox(folder).await;
        sqlx::query_scalar(
            "SELECT email_id FROM memberships WHERE mailbox_id = ? AND uid = ? LIMIT 1",
        )
        .bind(mb.id)
        .bind(i64::from(uid))
        .fetch_one(self.idx.db())
        .await
        .unwrap_or_else(|e| panic!("no email at {folder}/{uid}: {e}"))
    }

    pub(super) async fn email(&self, id: &str) -> IndexEmail {
        let row = sqlx::query("SELECT * FROM emails WHERE id = ? LIMIT 1")
            .bind(id)
            .fetch_one(self.idx.db())
            .await
            .unwrap_or_else(|e| panic!("email {id}: {e}"));
        IndexEmail::from_row(&row).unwrap()
    }

    pub(super) async fn changes(&self, typ: &str, since: &str) -> Changes {
        self.idx.changes(typ, since, 0).await.unwrap()
    }

    pub(super) fn state(&self, typ: &str) -> String {
        self.idx.state(typ).unwrap()
    }

    /// The mailboxes by display key: the label for label mailboxes, the role
    /// otherwise.
    async fn mailboxes(&self) -> HashMap<String, IndexMailbox> {
        let rows = sqlx::query("SELECT * FROM mailboxes")
            .fetch_all(self.idx.db())
            .await
            .unwrap();
        rows.iter()
            .map(|r| {
                let m = IndexMailbox::from_row(r).unwrap();
                let k = if m.label.is_empty() {
                    m.role.clone()
                } else {
                    m.label.clone()
                };
                (k, m)
            })
            .collect()
    }

    async fn email_by_subject(&self, subject: &str) -> IndexEmail {
        let row =
            sqlx::query("SELECT * FROM emails WHERE subject = ? AND orphaned_from = '' LIMIT 1")
                .bind(subject)
                .fetch_one(self.idx.db())
                .await
                .unwrap_or_else(|e| panic!("email {subject:?} not indexed: {e}"));
        IndexEmail::from_row(&row).unwrap()
    }

    async fn count_subject(&self, subject: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM emails WHERE subject = ?")
            .bind(subject)
            .fetch_one(self.idx.db())
            .await
            .unwrap()
    }

    /// The display keys of the visible mailboxes an email is in, sorted.
    async fn places_of(&self, email_id: &str) -> Vec<String> {
        let by_id: HashMap<String, String> = self
            .mailboxes()
            .await
            .into_iter()
            .filter(|(_, m)| !m.hidden)
            .map(|(k, m)| (m.id, k))
            .collect();
        let ids: Vec<String> =
            sqlx::query_scalar("SELECT mailbox_id FROM memberships WHERE email_id = ?")
                .bind(email_id)
                .fetch_all(self.idx.db())
                .await
                .unwrap();
        let mut out: Vec<String> = ids.iter().filter_map(|id| by_id.get(id).cloned()).collect();
        out.sort();
        out
    }

    async fn places(&self, subject: &str) -> Vec<String> {
        let e = self.email_by_subject(subject).await;
        self.places_of(&e.id).await
    }
}

fn want(list: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = list.iter().map(|s| (*s).to_owned()).collect();
    v.sort();
    v
}

/// A token source over the fake provider: it hands out one access token
/// until the server refuses it, then issues a new one.
struct Tokens {
    provider: Arc<oauthtest::Server>,
    current: Mutex<String>,
    issued: AtomicUsize,
}

impl Tokens {
    fn get(&self) -> String {
        let mut cur = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        if cur.is_empty() {
            *cur = self.provider.issue_access_token(ACCOUNT);
            self.issued.fetch_add(1, Ordering::SeqCst);
        }
        cur.clone()
    }

    fn rejected(&self, tok: &str) {
        let mut cur = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        if *cur == tok {
            cur.clear();
        }
    }
}

struct Env {
    provider: Arc<oauthtest::Server>,
    mail: gmailtest::Server,
    api: gmailtest::Api,
    tokens: Arc<Tokens>,
    requests: Arc<AtomicUsize>,
}

async fn env(mut opts: gmailtest::Options) -> Env {
    oauthtest::install_crypto_provider();
    let provider = Arc::new(oauthtest::Server::start().await);
    let validator: Arc<dyn TokenValidator> = provider.clone();
    opts.account = ACCOUNT.into();
    opts.tokens = Some(Arc::clone(&validator));
    let mail = gmailtest::Server::new(opts).await;
    let api = gmailtest::Api::new(Some(validator), Some(&mail)).await;
    Env {
        tokens: Arc::new(Tokens {
            provider: Arc::clone(&provider),
            current: Mutex::new(String::new()),
            issued: AtomicUsize::new(0),
        }),
        provider,
        mail,
        api,
        requests: Arc::default(),
    }
}

/// A Gmail upstream and its index.
struct Harness {
    g: Arc<Gmail>,
    h: Index,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.g.upstream().close_all();
    }
}

impl std::ops::Deref for Harness {
    type Target = Index;

    fn deref(&self) -> &Index {
        &self.h
    }
}

impl Env {
    fn config(&self) -> Config {
        let mut cfg = config(self.mail.addr(), ACCOUNT, "", None);
        cfg.kind = KIND_GMAIL.into();
        cfg.email = ACCOUNT.into();
        let t = Arc::clone(&self.tokens);
        cfg.access_token = Some(Arc::new(move || {
            let tok = t.get();
            Box::pin(async move { Ok(tok) })
        }));
        let t = Arc::clone(&self.tokens);
        cfg.token_rejected = Some(Arc::new(move |tok: &str| t.rejected(tok)));
        cfg.api_base = self.api.url().to_owned();
        let n = Arc::clone(&self.requests);
        cfg.on_request = Some(Arc::new(move || {
            n.fetch_add(1, Ordering::SeqCst);
        }));
        cfg
    }

    /// A Gmail upstream after its first full sync, built through the
    /// registry like the gateway does.
    async fn connect(&self) -> Harness {
        let cfg = self.config();
        let h = Index::open(&cfg.account_id).await;
        let g = new_gmail(cfg, h.idx.clone(), Options::default());
        let harness = Harness { g, h };
        harness.sync().await;
        assert!(harness.idx.ready(), "not ready after the first sync");
        harness
    }
}

impl Harness {
    async fn sync(&self) {
        let (_, res) = self
            .g
            .sync(SyncRequest {
                full: true,
                ..SyncRequest::default()
            })
            .await;
        res.unwrap();
    }
}

/// The X-GM-MSGID of a "gm:<decimal>" key.
fn gm_id(key: &str) -> u64 {
    key.strip_prefix("gm:")
        .and_then(|d| d.parse().ok())
        .unwrap_or_else(|| panic!("bad key {key:?}"))
}

#[tokio::test]
async fn test_gmail_registered() {
    let e = env(gmailtest::Options::default()).await;
    let cfg = e.config();
    let h = Index::open(&cfg.account_id).await;
    let g = up::new(cfg, h.idx.clone()).unwrap();
    assert!(
        g.as_mailbox_setter().is_some()
            && g.as_text_searcher().is_some()
            && g.as_message_sender().is_some()
            && g.as_identity_source().is_some(),
        "the gmail kind is not a Gmail upstream"
    );
    let caps = g.probe().await.unwrap();
    assert!(caps.cond_store && !caps.qresync, "caps {caps:?}");
    g.close();
}

#[tokio::test]
async fn test_gmail_labels_and_writes() {
    let e = env(gmailtest::Options {
        hide_draft_flag: true,
        ..gmailtest::Options::default()
    })
    .await;
    let m = &e.mail;
    m.create_label("Work Projects");
    m.must_add(gmailtest::INBOX, &sample("in inbox"), &[]);
    m.must_add("Work Projects", &sample("labelled"), &[]);
    let (archived, _) = m.must_add(gmailtest::ALL_MAIL, &sample("archived"), &[]);
    m.must_add(gmailtest::TRASH, &sample("trashed"), &[]);
    m.must_add(gmailtest::SPAM, &sample("spam"), &[]);
    m.must_add(gmailtest::DRAFTS, &sample("a draft"), &["\\Draft"]);
    let (starred, _) = m.must_add(gmailtest::INBOX, &sample("starred"), &["\\Flagged"]);
    m.set_labels(&starred, &[gmailtest::LABEL_IMPORTANT], &[]);
    let h = e.connect().await;
    let g = &h.g;

    let mbs = h.mailboxes().await;
    let all = &mbs["all"];
    assert!(all.hidden && !all.virtual_, "All Mail row: {all:?}");
    for k in ["\\Inbox", "\\Sent", "\\Draft", "Work Projects", "archive"] {
        assert!(
            mbs.get(k).is_some_and(|m| m.virtual_),
            "mailbox {k:?} missing or not virtual: {:?}",
            mbs.get(k)
        );
    }
    for k in ["\\Important", "\\Starred", "flagged", "important"] {
        assert!(!mbs.contains_key(k), "hidden label {k:?} has a mailbox");
    }
    assert_eq!(mbs["archive"].name, "[Gmail]/Archive");
    assert_eq!(mbs["\\Draft"].role, "drafts");
    assert_eq!(h.places("in inbox").await, want(&["\\Inbox"]));
    assert_eq!(h.places("labelled").await, want(&["Work Projects"]));
    assert_eq!(h.places("archived").await, want(&["archive"]));
    assert_eq!(h.places("trashed").await, want(&["trash"]));
    assert_eq!(h.places("spam").await, want(&["junk"]));
    assert_eq!(h.places("a draft").await, want(&["\\Draft"]));
    assert_eq!(h.places("starred").await, want(&["\\Inbox"]));
    let em = h.email_by_subject("starred").await;
    assert!(
        em.flagged && em.upstream_id.starts_with("gm:") && em.upstream_thread_id.starts_with("gm:"),
        "starred email: flagged {}, ids {:?} {:?}",
        em.flagged,
        em.upstream_id,
        em.upstream_thread_id
    );

    let ms = g.as_mailbox_setter().unwrap();
    let inbox = h.email_by_subject("in inbox").await;
    let ids = [inbox.id.clone()];
    let id_of = |k: &str| mbs[k].id.clone();

    // A flag change from Gmail marks the counts of every folder of the
    // thread changed, also when it arrives through the hidden All Mail.
    let st = h.state(TYPE_MAILBOX);
    let gm = m.by_gm_msg_id(gm_id(&inbox.upstream_id)).unwrap();
    m.set_flags(&gm, &["\\Seen"], &[]);
    h.sync().await;
    assert!(h.email(&inbox.id).await.seen, "seen not synced");
    let ch = h.changes(TYPE_MAILBOX, &st).await;
    assert!(
        ch.updated.contains(&id_of("\\Inbox")),
        "inbox counts not changed: {ch:?}"
    );

    // Add a label with a space: one label "Work Projects", not two (trap 2).
    ms.set_mailboxes(&ids, &[id_of("Work Projects")], &[])
        .await
        .unwrap();
    let l = m.labels_of(&gm);
    assert!(
        l.iter().any(|x| x == "Work Projects") && !l.iter().any(|x| x == "Work"),
        "labels after add: {l:?}"
    );
    assert_eq!(
        h.places("in inbox").await,
        want(&["\\Inbox", "Work Projects"])
    );

    // Archive = only \Inbox goes.
    ms.set_mailboxes(&ids, &[id_of("archive")], &[id_of("\\Inbox")])
        .await
        .unwrap();
    let l = m.labels_of(&gm);
    assert!(
        !l.iter().any(|x| x == gmailtest::LABEL_INBOX) && l.iter().any(|x| x == "Work Projects"),
        "labels after archive: {l:?}"
    );
    assert_eq!(h.places("in inbox").await, want(&["Work Projects"]));

    // Move to Trash and back: the labels come back, the id stays.
    g.move_emails(&ids, &id_of("trash")).await.unwrap();
    let l = m.labels_of(&gm);
    assert!(
        l.iter().any(|x| x == gmailtest::LABEL_TRASH),
        "not trashed: {l:?}"
    );
    assert_eq!(h.places("in inbox").await, want(&["trash"]));
    ms.set_mailboxes(&ids, &[], &[id_of("trash")])
        .await
        .unwrap();
    let l = m.labels_of(&gm);
    assert!(
        !l.iter().any(|x| x == gmailtest::LABEL_TRASH) && l.iter().any(|x| x == "Work Projects"),
        "labels after untrash: {l:?}"
    );
    assert_eq!(
        h.email_by_subject("in inbox").await.id,
        inbox.id,
        "untrash changed the id"
    );
    assert_eq!(h.places("in inbox").await, want(&["Work Projects"]));

    // Move = exactly one mailbox.
    g.move_emails(&ids, &id_of("\\Inbox")).await.unwrap();
    assert_eq!(h.places("in inbox").await, want(&["\\Inbox"]));

    // Copy = one more label, same email.
    let (copies, _) = g.copy_emails(&ids, &id_of("Work Projects")).await.unwrap();
    assert_eq!(copies, ids.to_vec());
    assert_eq!(
        h.places("in inbox").await,
        want(&["\\Inbox", "Work Projects"])
    );
    ms.set_mailboxes(&ids, &[], &[id_of("Work Projects")])
        .await
        .unwrap();

    // Spam → "not spam" lands in the inbox.
    let sp = h.email_by_subject("spam").await;
    ms.set_mailboxes(std::slice::from_ref(&sp.id), &[], &[id_of("junk")])
        .await
        .unwrap();
    assert_eq!(h.places("spam").await, want(&["\\Inbox"]));

    // Labels changed in Gmail's web UI arrive with the next sync, with new labels.
    m.set_labels(&archived, &["Later"], &[]);
    h.sync().await;
    assert_eq!(h.places("archived").await, want(&["Later"]));
    m.set_labels(&archived, &[], &["Later"]);
    h.sync().await;
    assert_eq!(h.places("archived").await, want(&["archive"]));

    // Destroy: into Trash, then expunged; gone from Gmail.
    let tr = h.email_by_subject("archived").await;
    g.destroy(std::slice::from_ref(&tr.id)).await.unwrap();
    assert!(
        m.by_gm_msg_id(gm_id(&tr.upstream_id)).is_none(),
        "destroyed message still in Gmail"
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM emails WHERE id = ?")
        .bind(&tr.id)
        .fetch_one(h.idx.db())
        .await
        .unwrap();
    assert_eq!(n, 0, "destroyed email still indexed");

    // Label mailboxes: create, rename, delete (its mail goes to Archive).
    let (id, _) = g.create_mailbox("", "Receipts").await.unwrap();
    ms.set_mailboxes(&ids, std::slice::from_ref(&id), &[id_of("\\Inbox")])
        .await
        .unwrap();
    g.rename_mailbox(&id, "", "Bills").await.unwrap();
    let l = m.labels_of(&gm);
    assert!(l.iter().any(|x| x == "Bills"), "labels after rename: {l:?}");
    assert_eq!(h.places("in inbox").await, want(&["Bills"]));
    g.delete_mailbox(&id).await.unwrap();
    assert_eq!(h.places("in inbox").await, want(&["archive"]));
    let err = g.delete_mailbox(&id_of("\\Inbox")).await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::Rejected, "deleting INBOX: {err}");
}

// Trap 1 and 3: APPEND to Drafts answers with a Drafts UID; the message must
// be found in All Mail by X-GM-MSGID, and \Draft (label) is the \Drafts
// folder.
#[tokio::test]
async fn test_gmail_append_draft() {
    let e = env(gmailtest::Options {
        hide_draft_flag: true,
        ..gmailtest::Options::default()
    })
    .await;
    e.mail
        .must_add(gmailtest::INBOX, &sample("first in inbox"), &[]);
    let h = e.connect().await;
    let mbs = h.mailboxes().await;

    let (id, _) =
        h.g.append(
            &mbs["\\Draft"].id,
            &sample("my draft"),
            &["$draft".into(), "$seen".into()],
            None,
        )
        .await
        .unwrap();
    assert!(!id.is_empty(), "append gave no id");
    let em = h.email_by_subject("my draft").await;
    assert!(
        em.id == id && em.draft,
        "appended email {em:?}, want id {id} with $draft"
    );
    assert_eq!(h.places_of(&id).await, want(&["\\Draft"]));
    let mut buf = Vec::new();
    h.g.fetch_raw(&id, &mut buf).await.unwrap();
    assert!(
        String::from_utf8_lossy(&buf).contains("Subject: my draft"),
        "fetch_raw of the draft"
    );
    // A sync finds nothing new: the draft was indexed once, at its All Mail UID.
    h.sync().await;
    assert_eq!(h.count_subject("my draft").await, 1);
}

/// Holds the connection streaming into it until released.
struct BlockingWriter {
    started: Option<oneshot::Sender<()>>,
    release: oneshot::Receiver<()>,
    released: bool,
}

impl AsyncWrite for BlockingWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(s) = self.started.take() {
            let _ = s.send(());
        }
        if !self.released {
            match Pin::new(&mut self.release).poll(cx) {
                Poll::Ready(_) => self.released = true,
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Starts a read of `id` that holds its connection; the returned sender
/// releases it.
async fn hold(g: &Arc<Gmail>, id: &str) -> (oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let (started_tx, started) = oneshot::channel();
    let (release_tx, release) = oneshot::channel();
    let g = Arc::clone(g);
    let id = id.to_owned();
    let task = tokio::spawn(async move {
        let mut w = BlockingWriter {
            started: Some(started_tx),
            release,
            released: false,
        };
        g.fetch_raw(&id, &mut w).await.unwrap();
    });
    started.await.unwrap();
    (release_tx, task)
}

// A draft is read right after it was appended, on a pooled connection that
// had All Mail selected from before the APPEND (made on the other
// connection): the session has not seen the new UID, and Gmail answers the
// UID FETCH with nothing until a NOOP. This was "message gone from the
// server" when sending right after saving.
#[tokio::test]
async fn test_gmail_fetch_draft_on_stale_connection() {
    let e = env(gmailtest::Options {
        hide_draft_flag: true,
        lazy_exists: true,
        ..gmailtest::Options::default()
    })
    .await;
    e.mail.must_add(gmailtest::INBOX, &sample("first"), &[]);
    e.mail.must_add(gmailtest::INBOX, &sample("second"), &[]);
    let h = e.connect().await;
    let g = &h.g;
    let first = h.email_by_subject("first").await.id;
    let second = h.email_by_subject("second").await.id;

    // Both work connections end up idle with All Mail selected: A is held by
    // a stalled read while B serves another one.
    let (release, task) = hold(g, &first).await;
    g.fetch_raw(&second, &mut tokio::io::sink()).await.unwrap();
    release.send(()).unwrap();
    task.await.unwrap();
    // One connection appends; while it is held, the read gets the other one,
    // whose last command was before the APPEND.
    let drafts = h.mailboxes().await["\\Draft"].id.clone();
    let (id, _) = g
        .append(
            &drafts,
            &sample("fresh draft"),
            &["$draft".into(), "$seen".into()],
            None,
        )
        .await
        .unwrap();
    let (release, task) = hold(g, &first).await;
    let mut buf = Vec::new();
    let res = g.fetch_raw(&id, &mut buf).await;
    release.send(()).unwrap();
    task.await.unwrap();
    res.unwrap();
    assert!(
        String::from_utf8_lossy(&buf).contains("Subject: fresh draft"),
        "fetch_raw of the fresh draft"
    );
}

#[tokio::test]
async fn test_gmail_search_send_and_identities() {
    let e = env(gmailtest::Options {
        hide_draft_flag: true,
        ..gmailtest::Options::default()
    })
    .await;
    e.mail.must_add(
        gmailtest::INBOX,
        &sample_from("ann@example.test", ACCOUNT, "quarterly report"),
        &[],
    );
    e.mail.must_add(
        gmailtest::INBOX,
        &sample_from("bob@example.test", ACCOUNT, "lunch"),
        &[],
    );
    let h = e.connect().await;
    let g = &h.g;
    let ts = g.as_text_searcher().unwrap();

    // X-GM-RAW search.
    let ids = ts
        .search_text(&SearchFilter {
            from: "ann@example.test".into(),
            ..SearchFilter::default()
        })
        .await
        .unwrap();
    let report = h.email_by_subject("quarterly report").await;
    assert_eq!(ids, std::slice::from_ref(&report.id), "search from:ann");
    let ids = ts
        .search_text(&SearchFilter {
            subject: "lunch".into(),
            ..SearchFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(ids.len(), 1, "search subject:lunch = {ids:?}");
    // The per-folder search runs X-GM-RAW once for every folder.
    let ids = g
        .search(
            "",
            &up::SearchQuery {
                text: vec!["quarterly".into()],
                ..up::SearchQuery::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(ids, std::slice::from_ref(&report.id), "text search");
    // Headers Gmail cannot search are refused.
    let err = ts
        .search_text(&SearchFilter {
            header: vec![vec!["X-Mailer".into(), "x".into()]],
            ..SearchFilter::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Rejected);

    // Send a draft that answers the report: the sent message takes the
    // draft's id.
    let mbs = h.mailboxes().await;
    let raw = format!(
        "From: {ACCOUNT}\r\nTo: ann@example.test\r\nSubject: Re: quarterly report\r\n\
         In-Reply-To: <{}>\r\nMessage-ID: <reply-1@gmail.test>\r\n\r\nThanks!\r\n",
        report.message_id
    )
    .into_bytes();
    let (draft_id, _) = g
        .append(&mbs["\\Draft"].id, &raw, &["$draft".into()], None)
        .await
        .unwrap();
    assert!(
        h.email(&draft_id).await.draft,
        "appended draft without $draft"
    );
    let before = e.requests.load(Ordering::SeqCst);
    let res = g
        .as_message_sender()
        .unwrap()
        .send_message(
            &raw,
            &SendOptions {
                draft_email_id: draft_id.clone(),
                in_reply_to_email_id: report.id.clone(),
            },
        )
        .await
        .unwrap();
    assert!(
        e.requests.load(Ordering::SeqCst) > before,
        "the API call was not counted"
    );
    assert_eq!(res.email_id, draft_id, "sent email id, want the draft's");
    let sent = e.api.sent_messages();
    let thread_hex = format!("{:x}", gm_id(&report.upstream_thread_id));
    assert!(
        sent.len() == 1 && sent[0].thread_id == thread_hex,
        "sent {sent:?}, want threadId of the report {thread_hex}"
    );
    assert_eq!(h.places_of(&draft_id).await, want(&["\\Sent"]));
    let em = h.email(&draft_id).await;
    assert!(
        !em.draft && em.upstream_id.starts_with("gm:") && em.thread_id == res.thread_id,
        "sent email row: draft {}, key {:?}, thread {}/{}",
        em.draft,
        em.upstream_id,
        em.thread_id,
        res.thread_id
    );
    assert!(
        e.mail.by_gm_msg_id(gm_id(&em.upstream_id)).is_some(),
        "the email does not point at the sent message"
    );
    h.sync().await;
    assert_eq!(
        h.count_subject("Re: quarterly report").await,
        1,
        "after sync: draft deleted, sent indexed once"
    );

    // A send without a draft: the sent message is indexed as a new email.
    let raw2 = sample_from(ACCOUNT, "bob@example.test", "plain send");
    let res = g
        .as_message_sender()
        .unwrap()
        .send_message(&raw2, &SendOptions::default())
        .await
        .unwrap();
    assert!(
        !res.email_id.is_empty() && !res.thread_id.is_empty(),
        "{res:?}"
    );
    assert_eq!(h.places_of(&res.email_id).await, want(&["\\Sent"]));
    h.sync().await;
    assert_eq!(h.count_subject("plain send").await, 1);

    // A failed send is a classified error.
    e.api.fail_next_send(429, "rateLimitExceeded");
    let err = g
        .as_message_sender()
        .unwrap()
        .send_message(&raw, &SendOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Throttled, "rate-limited send: {err}");
    e.api.fail_next_send(400, "invalidArgument");
    let err = g
        .as_message_sender()
        .unwrap()
        .send_message(&raw, &SendOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Rejected, "refused send: {err}");

    // Identities from sendAs: verified ones only, never deletable.
    e.api.set_send_as(vec![
        gmailtest::SendAs {
            send_as_email: ACCOUNT.into(),
            display_name: "Me".into(),
            is_primary: true,
            is_default: true,
            ..gmailtest::SendAs::default()
        },
        gmailtest::SendAs {
            send_as_email: "Alias@Example.test".into(),
            display_name: "Alias".into(),
            reply_to_address: "r@example.test".into(),
            signature: "<b>sig</b>".into(),
            verification_status: "accepted".into(),
            ..gmailtest::SendAs::default()
        },
        gmailtest::SendAs {
            send_as_email: "pending@example.test".into(),
            verification_status: "pending".into(),
            ..gmailtest::SendAs::default()
        },
    ]);
    let is = g.as_identity_source().unwrap();
    let list = is.identities().await.unwrap();
    assert!(
        list.len() == 2
            && list[1].email == "alias@example.test"
            && list[1].reply_to == "r@example.test"
            && list[1].html_signature == "<b>sig</b>"
            && !list[0].may_delete
            && !list[1].may_delete,
        "identities: {list:?}"
    );
    assert!(
        list[0].id != list[1].id && list[0].id.starts_with('i'),
        "identity ids: {} {}",
        list[0].id,
        list[1].id
    );
    // Cached: a change within six hours is not seen.
    e.api.set_send_as(vec![gmailtest::SendAs {
        send_as_email: ACCOUNT.into(),
        is_primary: true,
        ..gmailtest::SendAs::default()
    }]);
    let again = is.identities().await.unwrap();
    assert_eq!(again.len(), 2, "identities not cached: {again:?}");
}

// gateway#2: Gmail leaves the primary sendAs displayName empty unless the
// user set one; the name comes from the account's own From headers instead.
#[tokio::test]
async fn test_gmail_identity_name_from_sent_mail() {
    let e = env(gmailtest::Options::default()).await;
    e.mail.must_add(
        gmailtest::SENT_MAIL,
        &sample_from(
            &format!("Test User <{ACCOUNT}>"),
            "ann@example.test",
            "hello ann",
        ),
        &[],
    );
    e.mail.must_add(
        gmailtest::INBOX,
        &sample_from("ann@example.test", ACCOUNT, "hi back"),
        &[],
    );
    let h = e.connect().await;
    let list =
        h.g.as_identity_source()
            .unwrap()
            .identities()
            .await
            .unwrap();
    assert!(
        list.len() == 1 && list[0].name == "Test User",
        "identities {list:?}, want the name from Sent"
    );
}

// An expired access token is refreshed: on IMAP sign-in after the
// connections dropped, and on a Gmail API call (401, then one retry).
#[tokio::test]
async fn test_gmail_token_refresh() {
    let e = env(gmailtest::Options::default()).await;
    e.mail.must_add(gmailtest::INBOX, &sample("hello"), &[]);
    let h = e.connect().await;
    let issued = e.tokens.issued.load(Ordering::SeqCst);

    e.provider.expire_access_tokens();
    e.mail.drop_connections();
    e.mail
        .must_add(gmailtest::INBOX, &sample("after refresh"), &[]);
    h.sync().await;
    h.email_by_subject("after refresh").await;
    assert!(
        e.tokens.issued.load(Ordering::SeqCst) > issued,
        "expired token was not refreshed on IMAP"
    );

    let issued = e.tokens.issued.load(Ordering::SeqCst);
    e.provider.expire_access_tokens();
    let res =
        h.g.as_message_sender()
            .unwrap()
            .send_message(
                &sample_from(ACCOUNT, "ann@example.test", "sent after refresh"),
                &SendOptions::default(),
            )
            .await
            .unwrap();
    assert!(!res.email_id.is_empty(), "{res:?}");
    assert!(
        e.tokens.issued.load(Ordering::SeqCst) > issued,
        "expired token was not refreshed on the API"
    );
}

// A dropped connection is replaced and the work tried again; a NO for one
// message's FETCH skips that message until the next round.
#[tokio::test]
async fn test_gmail_dropped_connections_and_fetch_failures() {
    let e = env(gmailtest::Options::default()).await;
    e.mail.must_add(gmailtest::INBOX, &sample("one"), &[]);
    let h = e.connect().await;

    e.mail.drop_connections();
    e.mail.must_add(gmailtest::INBOX, &sample("two"), &[]);
    h.sync().await;
    h.email_by_subject("two").await;

    // "Some messages could not be FETCHed" for one new message.
    let (broken, _) = e.mail.must_add(gmailtest::INBOX, &sample("broken"), &[]);
    e.mail.must_add(gmailtest::INBOX, &sample("fine"), &[]);
    let bad = e.mail.uid(gmailtest::ALL_MAIL, &broken);
    let failed = Arc::new(AtomicBool::new(false));
    let f = Arc::clone(&failed);
    e.mail.set_intercept(Some(Arc::new(move |line: &str| {
        let up = line.to_uppercase();
        if let Some(rest) = up.strip_prefix("UID FETCH ")
            && up.contains("ENVELOPE")
            && let Some(set) = rest.split(' ').next()
            && imapc::parse_uid_set(set).is_ok_and(|s| s.contains(&bad))
        {
            f.store(true, Ordering::SeqCst);
            return "NO Some messages could not be FETCHed (Failure)".to_owned();
        }
        String::new()
    })));
    h.sync().await;
    assert!(failed.load(Ordering::SeqCst), "the intercept never fired");
    h.email_by_subject("fine").await;
    assert_eq!(h.count_subject("broken").await, 0);
    e.mail.set_intercept(None);
    let (_, res) =
        h.g.sync(SyncRequest {
            deep: true,
            ..SyncRequest::default()
        })
        .await;
    res.unwrap();
    assert_eq!(h.count_subject("broken").await, 1);

    // A label write the server refuses is a rejected operation.
    let one = h.email_by_subject("one").await;
    let work = h.mailboxes().await["\\Sent"].id.clone();
    e.mail.set_intercept(Some(Arc::new(|line: &str| {
        if line.to_uppercase().starts_with("UID STORE") {
            return "NO [CANNOT] label refused".to_owned();
        }
        String::new()
    })));
    let err =
        h.g.as_mailbox_setter()
            .unwrap()
            .set_mailboxes(std::slice::from_ref(&one.id), &[work], &[])
            .await
            .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Rejected, "refused STORE: {err}");
    e.mail.set_intercept(None);
}

// Another client moves a message INBOX → Trash after the round's LIST-STATUS
// but before it selects INBOX: Trash still looks unchanged in the snapshot.
// The move must keep the email id (Trash is checked again with a fresh
// STATUS), not destroy it and create a new one. The plain IMAP engine sees
// the fake's All Mail as a folder too.
#[tokio::test]
async fn test_external_move_after_list_status() {
    let srv = gmailtest::Server::new(gmailtest::Options {
        account: "plain@imap.test".into(),
        password: "pw".into(),
        ..gmailtest::Options::default()
    })
    .await;
    let (msg, _) = srv.must_add(gmailtest::INBOX, &sample("moving"), &[]);
    let (other, _) = srv.must_add(gmailtest::INBOX, &sample("staying"), &[]);
    let cfg = config(srv.addr(), "plain@imap.test", "pw", None);
    let h = Index::open(&cfg.account_id).await;
    let u = new_with_options(cfg, h.idx.clone(), Options::default());
    let full = SyncRequest {
        full: true,
        ..SyncRequest::default()
    };
    u.sync(full.clone()).await.1.unwrap();
    let before: Vec<String> = sqlx::query_scalar("SELECT id FROM emails WHERE subject = ?")
        .bind("moving")
        .fetch_all(h.idx.db())
        .await
        .unwrap();
    assert!(!before.is_empty(), "not indexed");

    // A flag change makes INBOX worth selecting in the next round.
    srv.set_flags(&other, &["\\Seen"], &[]);
    let armed = Arc::new(AtomicBool::new(true));
    let a = Arc::clone(&armed);
    let s = srv.clone();
    srv.set_intercept(Some(Arc::new(move |line: &str| {
        let up = line.to_uppercase();
        if (up.starts_with("SELECT ") || up.starts_with("EXAMINE "))
            && up.contains("INBOX")
            && a.swap(false, Ordering::SeqCst)
        {
            s.set_labels(&msg, &[gmailtest::LABEL_TRASH], &[]);
        }
        String::new()
    })));
    u.sync(full).await.1.unwrap();
    srv.set_intercept(None);
    assert!(
        !armed.load(Ordering::SeqCst),
        "the round never selected INBOX"
    );
    let trash: String = sqlx::query_scalar("SELECT id FROM mailboxes WHERE role = 'trash'")
        .fetch_one(h.idx.db())
        .await
        .unwrap();
    let after: Vec<String> = sqlx::query_scalar(
        "SELECT e.id FROM emails e JOIN memberships m ON m.email_id = e.id \
         WHERE e.subject = ? AND m.mailbox_id = ?",
    )
    .bind("moving")
    .bind(&trash)
    .fetch_all(h.idx.db())
    .await
    .unwrap();
    assert!(
        after.len() == 1 && before.contains(&after[0]),
        "in Trash after the move: {after:?}, want one of the old ids {before:?}"
    );
    u.close_all();
}

// A message Gmail lists only in X-GM-LABELS as \Draft (All Mail, no \Draft
// flag) is a draft: it is in Drafts and has $draft, so sending it takes it
// out of Drafts.
#[tokio::test]
async fn test_gmail_draft_label_without_flag() {
    let e = env(gmailtest::Options {
        hide_draft_flag: true,
        ..gmailtest::Options::default()
    })
    .await;
    e.mail
        .must_add(gmailtest::DRAFTS, &sample("old draft"), &["\\Draft"]);
    let h = e.connect().await;
    let d = h.email_by_subject("old draft").await;
    assert!(d.draft, "draft without $draft: {d:?}");
    assert_eq!(h.places_of(&d.id).await, want(&["\\Draft"]));
    let raw = e
        .mail
        .by_gm_msg_id(gm_id(&d.upstream_id))
        .unwrap()
        .raw
        .to_vec();
    let res =
        h.g.as_message_sender()
            .unwrap()
            .send_message(
                &raw,
                &SendOptions {
                    draft_email_id: d.id.clone(),
                    ..SendOptions::default()
                },
            )
            .await
            .unwrap();
    assert_eq!(res.email_id, d.id);
    assert_eq!(h.places_of(&d.id).await, want(&["\\Sent"]));
    let st = h.state(TYPE_EMAIL);
    h.sync().await;
    assert_eq!(h.count_subject("old draft").await, 1);
    let ch = h.changes(TYPE_EMAIL, &st).await;
    assert!(ch.created.is_empty(), "the sync created {ch:?}");
}
