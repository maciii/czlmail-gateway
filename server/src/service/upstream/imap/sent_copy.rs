use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use tokio::time::Instant;

use super::Upstream;

/// Runs `$body` under the op lock on a work connection with `$states: &mut
/// States`, returning the states it committed even when it fails part way.
macro_rules! locked_write {
    ($u:expr, $c:ident, $states:ident, $body:expr) => {{
        let _op = $u.op.lock().await;
        let mut all = States::new();
        let res = {
            let $states = &mut all;
            with_conn!($u, $c, $body)
        };
        (all, res)
    }};
}
use super::message::to_email;
use super::send::SEND_TIMEOUT;
use super::sync::commit;
use super::write::{expunge_uids, missing, rejected, uids_of};
use crate::pkg::imapc;
use crate::service::mailindex::{IndexEmail, IndexMailbox, IndexMembership, States, Tx};
use crate::service::upstream::{
    Error, FileSentRequest, FileSentResult, LATE_COPY_WINDOW, LearnedFn, Outgoing, SENT_COPY_AUTO,
    SENT_COPY_GATEWAY, SENT_COPY_WAIT, SentCopyTester, SentFiler,
};

/// How often Sent is searched for the server's copy.
const SENT_POLL_INTERVAL: Duration = Duration::from_millis(700);

/// A sent draft whose server copy may still show up in Sent. While waiting, a
/// sync round that imports the copy binds it to the draft's id; after a
/// timeout (late), a copy that arrives replaces the gateway's own one.
struct PendingSent {
    email_id: String,
    sent_box: String,
    late: bool,
    /// Late: the gateway's copy in Sent.
    our_uid: u32,
    /// Waiting: bound by a sync round.
    bound_uid: u32,
    expires: Instant,
    learned: Option<LearnedFn>,
    expunging: bool,
    /// The gateway is filing its own copy (under the op lock).
    filing: bool,
}

type Pending = Arc<Mutex<PendingSent>>;

/// The pending sent drafts of an upstream, by Message-ID.
#[derive(Default)]
pub(super) struct SentCopies {
    by_id: Mutex<HashMap<String, Pending>>,
}

fn lock(p: &Pending) -> MutexGuard<'_, PendingSent> {
    p.lock().unwrap_or_else(PoisonError::into_inner)
}

impl SentCopies {
    fn map(&self) -> MutexGuard<'_, HashMap<String, Pending>> {
        self.by_id.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn add(&self, msg_id: &str, p: Pending) {
        let mut m = self.map();
        let now = Instant::now();
        m.retain(|_, v| now <= lock(v).expires);
        m.insert(msg_id.to_owned(), p);
    }

    fn get(&self, msg_id: &str) -> Option<Pending> {
        let mut m = self.map();
        let p = m.get(msg_id)?.clone();
        if Instant::now() > lock(&p).expires {
            m.remove(msg_id);
            return None;
        }
        Some(p)
    }

    fn remove(&self, msg_id: &str, p: &Pending) {
        let mut m = self.map();
        if m.get(msg_id).is_some_and(|x| Arc::ptr_eq(x, p)) {
            m.remove(msg_id);
        }
    }
}

fn pending_window() -> Duration {
    SEND_TIMEOUT + 2 * SENT_COPY_WAIT
}

impl Upstream {
    /// Called by a sync round for every new message: a pending sent draft's
    /// server copy takes over the draft's id instead of becoming a new email.
    /// An entry whose email is gone or moved elsewhere meanwhile is dropped,
    /// and the message is imported normally.
    pub(super) async fn bind_sent_copy(
        &self,
        tx: &mut Tx,
        mailbox_id: &str,
        m: &imapc::Message,
        e: &IndexEmail,
    ) -> Result<bool, Error> {
        if e.message_id.is_empty() {
            return Ok(false);
        }
        let Some(p) = self.sent.get(&e.message_id) else {
            return Ok(false);
        };
        let (email_id, late, our_uid, expunging, filing, bound) = {
            let g = lock(&p);
            if g.sent_box != mailbox_id {
                return Ok(false);
            }
            (
                g.email_id.clone(),
                g.late,
                g.our_uid,
                g.expunging,
                g.filing,
                g.bound_uid,
            )
        };
        if late && m.uid != our_uid && !expunging {
            // Only while the gateway's copy is still where it filed it.
            let own: Option<String> = sqlx::query_scalar(
                "SELECT email_id FROM memberships WHERE mailbox_id = ? AND uid = ? LIMIT 1",
            )
            .bind(mailbox_id)
            .bind(i64::from(our_uid))
            .fetch_optional(tx.db())
            .await
            .ok()
            .flatten();
            if own.as_deref() != Some(email_id.as_str()) {
                self.sent.remove(&e.message_id, &p);
                return Ok(false);
            }
            tx.bind(&email_id, e, mailbox_id, m.uid, m.mod_seq).await?;
            tx.remove_uids(mailbox_id, &[our_uid]).await?;
            lock(&p).expunging = true;
            self.spawn_drop_own_copy(e.message_id.clone(), p);
            return Ok(true);
        }
        if !late && !filing && bound == 0 {
            let n: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM emails WHERE id = ? AND orphaned_from = ''",
            )
            .bind(&email_id)
            .fetch_one(tx.db())
            .await
            .unwrap_or(0);
            if n == 0 {
                self.sent.remove(&e.message_id, &p);
                return Ok(false);
            }
            tx.bind(&email_id, e, mailbox_id, m.uid, m.mod_seq).await?;
            lock(&p).bound_uid = m.uid;
            return Ok(true);
        }
        Ok(false)
    }

    /// Deletes the gateway's own Sent copy after a late server copy took over
    /// its id. It runs after the sync round that bound the copy (op lock).
    fn spawn_drop_own_copy(&self, msg_id: String, p: Pending) {
        let Some(me) = self.me.upgrade() else {
            return;
        };
        let stop = self.closed.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = stop.cancelled() => {}
                _ = tokio::time::timeout(Duration::from_secs(60), me.drop_own_copy(&p)) => {}
            }
            me.sent.remove(&msg_id, &p);
        });
    }

    async fn drop_own_copy(&self, p: &Pending) {
        let _op = self.op.lock().await;
        let (sent_box, our_uid, email_id, learned) = {
            let g = lock(p);
            (
                g.sent_box.clone(),
                g.our_uid,
                g.email_id.clone(),
                g.learned.clone(),
            )
        };
        if !matches!(self.has_uid(&sent_box, our_uid).await, Ok(false)) {
            return; // the round that bound the copy did not commit
        }
        let Ok(m) = self.mailbox(&sent_box).await else {
            return;
        };
        let uids = imapc::UidSet(vec![our_uid]);
        if let Err(e) = with_conn!(self, c, expunge_uids(c, &m, &uids).await) {
            tracing::warn!(account = %self.cfg.account_id, err = %e, "delete the gateway's sent copy");
            return;
        }
        tracing::info!(account = %self.cfg.account_id, email = %email_id, "server's late sent copy replaced the gateway's");
        if let Some(f) = learned {
            f(true);
        }
    }

    async fn has_uid(&self, mailbox_id: &str, uid: u32) -> Result<bool, Error> {
        let n: i64 =
            sqlx::query_scalar("SELECT count(*) FROM memberships WHERE mailbox_id = ? AND uid = ?")
                .bind(mailbox_id)
                .bind(i64::from(uid))
                .fetch_one(self.idx.db())
                .await?;
        Ok(n > 0)
    }

    async fn membership_at(&self, mailbox_id: &str, uid: u32) -> Option<IndexMembership> {
        let row = sqlx::query("SELECT * FROM memberships WHERE mailbox_id = ? AND uid = ? LIMIT 1")
            .bind(mailbox_id)
            .bind(i64::from(uid))
            .fetch_optional(self.idx.db())
            .await
            .ok()??;
        IndexMembership::from_row(&row).ok()
    }

    /// Files a sent draft in Sent under its Email id: the gateway's own copy
    /// (the draft moved, or `own_copy` appended), or the server's own copy.
    async fn file_sent_copy(&self, req: FileSentRequest) -> Result<FileSentResult, Error> {
        let mut res = FileSentResult::default();
        let sent = self.mailbox(&req.sent_mailbox_id).await?;
        if req.mode == SENT_COPY_GATEWAY || req.message_id.is_empty() {
            let st = locked_write!(
                self,
                c,
                states,
                self.file_own_locked(c, states, &req, &sent).await
            );
            res.states.extend(st.0);
            st.1?;
            self.filed_keywords(&req, &mut res).await?;
            return Ok(res);
        }

        let p = match self.sent.get(&req.message_id) {
            Some(p) if lock(&p).email_id == req.draft_id => p,
            _ => {
                let p = Arc::new(Mutex::new(PendingSent {
                    email_id: req.draft_id.clone(),
                    sent_box: req.sent_mailbox_id.clone(),
                    late: false,
                    our_uid: 0,
                    bound_uid: 0,
                    expires: Instant::now() + pending_window(),
                    learned: None,
                    expunging: false,
                    filing: false,
                }));
                self.sent.add(&req.message_id, p.clone());
                p
            }
        };
        lock(&p).expires = Instant::now() + pending_window();

        let wait = req.wait.filter(|w| !w.is_zero()).unwrap_or(SENT_COPY_WAIT);
        let deadline = Instant::now() + wait;
        loop {
            let mut uid = lock(&p).bound_uid;
            if uid == 0 {
                let uids = match self.search_message_id(&sent.name, &req.message_id).await {
                    Ok(u) => u,
                    Err(e) => {
                        self.sent.remove(&req.message_id, &p);
                        return Err(e);
                    }
                };
                uid = self.newest_candidate(&sent.id, &req.draft_id, uids).await;
            }
            if uid != 0 {
                let st = locked_write!(
                    self,
                    c,
                    states,
                    self.take_over_locked(c, states, &req.draft_id, &sent, uid)
                        .await
                );
                self.sent.remove(&req.message_id, &p);
                res.states.extend(st.0);
                st.1?;
                res.server_copy = true;
                if req.mode == SENT_COPY_AUTO
                    && let Some(f) = &req.learned
                {
                    f(true);
                }
                self.filed_keywords(&req, &mut res).await?;
                return Ok(res);
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            tokio::time::sleep(SENT_POLL_INTERVAL.min(deadline - now)).await;
        }

        // No server copy in time: file the gateway's own, unless a sync round
        // bound the server's meanwhile (checked under the op lock, so no round
        // runs between the check and the filing), and let a late copy replace it.
        let mut server_copy = false;
        let st = locked_write!(self, c, states, {
            let uid = lock(&p).bound_uid;
            if uid != 0 {
                server_copy = true;
                return self
                    .take_over_locked(c, states, &req.draft_id, &sent, uid)
                    .await;
            }
            lock(&p).filing = true;
            self.file_own_locked(c, states, &req, &sent).await?;
            let own: Option<i64> = sqlx::query_scalar(
                    "SELECT uid FROM memberships WHERE email_id = ? AND mailbox_id = ? ORDER BY mailbox_id, uid LIMIT 1",
                )
                .bind(&req.draft_id)
                .bind(&sent.id)
                .fetch_optional(self.idx.db())
                .await
                .ok()
                .flatten();
            let Some(own) = own else {
                self.sent.remove(&req.message_id, &p);
                return Ok(());
            };
            let mut g = lock(&p);
            g.late = true;
            g.filing = false;
            g.our_uid = u32::try_from(own).unwrap_or_default();
            g.expires = Instant::now() + LATE_COPY_WINDOW;
            g.learned.clone_from(&req.learned);
            Ok(())
        });
        res.states.extend(st.0);
        if st.1.is_err() || server_copy {
            self.sent.remove(&req.message_id, &p);
        }
        st.1?;
        res.server_copy = server_copy;
        if req.mode == SENT_COPY_AUTO
            && let Some(f) = &req.learned
        {
            f(server_copy);
        }
        self.filed_keywords(&req, &mut res).await?;
        Ok(res)
    }

    async fn filed_keywords(
        &self,
        req: &FileSentRequest,
        res: &mut FileSentResult,
    ) -> Result<(), Error> {
        if req.add_keywords.is_empty() && req.remove_keywords.is_empty() {
            return Ok(());
        }
        let st = self
            .store_keywords(
                std::slice::from_ref(&req.draft_id),
                &req.add_keywords,
                &req.remove_keywords,
            )
            .await?;
        res.states.extend(st);
        Ok(())
    }

    /// Files the gateway's own copy: `own_copy` appended to Sent and bound to
    /// the draft's id (the delivered message differs from the draft), or the
    /// draft itself moved there.
    async fn file_own_locked(
        &self,
        c: &mut imapc::Client,
        states: &mut States,
        req: &FileSentRequest,
        sent: &IndexMailbox,
    ) -> Result<(), Error> {
        if let Some(own) = req.own_copy.as_ref().filter(|b| !b.is_empty()) {
            let au = c.append(&sent.name, &["\\Seen"], None, own).await?;
            if let Some(au) = au
                && (sent.uid_validity == 0 || au.uid_validity == sent.uid_validity)
            {
                return self
                    .take_over_locked(c, states, &req.draft_id, sent, au.uid)
                    .await;
            }
            // No APPENDUID: the appended copy is found by a later sync as a new
            // email; move the draft instead so the id stays.
            tracing::warn!(account = %self.cfg.account_id, email = %req.draft_id, "server gave no APPENDUID; filing the draft itself");
        }
        self.move_locked(c, states, std::slice::from_ref(&req.draft_id), &sent.id)
            .await
    }

    /// The newest UID that may be the draft's server copy: not yet in the
    /// index, or already bound to the draft. A message bound to another email
    /// is an older one with the same Message-ID.
    async fn newest_candidate(&self, sent_id: &str, draft_id: &str, mut uids: Vec<u32>) -> u32 {
        uids.sort_unstable();
        for &uid in uids.iter().rev() {
            match self.membership_at(sent_id, uid).await {
                None => return uid,
                Some(m) if m.email_id == draft_id => return uid,
                Some(_) => {}
            }
        }
        0
    }

    /// The UIDs of a folder's messages with a Message-ID.
    async fn search_message_id(&self, mailbox: &str, msg_id: &str) -> Result<Vec<u32>, Error> {
        with_conn!(self, c, {
            // A fresh SELECT, so messages delivered since the last one are visible.
            let sel = imapc::SelectOptions {
                read_only: true,
                ..imapc::SelectOptions::default()
            };
            c.select(mailbox, sel).await?;
            let set = c
                .search_uids(&[
                    imapc::Arg::atom("HEADER"),
                    imapc::Arg::atom("Message-ID"),
                    imapc::Arg::from(format!("<{msg_id}>")),
                ])
                .await?;
            Ok(set.0)
        })
    }

    /// Binds the server's Sent copy (`uid`) to the draft and deletes the
    /// draft, in one index commit. The op lock is held.
    async fn take_over_locked(
        &self,
        c: &mut imapc::Client,
        states: &mut States,
        draft_id: &str,
        sent: &IndexMailbox,
        uid: u32,
    ) -> Result<(), Error> {
        let current = self.membership_at(&sent.id, uid).await;
        if let Some(cur) = &current
            && cur.email_id != draft_id
        {
            return Err(rejected(
                "sent copy",
                missing(format!("uid {uid} belongs to another email")),
            ));
        }
        let mut meta = None;
        if current.is_none() {
            let sel = imapc::SelectOptions {
                read_only: true,
                ..imapc::SelectOptions::default()
            };
            c.select(&sent.name, sel).await?;
            let msgs = self.fetch_meta(c, &[uid]).await?;
            let Some(first) = msgs.into_iter().next() else {
                return Err(rejected("sent copy", missing("sent copy vanished")));
            };
            meta = Some(first);
        }
        let wher = self.locate(&[draft_id.to_owned()]).await?;
        let mut drafts: Vec<(String, Vec<u32>)> = Vec::new();
        for (mbox_id, list) in &wher {
            if *mbox_id == sent.id {
                continue;
            }
            let m = self.mailbox(mbox_id).await?;
            let uids = uids_of(list);
            expunge_uids(c, &m, &uids).await?;
            drafts.push((mbox_id.clone(), uids.0));
        }
        commit(&self.idx, states, async |tx: &mut Tx| {
            if let Some(meta) = &meta {
                let (mut e, _) = to_email(
                    &meta.msg,
                    &self.stable_key(&meta.msg),
                    &self.thread_key(&meta.msg),
                );
                e.preview.clone_from(&meta.preview);
                tx.bind(draft_id, &e, &sent.id, uid, meta.msg.mod_seq)
                    .await?;
            }
            for (mbox_id, uids) in &drafts {
                tx.remove_uids(mbox_id, uids).await?;
            }
            Ok(())
        })
        .await?;
        if !self.server_caps().uidplus {
            for (mbox_id, _) in &drafts {
                if let Ok(m) = self.mailbox(mbox_id).await {
                    self.resync(c, states, vec![m.name]).await?;
                }
            }
        }
        Ok(())
    }

    /// Sends a message to the upstream's own address and reports whether the
    /// server stored a copy in Sent within `wait`. The test message is deleted
    /// from Sent and the inbox afterwards.
    async fn test_sent_copy_now(&self, wait: Duration) -> Result<bool, Error> {
        let wait = if wait.is_zero() { SENT_COPY_WAIT } else { wait };
        let sent = self.role_mailbox("sent").await?;
        let inbox = self.role_mailbox("inbox").await.ok();
        let addr = self.cfg.email.clone();
        let domain = match addr.split_once('@') {
            Some((_, d)) if !d.is_empty() => d.to_owned(),
            _ => "gateway.invalid".to_owned(),
        };
        let mut rnd = [0u8; 12];
        let _ = getrandom::fill(&mut rnd);
        let msg_id = format!("sent-copy-test.{}@{domain}", hex::encode(rnd));
        let raw = format!(
            "From: <{addr}>\r\nTo: <{addr}>\r\n\
             Subject: czlmail gateway: sent mail check\r\n\
             Date: {}\r\n\
             Message-ID: <{msg_id}>\r\n\
             MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nAuto-Submitted: auto-generated\r\n\r\n\
             The czlmail gateway checks whether this mail server keeps a copy of sent mail.\r\n\
             This message is deleted automatically.\r\n",
            chrono::Utc::now().format("%a, %d %b %Y %H:%M:%S %z")
        );
        let out = Outgoing {
            mail_from: addr.clone(),
            rcpt_to: vec![addr.clone()],
            raw: raw.into_bytes(),
            message_id: msg_id.clone(),
            ..Outgoing::default()
        };
        if let Err(e) = self.send_smtp(&out).await {
            return Err(crate::service::upstream::classify("send", e));
        }
        let mut saved = false;
        let deadline = Instant::now() + wait;
        while !saved {
            saved = !self
                .search_message_id(&sent.name, &msg_id)
                .await?
                .is_empty();
            if saved || Instant::now() > deadline {
                break;
            }
            tokio::time::sleep(SENT_POLL_INTERVAL).await;
        }
        let mut boxes = vec![sent];
        boxes.extend(inbox);
        for m in &boxes {
            let uids = match self.search_message_id(&m.name, &msg_id).await {
                Ok(u) if !u.is_empty() => imapc::UidSet(u),
                _ => continue,
            };
            if let Err(e) = with_conn!(self, c, expunge_uids(c, m, &uids).await) {
                tracing::warn!(account = %self.cfg.account_id, mailbox = %m.name, err = %e, "delete sent-copy test message");
            }
        }
        Ok(saved)
    }
}

#[async_trait]
impl SentFiler for Upstream {
    /// Announces a draft about to be sent, so a sync round that imports the
    /// server's copy before `file_sent` runs binds it to the draft instead of
    /// creating a new email. Call `file_sent` (or the returned cancel)
    /// afterwards.
    fn prepare_sent(
        &self,
        draft_id: &str,
        sent_mailbox_id: &str,
        message_id: &str,
    ) -> Box<dyn FnOnce() + Send> {
        if message_id.is_empty() {
            return Box::new(|| {});
        }
        let p = Arc::new(Mutex::new(PendingSent {
            email_id: draft_id.to_owned(),
            sent_box: sent_mailbox_id.to_owned(),
            late: false,
            our_uid: 0,
            bound_uid: 0,
            expires: Instant::now() + pending_window(),
            learned: None,
            expunging: false,
            filing: false,
        }));
        self.sent.add(message_id, p.clone());
        let me = self.me.clone();
        let msg_id = message_id.to_owned();
        Box::new(move || {
            if let Some(u) = me.upgrade() {
                u.sent.remove(&msg_id, &p);
            }
        })
    }

    async fn file_sent(&self, req: FileSentRequest) -> Result<FileSentResult, Error> {
        self.file_sent_copy(req).await
    }
}

#[async_trait]
impl SentCopyTester for Upstream {
    async fn test_sent_copy(&self, wait: Duration) -> Result<bool, Error> {
        self.test_sent_copy_now(wait).await
    }
}
