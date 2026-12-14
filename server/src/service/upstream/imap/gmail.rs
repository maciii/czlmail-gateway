//! Gmail is read over IMAP with XOAUTH2 and the X-GM-EXT-1 extension, and
//! sends through the Gmail API.
//!
//! Only [Gmail]/All Mail, Trash and Spam are synced as folders. All Mail is a
//! hidden mailbox row; every other Gmail folder is a label and becomes a
//! virtual mailbox whose memberships come from the X-GM-LABELS of All Mail's
//! messages (one email, several mailboxes). Messages without a visible label
//! are in the virtual Archive mailbox. Ids: X-GM-MSGID (stable across labels
//! and Trash), threads: X-GM-THRID. \Starred is the \Flagged flag, so the
//! $flagged keyword.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::io::AsyncWrite;
use tokio_util::sync::CancellationToken;

use super::gmail_api::GmailApi;
use super::gmail_labels::{LabelRows, gm_labels};
use super::sync_folder::FolderDelta;
use super::{Dialect, Options, Upstream, build};
use crate::pkg::imapc;
use crate::service::mailindex::{IndexMailbox, States, Store, Tx};
use crate::service::upstream::{
    self as up, Capabilities, Config, Error, Hint, Identity, IdentitySource, MailboxSetter,
    MessageSender, SearchFilter, SearchQuery, SendOptions, SendResult, Sender, SentCopyTester,
    SentFiler, SyncOutcome, SyncRequest, TextSearcher,
};

/// What a Gmail upstream keeps inside the IMAP engine.
#[derive(Debug, Default)]
pub(crate) struct GmailState {
    /// Asks the next round to re-read the labels of every All Mail message
    /// (LIST showed a label created, deleted or renamed).
    pub(super) relabel: AtomicBool,
}

/// A Gmail upstream: the IMAP engine with Gmail's label model, plus the
/// optional capabilities (several mailboxes per email, X-GM-RAW search,
/// sending and identities through the Gmail API).
pub struct Gmail {
    pub(super) u: Arc<Upstream>,
    pub(super) api: GmailApi,
    /// settings.sendAs.list and when it was read; the lock is held during a
    /// refresh, so concurrent readers wait for one call.
    pub(super) identities: tokio::sync::Mutex<Option<(Vec<Identity>, DateTime<Utc>)>>,
}

/// A Gmail upstream over `idx`. `cfg.access_token` signs in; `cfg.api_base`
/// is the Gmail API root.
pub fn new_gmail(cfg: Config, idx: Arc<Store>, mut opts: Options) -> Arc<Gmail> {
    opts.dialect = Dialect {
        fetch_items: vec![
            "X-GM-MSGID".into(),
            "X-GM-THRID".into(),
            "X-GM-LABELS".into(),
        ],
        stable_key: Some(Arc::new(|m: &imapc::Message| gm_key(m, "X-GM-MSGID"))),
        thread_key: Some(Arc::new(|m: &imapc::Message| gm_key(m, "X-GM-THRID"))),
        ..Dialect::default()
    };
    let api = GmailApi::new(&cfg);
    let u = build(cfg, idx, opts, Some(GmailState::default()));
    Arc::new(Gmail {
        u,
        api,
        identities: tokio::sync::Mutex::new(None),
    })
}

/// The `upstream::Factory` of the gmail kind.
pub fn factory(cfg: Config, idx: Arc<Store>) -> Result<Arc<dyn up::Upstream>, Error> {
    Ok(new_gmail(cfg, idx, Options::default()))
}

/// "gm:<decimal X-GM-MSGID>" (or THRID), "" when the item is missing.
pub(super) fn gm_key(m: &imapc::Message, item: &str) -> String {
    let Some(v) = m.extra.get(item) else {
        return String::new();
    };
    if v.kind == imapc::Kind::Number {
        return format!("gm:{}", v.num);
    }
    let s = v.string();
    if s.is_empty() {
        return String::new();
    }
    format!("gm:{s}")
}

impl Gmail {
    /// The IMAP engine underneath.
    pub fn upstream(&self) -> &Arc<Upstream> {
        &self.u
    }
}

impl Upstream {
    /// The items of a flag compare; Gmail adds the labels.
    pub(super) fn flag_items(&self, base: &[&str]) -> Vec<String> {
        let mut out: Vec<String> = base.iter().map(|s| (*s).to_owned()).collect();
        if self.gm.is_some() {
            out.push("X-GM-LABELS".into());
        }
        out
    }

    /// The label mailboxes for a Gmail transaction (`None` otherwise).
    pub(super) async fn label_rows_for(&self, tx: &mut Tx) -> Result<Option<LabelRows>, Error> {
        if self.gm.is_none() {
            return Ok(None);
        }
        Ok(Some(LabelRows::load(tx).await?))
    }

    /// Gives a newly placed Gmail message the mailboxes of its labels.
    pub(super) async fn place_labels(
        &self,
        tx: &mut Tx,
        lr: Option<&mut LabelRows>,
        src: &IndexMailbox,
        email_id: &str,
        m: &imapc::Message,
    ) -> Result<(), Error> {
        let Some(lr) = lr else {
            return Ok(());
        };
        let labels = gm_labels(m).unwrap_or_default();
        if src.hidden {
            // Back in All Mail (restored outside the gateway): the labels
            // remembered for an undo are moot.
            tx.set_trash_labels(email_id, None).await?;
        }
        self.set_labels(tx, lr, src, email_id, m.uid, &labels).await
    }

    /// Applies the labels of a folder's flag compare (Gmail).
    pub(super) async fn apply_flag_labels(
        &self,
        tx: &mut Tx,
        d: &FolderDelta,
    ) -> Result<(), Error> {
        if self.gm.is_none() || !d.mbox.hidden {
            return Ok(());
        }
        let lr = LabelRows::load(tx).await?;
        for f in &d.flags {
            let (Some(info), Some(labels)) = (d.known.get(&f.uid), &f.labels) else {
                continue;
            };
            self.set_labels(tx, &lr, &d.mbox, &info.email_id, f.uid, labels)
                .await?;
        }
        Ok(())
    }

    /// Whether this round re-reads every label of All Mail.
    pub(super) fn relabelling(&self, m: &IndexMailbox) -> bool {
        self.gm
            .as_ref()
            .is_some_and(|g| m.hidden && g.relabel.load(Ordering::SeqCst))
    }

    /// A round that re-read every label is done.
    pub(super) fn relabelled(&self) {
        if let Some(g) = &self.gm {
            g.relabel.store(false, Ordering::SeqCst);
        }
    }

    /// The folder IDLE watches: INBOX, or All Mail on Gmail (a label change
    /// anywhere shows up there).
    pub(super) async fn watch_folder(&self) -> String {
        if self.gm.is_some()
            && let Some(m) = self.gm_folder("all").await
        {
            return m.name;
        }
        "INBOX".to_owned()
    }

    /// The synced Gmail folder of a role (all, trash, junk).
    pub(super) async fn gm_folder(&self, role: &str) -> Option<IndexMailbox> {
        let row = sqlx::query(
            "SELECT * FROM mailboxes WHERE role = ? AND \"virtual\" = ? ORDER BY id LIMIT 1",
        )
        .bind(role)
        .bind(false)
        .fetch_optional(self.idx.db())
        .await
        .ok()??;
        IndexMailbox::from_row(&row).ok()
    }
}

#[async_trait]
impl up::Upstream for Gmail {
    async fn probe(&self) -> Result<Capabilities, Error> {
        up::Upstream::probe(&*self.u).await
    }

    async fn sync(&self, req: SyncRequest) -> SyncOutcome {
        self.u.sync_round(req).await
    }

    async fn watch(
        &self,
        stop: &CancellationToken,
        hint: &(dyn Fn(Hint) + Send + Sync),
    ) -> Result<(), Error> {
        self.u.watch_changes(stop, hint).await
    }

    fn index(&self) -> &Arc<Store> {
        &self.u.idx
    }

    async fn fetch_raw(
        &self,
        email_id: &str,
        w: &mut (dyn AsyncWrite + Unpin + Send),
    ) -> Result<(), Error> {
        self.u.fetch_part(email_id, "", w).await
    }

    async fn fetch_section(
        &self,
        email_id: &str,
        section: &str,
        w: &mut (dyn AsyncWrite + Unpin + Send),
    ) -> Result<(), Error> {
        self.u.fetch_part(email_id, section, w).await
    }

    /// On Gmail one X-GM-RAW search covers every folder (the caller
    /// intersects with the mailbox).
    async fn search(&self, _mailbox_id: &str, q: &SearchQuery) -> Result<Vec<String>, Error> {
        self.search_text_all(&up::search_filter_of(q)).await
    }

    async fn set_keywords(
        &self,
        email_ids: &[String],
        add: &[String],
        remove: &[String],
    ) -> Result<States, Error> {
        self.u.store_keywords(email_ids, add, remove).await
    }

    async fn move_emails(
        &self,
        email_ids: &[String],
        to_mailbox_id: &str,
    ) -> Result<States, Error> {
        self.move_to(email_ids, to_mailbox_id).await
    }

    async fn copy_emails(
        &self,
        email_ids: &[String],
        to_mailbox_id: &str,
    ) -> Result<(Vec<String>, States), Error> {
        self.copy_to(email_ids, to_mailbox_id).await
    }

    async fn append(
        &self,
        mailbox_id: &str,
        raw: &[u8],
        keywords: &[String],
        received_at: Option<DateTime<Utc>>,
    ) -> Result<(String, States), Error> {
        self.append_message(mailbox_id, raw, keywords, received_at)
            .await
    }

    async fn destroy(&self, email_ids: &[String]) -> Result<States, Error> {
        self.destroy_emails(email_ids).await
    }

    async fn create_mailbox(&self, parent_id: &str, name: &str) -> Result<(String, States), Error> {
        self.create_label(parent_id, name).await
    }

    async fn rename_mailbox(
        &self,
        mailbox_id: &str,
        parent_id: &str,
        name: &str,
    ) -> Result<States, Error> {
        self.rename_label(mailbox_id, parent_id, name).await
    }

    async fn delete_mailbox(&self, mailbox_id: &str) -> Result<States, Error> {
        self.delete_label(mailbox_id).await
    }

    fn close(&self) {
        self.u.close_all();
    }

    fn as_mailbox_setter(&self) -> Option<&dyn MailboxSetter> {
        Some(self)
    }

    fn as_text_searcher(&self) -> Option<&dyn TextSearcher> {
        Some(self)
    }

    fn as_message_sender(&self) -> Option<&dyn MessageSender> {
        Some(self)
    }

    fn as_identity_source(&self) -> Option<&dyn IdentitySource> {
        Some(self)
    }

    fn as_sender(&self) -> Option<&dyn Sender> {
        Some(&*self.u)
    }

    fn as_sent_filer(&self) -> Option<&dyn SentFiler> {
        Some(&*self.u)
    }

    fn as_sent_copy_tester(&self) -> Option<&dyn SentCopyTester> {
        Some(&*self.u)
    }
}

#[async_trait]
impl MailboxSetter for Gmail {
    async fn set_mailboxes(
        &self,
        email_ids: &[String],
        add: &[String],
        remove: &[String],
    ) -> Result<States, Error> {
        self.set_labels_of(email_ids, add, remove).await
    }
}

#[async_trait]
impl TextSearcher for Gmail {
    async fn search_text(&self, f: &SearchFilter) -> Result<Vec<String>, Error> {
        self.search_text_all(f).await
    }
}

#[async_trait]
impl MessageSender for Gmail {
    async fn send_message(&self, raw: &[u8], opts: &SendOptions) -> Result<SendResult, Error> {
        self.send_via_api(raw, opts).await
    }
}

#[async_trait]
impl IdentitySource for Gmail {
    async fn identities(&self) -> Result<Vec<Identity>, Error> {
        self.send_as_identities().await
    }
}
