//! Gmail's label model inside the IMAP engine. Only the pieces the generic
//! engine calls live here so far: label parsing and keywords (used for every
//! server), and the hooks a sync round and the writes call, which do nothing
//! unless the upstream is a Gmail one (`Upstream::gm`). The Gmail upstream
//! itself (labels as virtual mailboxes, X-GM-RAW search, the Gmail API) fills
//! in `GmailState` and the hooks.

use std::sync::atomic::{AtomicBool, Ordering};

use super::sync_folder::FolderDelta;
use super::{Upstream, message::header_text};
use crate::pkg::imapc;
use crate::service::mailindex::{self, IndexMailbox, Keywords, Tx};
use crate::service::upstream::Error;

/// Gmail labels as X-GM-LABELS shows them.
pub(super) const GM_INBOX: &str = "\\Inbox";
pub(super) const GM_SENT: &str = "\\Sent";
pub(super) const GM_DRAFT: &str = "\\Draft";
pub(super) const GM_STARRED: &str = "\\Starred";
pub(super) const GM_IMPORTANT: &str = "\\Important";
pub(super) const GM_TRASH: &str = "\\Trash";
pub(super) const GM_SPAM: &str = "\\Spam";

/// What a Gmail upstream keeps besides the IMAP engine.
#[derive(Debug, Default)]
pub(crate) struct GmailState {
    /// Asks the next round to re-read the labels of every All Mail message
    /// (LIST showed a label created, deleted or renamed).
    pub(super) relabel: AtomicBool,
}

/// Normalises a system label's case and maps \Drafts (the folder's
/// SPECIAL-USE attribute, which some clients send as a label) to \Draft (what
/// X-GM-LABELS shows): jmap-perl#125's third trap.
pub(super) fn canonical_label(l: &str) -> String {
    if !l.starts_with('\\') {
        return l.to_owned();
    }
    match l.to_lowercase().as_str() {
        "\\inbox" => GM_INBOX,
        "\\sent" => GM_SENT,
        "\\draft" | "\\drafts" => GM_DRAFT,
        "\\starred" | "\\flagged" => GM_STARRED,
        "\\important" => GM_IMPORTANT,
        "\\trash" => GM_TRASH,
        "\\spam" | "\\junk" => GM_SPAM,
        _ => return l.to_owned(),
    }
    .to_owned()
}

/// X-GM-LABELS of a fetched message; `None` when the item was not in the
/// response.
pub(super) fn gm_labels(m: &imapc::Message) -> Option<Vec<String>> {
    let v = m.extra.get("X-GM-LABELS")?;
    let mut labels: Vec<String> = Vec::new();
    for x in &v.list {
        let s = header_text(x.as_bytes());
        if s.is_empty() {
            continue;
        }
        let s = if s.starts_with('\\') {
            s
        } else {
            imapc::decode_mailbox(&s)
        };
        labels.push(canonical_label(&s));
    }
    // \Draft is also the message flag; trust either.
    if m.flags.iter().any(|f| f.eq_ignore_ascii_case("\\Draft"))
        && !labels.iter().any(|l| l == GM_DRAFT)
    {
        labels.push(GM_DRAFT.to_owned());
    }
    Some(labels)
}

/// Maps a fetched message's flags to keywords. Gmail may report a draft only
/// in X-GM-LABELS, without the \Draft flag (All Mail does), so the label sets
/// $draft too; without it a sent draft would stay in Drafts.
pub(super) fn msg_keywords(m: &imapc::Message) -> Keywords {
    let mut kw = mailindex::flags_to_keywords(&m.flags);
    if gm_labels(m).is_some_and(|l| l.iter().any(|x| x == GM_DRAFT)) {
        kw.set("$draft");
    }
    kw
}

/// Sorts a LIST entry for Gmail: a folder the engine syncs (All Mail, Trash,
/// Spam), a label mailbox, or nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct GmailEntry {
    pub(super) sync: bool,
    /// All Mail.
    pub(super) hidden: bool,
    /// Label mailboxes.
    pub(super) label: String,
    pub(super) role: String,
}

/// The kind of a Gmail LIST entry.
pub(super) fn classify_gmail(e: &imapc::ListEntry) -> Option<GmailEntry> {
    if e.has_attr("\\All") {
        return Some(GmailEntry {
            sync: true,
            hidden: true,
            role: "all".into(),
            ..GmailEntry::default()
        });
    }
    if e.has_attr("\\Trash") {
        return Some(GmailEntry {
            sync: true,
            role: "trash".into(),
            ..GmailEntry::default()
        });
    }
    if e.has_attr("\\Junk") {
        return Some(GmailEntry {
            sync: true,
            role: "junk".into(),
            ..GmailEntry::default()
        });
    }
    // Labels are the Gmail upstream's part.
    None
}

/// The label mailboxes of a Gmail transaction.
#[derive(Debug, Default)]
pub(super) struct LabelRows;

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
    pub(super) async fn label_rows_for(&self, _tx: &mut Tx) -> Result<Option<LabelRows>, Error> {
        Ok(self.gm.as_ref().map(|_| LabelRows))
    }

    /// Gives a newly placed Gmail message the mailboxes of its labels.
    pub(super) async fn place_labels(
        &self,
        _tx: &mut Tx,
        _lr: Option<&mut LabelRows>,
        _src: &IndexMailbox,
        _email_id: &str,
        _m: &imapc::Message,
    ) -> Result<(), Error> {
        Ok(())
    }

    /// Applies the labels of a folder's flag compare (Gmail).
    pub(super) async fn apply_flag_labels(
        &self,
        _tx: &mut Tx,
        d: &FolderDelta,
    ) -> Result<(), Error> {
        if self.gm.is_none() || !d.mbox.hidden {
            return Ok(());
        }
        let labelled = d.flags.iter().filter(|f| f.labels.is_some()).count();
        tracing::debug!(account = %self.cfg.account_id, labelled, "gmail label changes");
        Ok(())
    }

    /// Reconciles the label mailboxes with a Gmail LIST.
    pub(super) async fn reconcile_labels(
        &self,
        _tx: &mut Tx,
        _all: &[imapc::ListEntry],
        _kinds: &[Option<GmailEntry>],
        _all_mail_name: &str,
    ) -> Result<(), Error> {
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
