use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;

use super::Upstream;
use super::message::header_text;
use super::roles::{no_select, parent_name, sort_order};
use crate::pkg::imapc;
use crate::service::mailindex::{self, IndexMailbox, IndexMembership, Keywords, Tx};
use crate::service::upstream::Error;

/// Gmail labels as X-GM-LABELS shows them.
pub(super) const GM_INBOX: &str = "\\Inbox";
pub(super) const GM_SENT: &str = "\\Sent";
pub(super) const GM_DRAFT: &str = "\\Draft";
pub(super) const GM_STARRED: &str = "\\Starred";
pub(super) const GM_IMPORTANT: &str = "\\Important";
pub(super) const GM_TRASH: &str = "\\Trash";
pub(super) const GM_SPAM: &str = "\\Spam";

/// The last name segment of the virtual Archive mailbox; it sits under
/// Gmail's reserved [Gmail] prefix, where no user label can be.
const GM_ARCHIVE_LEAF: &str = "Archive";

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

/// Reports labels that are not mailboxes: \Starred is the $flagged keyword,
/// \Important and Gmail's categories / smart labels (^...) are hidden, \Trash
/// and \Spam are real folders.
pub(super) fn hidden_label(l: &str) -> bool {
    if [GM_STARRED, GM_IMPORTANT, GM_TRASH, GM_SPAM].contains(&l) {
        return true;
    }
    l.starts_with('^') || l.to_uppercase().starts_with("CATEGORY_")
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

/// One label as a STORE / SEARCH argument: system labels as atoms, user
/// labels as quoted strings (modified UTF-7), so "Work Projects" stays one
/// label: jmap-perl#125's second trap.
pub(super) fn label_arg(l: &str) -> imapc::Arg {
    if l.starts_with('\\') {
        imapc::Arg::atom(l)
    } else {
        imapc::Arg::mailbox(l)
    }
}

pub(super) fn label_args(labels: &[String]) -> Vec<imapc::Arg> {
    labels.iter().map(|l| label_arg(l)).collect()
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

impl GmailEntry {
    fn synced(role: &str, hidden: bool) -> Self {
        Self {
            sync: true,
            hidden,
            role: role.into(),
            ..Self::default()
        }
    }

    fn label(label: &str, role: &str) -> Self {
        Self {
            label: label.into(),
            role: role.into(),
            ..Self::default()
        }
    }
}

/// The kind of a Gmail LIST entry; `None` for folders that are neither synced
/// nor a label mailbox ([Gmail] itself, Starred, Important).
pub(super) fn classify_gmail(e: &imapc::ListEntry) -> Option<GmailEntry> {
    if e.has_attr("\\All") {
        return Some(GmailEntry::synced("all", true));
    }
    if e.has_attr("\\Trash") {
        return Some(GmailEntry::synced("trash", false));
    }
    if e.has_attr("\\Junk") {
        return Some(GmailEntry::synced("junk", false));
    }
    if no_select(e) || e.has_attr("\\Flagged") || e.has_attr("\\Important") {
        return None;
    }
    if e.name.eq_ignore_ascii_case("INBOX") {
        return Some(GmailEntry::label(GM_INBOX, "inbox"));
    }
    if e.has_attr("\\Sent") {
        return Some(GmailEntry::label(GM_SENT, "sent"));
    }
    if e.has_attr("\\Drafts") {
        return Some(GmailEntry::label(GM_DRAFT, "drafts"));
    }
    Some(GmailEntry::label(&e.name, ""))
}

/// The virtual mailboxes of a Gmail index.
#[derive(Debug, Default)]
pub(super) struct LabelRows {
    pub(super) by_label: HashMap<String, IndexMailbox>,
    pub(super) archive: Option<IndexMailbox>,
    pub(super) all_mail: Option<IndexMailbox>,
}

impl LabelRows {
    pub(super) fn from_rows(rows: impl IntoIterator<Item = IndexMailbox>) -> Self {
        let mut lr = Self::default();
        for m in rows {
            if m.hidden {
                lr.all_mail = Some(m);
            } else if m.virtual_ && m.label.is_empty() {
                lr.archive = Some(m);
            } else if m.virtual_ {
                lr.by_label.insert(m.label.clone(), m);
            }
        }
        lr
    }

    pub(super) async fn load(tx: &mut Tx) -> Result<Self, Error> {
        Ok(Self::from_rows(tx.mailboxes().await?))
    }

    /// Maps an All Mail message's labels to mailbox ids. A label LIST has not
    /// shown is skipped: it is hidden from IMAP in Gmail's settings, or new
    /// since the last LIST (then the next LIST adds it and relabels every
    /// message). No visible label means Archive.
    pub(super) fn mailboxes_for(&self, labels: &[String]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for l in labels {
            let l = canonical_label(l);
            if hidden_label(&l) {
                continue;
            }
            let Some(row) = self.by_label.get(&l) else {
                continue;
            };
            if !out.contains(&row.id) {
                out.push(row.id.clone());
            }
        }
        if out.is_empty()
            && let Some(a) = &self.archive
        {
            out.push(a.id.clone());
        }
        out
    }

    /// Adds a label mailbox under its parent label, if that exists.
    pub(super) async fn create(
        &mut self,
        tx: &mut Tx,
        label: &str,
        delim: &str,
        role: &str,
    ) -> Result<IndexMailbox, Error> {
        let mut m = IndexMailbox {
            name: label.to_owned(),
            delimiter: delim.to_owned(),
            role: role.to_owned(),
            sort_order: sort_order(role),
            virtual_: true,
            label: label.to_owned(),
            subscribed: true,
            attrs: "[]".into(),
            ..IndexMailbox::default()
        };
        if let Some(p) = self.by_label.get(parent_name(label, delim)) {
            m.parent_id.clone_from(&p.id);
        }
        tx.create_mailbox(&mut m).await?;
        self.by_label.insert(label.to_owned(), m.clone());
        Ok(m)
    }
}

impl Upstream {
    /// Gives an email the mailboxes of its labels (All Mail) or none (Trash,
    /// Spam: the folder membership is all).
    pub(super) async fn set_labels(
        &self,
        tx: &mut Tx,
        lr: &LabelRows,
        src: &IndexMailbox,
        email_id: &str,
        uid: u32,
        labels: &[String],
    ) -> Result<(), Error> {
        if !src.hidden {
            return Ok(tx.set_virtual(email_id, uid, &[]).await?);
        }
        let ids = lr.mailboxes_for(labels);
        Ok(tx.set_virtual(email_id, uid, &ids).await?)
    }

    /// Brings the label mailboxes in line with LIST: one per label folder,
    /// plus Archive. A label that is gone loses its mailbox; its emails stay
    /// (in All Mail) and land in Archive when it was their last label.
    pub(super) async fn reconcile_labels(
        &self,
        tx: &mut Tx,
        all: &[imapc::ListEntry],
        kinds: &[Option<GmailEntry>],
        all_mail_name: &str,
    ) -> Result<(), Error> {
        let mut changed = false;
        let res = self
            .reconcile_label_rows(tx, all, kinds, all_mail_name, &mut changed)
            .await;
        // A label appeared or went (also a rename in Gmail's web UI): Gmail
        // does not bump the messages' MODSEQ for that, so re-read every label.
        if changed
            && tx.ready()
            && let Some(g) = &self.gm
        {
            g.relabel.store(true, Ordering::SeqCst);
        }
        res
    }

    async fn reconcile_label_rows(
        &self,
        tx: &mut Tx,
        all: &[imapc::ListEntry],
        kinds: &[Option<GmailEntry>],
        all_mail_name: &str,
        changed: &mut bool,
    ) -> Result<(), Error> {
        let mut lr = LabelRows::load(tx).await?;
        let mut list: Vec<(&imapc::ListEntry, &GmailEntry)> = all
            .iter()
            .zip(kinds)
            .filter_map(|(e, k)| k.as_ref().filter(|k| !k.label.is_empty()).map(|k| (e, k)))
            .collect();
        // Parents first, so children find them.
        list.sort_by(|a, b| a.0.name.cmp(&b.0.name));
        let mut seen: HashSet<String> = HashSet::new();
        for (e, k) in list {
            seen.insert(k.label.clone());
            if !lr.by_label.contains_key(&k.label) {
                lr.create(tx, &k.label, &e.delimiter, &k.role).await?;
                *changed = true;
            }
            let mut parent = String::new();
            if k.role.is_empty()
                && let Some(p) = lr.by_label.get(parent_name(&e.name, &e.delimiter))
            {
                parent.clone_from(&p.id);
            }
            let Some(row) = lr.by_label.get_mut(&k.label) else {
                continue;
            };
            let before = row.clone();
            row.name.clone_from(&e.name);
            row.delimiter.clone_from(&e.delimiter);
            row.role.clone_from(&k.role);
            row.parent_id = parent;
            row.attrs = mailindex::encode_json(&e.attrs);
            row.sort_order = sort_order(&k.role);
            if before != *row {
                let visible = before.name != row.name
                    || before.parent_id != row.parent_id
                    || before.role != row.role;
                tx.update_mailbox(row, visible).await?;
            }
        }
        if lr.archive.is_none() {
            let name = match all_mail_name.rfind('/') {
                Some(i) if i > 0 => format!("{}{GM_ARCHIVE_LEAF}", &all_mail_name[..=i]),
                _ => GM_ARCHIVE_LEAF.to_owned(),
            };
            let mut m = IndexMailbox {
                name,
                delimiter: "/".into(),
                role: "archive".into(),
                sort_order: sort_order("archive"),
                virtual_: true,
                subscribed: true,
                attrs: "[]".into(),
                ..IndexMailbox::default()
            };
            tx.create_mailbox(&mut m).await?;
            lr.archive = Some(m);
        }
        let mut gone: Vec<String> = lr
            .by_label
            .keys()
            .filter(|l| !seen.contains(*l))
            .cloned()
            .collect();
        gone.sort();
        for label in gone {
            self.drop_label_row(tx, &mut lr, &label).await?;
            *changed = true;
        }
        Ok(())
    }

    /// Removes a label mailbox; emails it leaves without a visible label go to
    /// Archive.
    pub(super) async fn drop_label_row(
        &self,
        tx: &mut Tx,
        lr: &mut LabelRows,
        label: &str,
    ) -> Result<(), Error> {
        let Some(row) = lr.by_label.remove(label) else {
            return Ok(());
        };
        let rows = sqlx::query("SELECT * FROM memberships WHERE mailbox_id = ?")
            .bind(&row.id)
            .fetch_all(&mut *tx.db())
            .await?;
        let ms = rows
            .iter()
            .map(IndexMembership::from_row)
            .collect::<Result<Vec<_>, _>>()?;
        // Emails still in All Mail are kept and logged as updated.
        tx.destroy_mailbox(&row.id).await?;
        for m in ms {
            let cur = tx.virtual_mailboxes(&m.email_id).await?;
            if cur.is_empty()
                && let Some(a) = &lr.archive
            {
                tx.set_virtual(&m.email_id, m.uid, std::slice::from_ref(&a.id))
                    .await?;
            }
        }
        Ok(())
    }
}
