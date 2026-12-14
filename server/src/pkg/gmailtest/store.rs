use std::collections::{BTreeMap, BTreeSet, HashMap};

use bytes::Bytes;
use chrono::{DateTime, FixedOffset};

use super::header::read_header;

/// System labels as X-GM-LABELS shows them.
pub const LABEL_INBOX: &str = r"\Inbox";
pub const LABEL_SENT: &str = r"\Sent";
pub const LABEL_IMPORTANT: &str = r"\Important";
pub const LABEL_TRASH: &str = r"\Trash";
pub const LABEL_SPAM: &str = r"\Spam";
/// The \Flagged message flag seen as a label.
pub const LABEL_STARRED: &str = r"\Starred";
/// The \Draft message flag seen as a label.
pub const LABEL_DRAFT: &str = r"\Draft";

/// Folder names of the Gmail system folders (English UI).
pub const INBOX: &str = "INBOX";
pub const ALL_MAIL: &str = "[Gmail]/All Mail";
pub const DRAFTS: &str = "[Gmail]/Drafts";
pub const IMPORTANT: &str = "[Gmail]/Important";
pub const SENT_MAIL: &str = "[Gmail]/Sent Mail";
pub const SPAM: &str = "[Gmail]/Spam";
pub const STARRED: &str = "[Gmail]/Starred";
pub const TRASH: &str = "[Gmail]/Trash";
pub(super) const GMAIL_ROOT: &str = "[Gmail]";

pub(super) const FLAG_SEEN: &str = r"\Seen";
pub(super) const FLAG_FLAGGED: &str = r"\Flagged";
pub(super) const FLAG_DELETED: &str = r"\Deleted";
pub(super) const FLAG_DRAFT: &str = r"\Draft";

const SYSTEM_LABELS: [&str; 7] = [
    LABEL_INBOX,
    LABEL_SENT,
    LABEL_IMPORTANT,
    LABEL_TRASH,
    LABEL_SPAM,
    LABEL_STARRED,
    LABEL_DRAFT,
];

/// One message of the account as it was when the snapshot was taken. A
/// message is identified by its X-GM-MSGID: two snapshots of the same message
/// compare equal even when its MODSEQ moved on. Change messages through
/// [`super::Server`] methods so folders and IDLE stay in sync.
#[derive(Clone, Debug)]
pub struct Message {
    pub gm_msg_id: u64,
    pub gm_thr_id: u64,
    pub raw: Bytes,
    pub internal_date: DateTime<FixedOffset>,
    pub mod_seq: u64,
}

impl PartialEq for Message {
    fn eq(&self, other: &Self) -> bool {
        self.gm_msg_id == other.gm_msg_id
    }
}

impl Eq for Message {}

/// A message in the store.
pub(super) struct Msg {
    pub(super) gm_msg_id: u64,
    pub(super) gm_thr_id: u64,
    pub(super) raw: Bytes,
    pub(super) internal_date: DateTime<FixedOffset>,
    pub(super) mod_seq: u64,
    /// IMAP flags; \Flagged and \Draft double as the \Starred and \Draft labels.
    pub(super) flags: BTreeSet<String>,
    /// Labels other than \Starred and \Draft.
    pub(super) labels: BTreeSet<String>,
    /// Message-ID header, for threading.
    pub(super) msg_id: String,
}

impl Msg {
    pub(super) fn snapshot(&self) -> Message {
        Message {
            gm_msg_id: self.gm_msg_id,
            gm_thr_id: self.gm_thr_id,
            raw: self.raw.clone(),
            internal_date: self.internal_date,
            mod_seq: self.mod_seq,
        }
    }

    /// The IMAP flags, sorted.
    pub(super) fn flags(&self) -> Vec<String> {
        self.flags.iter().cloned().collect()
    }

    pub(super) fn has_flag(&self, f: &str) -> bool {
        self.flags.contains(f)
    }

    pub(super) fn has_label(&self, l: &str) -> bool {
        self.labels.contains(l)
    }

    /// X-GM-LABELS as Gmail shows them, sorted.
    pub(super) fn labels(&self) -> Vec<String> {
        let mut out: Vec<String> = self.labels.iter().cloned().collect();
        if self.has_flag(FLAG_FLAGGED) {
            out.push(LABEL_STARRED.to_owned());
        }
        if self.has_flag(FLAG_DRAFT) {
            out.push(LABEL_DRAFT.to_owned());
        }
        out.sort();
        out
    }

    fn trash_or_spam(&self) -> bool {
        self.has_label(LABEL_TRASH) || self.has_label(LABEL_SPAM)
    }
}

/// Which messages a folder shows, and what COPY into / EXPUNGE from it does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// `[Gmail]`, which holds no messages.
    NoSelect,
    /// A folder over one label: INBOX, Important, Sent Mail, user labels.
    Label(String),
    AllMail,
    Drafts,
    Spam,
    Starred,
    Trash,
}

/// A view over the labels with its own UID numbering.
pub(super) struct Folder {
    /// Stable handle that survives RENAME.
    pub(super) key: u64,
    pub(super) name: String,
    /// Special-use attributes.
    pub(super) attrs: Vec<&'static str>,
    /// MAILBOXID.
    pub(super) id: String,
    pub(super) system: bool,
    pub(super) kind: Kind,
    pub(super) uidv: u32,
    pub(super) uid_next: u32,
    /// Ascending.
    pub(super) uids: Vec<u32>,
    pub(super) by_uid: HashMap<u32, u64>,
    pub(super) uid_of: HashMap<u64, u32>,
    /// Highest modseq of anything that happened in this folder.
    pub(super) modseq: u64,
}

impl Folder {
    pub(super) fn selectable(&self) -> bool {
        self.kind != Kind::NoSelect
    }

    fn reset(&mut self, uidv: u32) {
        self.uidv = uidv;
        self.uid_next = 1;
        self.uids.clear();
        self.by_uid.clear();
        self.uid_of.clear();
        self.id = format!("F{uidv:08x}");
    }

    pub(super) fn max_uid(&self) -> u32 {
        self.uids.last().copied().unwrap_or(0)
    }

    fn matches(&self, m: &Msg) -> bool {
        match &self.kind {
            Kind::NoSelect => false,
            Kind::Label(l) => m.has_label(l) && !m.trash_or_spam(),
            Kind::AllMail => !m.trash_or_spam(),
            Kind::Drafts => m.has_flag(FLAG_DRAFT) && !m.has_label(LABEL_TRASH),
            Kind::Spam => m.has_label(LABEL_SPAM),
            Kind::Starred => m.has_flag(FLAG_FLAGGED) && !m.trash_or_spam(),
            Kind::Trash => m.has_label(LABEL_TRASH),
        }
    }
}

/// COPY / APPEND into a folder of `kind`.
pub(super) fn folder_add(kind: &Kind, m: &mut Msg) {
    match kind {
        Kind::NoSelect | Kind::AllMail => {}
        Kind::Label(l) => {
            m.labels.insert(l.clone());
        }
        Kind::Drafts => {
            m.flags.insert(FLAG_DRAFT.to_owned());
        }
        Kind::Spam => {
            m.labels.insert(LABEL_SPAM.to_owned());
            m.labels.remove(LABEL_TRASH);
        }
        Kind::Starred => {
            m.flags.insert(FLAG_FLAGGED.to_owned());
        }
        Kind::Trash => trash(m),
    }
}

fn trash(m: &mut Msg) {
    m.labels.insert(LABEL_TRASH.to_owned());
    m.labels.remove(LABEL_SPAM);
}

/// The account state, guarded by the server's mutex.
pub(super) struct State {
    /// Keyed by X-GM-MSGID, which grows with arrival order.
    pub(super) msgs: BTreeMap<u64, Msg>,
    pub(super) folders: Vec<Folder>,
    pub(super) modseq: u64,
    next_gm_id: u64,
    next_uidv: u32,
    next_key: u64,
    /// Bumped on every change; IDLE sessions wait on it.
    pub(super) changed: tokio::sync::watch::Sender<()>,
}

impl State {
    pub(super) fn new() -> Self {
        let mut st = State {
            msgs: BTreeMap::new(),
            folders: Vec::new(),
            modseq: 1,
            next_gm_id: 1_795_000_000_000_000_001,
            next_uidv: 1,
            next_key: 1,
            changed: tokio::sync::watch::Sender::new(()),
        };
        let system: [(&str, Kind, &[&'static str]); 9] = [
            (INBOX, Kind::Label(LABEL_INBOX.to_owned()), &[]),
            (GMAIL_ROOT, Kind::NoSelect, &[r"\Noselect"]),
            (ALL_MAIL, Kind::AllMail, &[r"\All"]),
            (DRAFTS, Kind::Drafts, &[r"\Drafts"]),
            (
                IMPORTANT,
                Kind::Label(LABEL_IMPORTANT.to_owned()),
                &[r"\Important"],
            ),
            (SENT_MAIL, Kind::Label(LABEL_SENT.to_owned()), &[r"\Sent"]),
            (SPAM, Kind::Spam, &[r"\Junk"]),
            (STARRED, Kind::Starred, &[r"\Flagged"]),
            (TRASH, Kind::Trash, &[r"\Trash"]),
        ];
        for (name, kind, attrs) in system {
            st.push_folder(name, kind, attrs.to_vec(), true);
        }
        st
    }

    fn push_folder(&mut self, name: &str, kind: Kind, attrs: Vec<&'static str>, system: bool) {
        let mut f = Folder {
            key: self.next_key,
            name: name.to_owned(),
            attrs,
            id: String::new(),
            system,
            kind,
            uidv: 0,
            uid_next: 1,
            uids: Vec::new(),
            by_uid: HashMap::new(),
            uid_of: HashMap::new(),
            modseq: 0,
        };
        self.next_key += 1;
        f.reset(self.next_uidv);
        self.next_uidv += 1;
        self.folders.push(f);
    }

    /// Renumbers folder idx under a fresh UIDVALIDITY.
    pub(super) fn reset_uid_validity(&mut self, idx: usize) {
        let uidv = self.next_uidv;
        self.next_uidv += 1;
        if let Some(f) = self.folders.get_mut(idx) {
            f.reset(uidv);
        }
    }

    pub(super) fn new_user_folder(&mut self, name: &str) {
        self.push_folder(name, Kind::Label(name.to_owned()), Vec::new(), false);
    }

    /// The index of the folder called name (INBOX in any case).
    pub(super) fn folder_index(&self, name: &str) -> Option<usize> {
        let name = if name.eq_ignore_ascii_case(INBOX) {
            INBOX
        } else {
            name
        };
        self.folders.iter().position(|f| f.name == name)
    }

    pub(super) fn folder(&self, name: &str) -> Option<&Folder> {
        self.folder_index(name).and_then(|i| self.folders.get(i))
    }

    pub(super) fn folder_by_key(&self, key: u64) -> Option<&Folder> {
        self.folders.iter().find(|f| f.key == key)
    }

    pub(super) fn ensure_label_folder(&mut self, label: &str) {
        if SYSTEM_LABELS.contains(&label) {
            return;
        }
        if self.folder_index(label).is_none() {
            self.new_user_folder(label);
        }
    }

    /// Adds a message (APPEND, Gmail API send) into folder idx and returns its id.
    pub(super) fn insert(
        &mut self,
        idx: usize,
        raw: &[u8],
        flags: &[String],
        date: DateTime<FixedOffset>,
    ) -> u64 {
        let id = self.next_gm_id;
        self.next_gm_id += 1;
        let mut m = Msg {
            gm_msg_id: id,
            gm_thr_id: id,
            raw: Bytes::copy_from_slice(raw),
            internal_date: date,
            mod_seq: 0,
            flags: BTreeSet::new(),
            labels: BTreeSet::new(),
            msg_id: String::new(),
        };
        for fl in flags {
            if !fl.eq_ignore_ascii_case(r"\Recent") {
                m.flags.insert(canonical_flag(fl));
            }
        }
        m.gm_thr_id = self.thread_for(&mut m);
        if let Some(f) = self.folders.get(idx) {
            folder_add(&f.kind, &mut m);
        }
        self.msgs.insert(id, m);
        self.touch(id);
        id
    }

    /// Joins m to the thread of a message it references, Gmail-style.
    fn thread_for(&self, m: &mut Msg) -> u64 {
        let Some(h) = read_header(&m.raw) else {
            return m.gm_msg_id;
        };
        m.msg_id = h.get("Message-Id").trim().to_owned();
        let refs = format!("{} {}", h.get("References"), h.get("In-Reply-To"));
        for r in refs.split_ascii_whitespace() {
            if let Some(other) = self
                .msgs
                .values()
                .find(|o| !o.msg_id.is_empty() && o.msg_id == r)
            {
                return other.gm_thr_id;
            }
        }
        m.gm_msg_id
    }

    /// Removes a message from the account.
    pub(super) fn delete(&mut self, id: u64) {
        self.msgs.remove(&id);
        self.modseq += 1;
    }

    /// Records that message id changed.
    pub(super) fn touch(&mut self, id: u64) {
        self.modseq += 1;
        if let Some(m) = self.msgs.get_mut(&id) {
            m.mod_seq = self.modseq;
        }
    }

    /// MOVE out of / EXPUNGE from a folder of `kind`.
    pub(super) fn folder_remove(&mut self, kind: &Kind, id: u64) {
        match kind {
            Kind::Spam | Kind::Trash => self.delete(id),
            _ => {
                if let Some(m) = self.msgs.get_mut(&id) {
                    match kind {
                        Kind::Label(l) => {
                            m.labels.remove(l);
                        }
                        Kind::AllMail => trash(m),
                        Kind::Drafts => {
                            m.flags.remove(FLAG_DRAFT);
                        }
                        Kind::Starred => {
                            m.flags.remove(FLAG_FLAGGED);
                        }
                        Kind::NoSelect | Kind::Spam | Kind::Trash => {}
                    }
                }
            }
        }
    }

    /// Brings every folder's UID list in line with the labels, assigning new
    /// UIDs to messages that joined a folder, and wakes IDLE sessions.
    pub(super) fn sync(&mut self) {
        let mut folders = std::mem::take(&mut self.folders);
        for f in &mut folders {
            if !f.selectable() {
                continue;
            }
            let mut keep = Vec::with_capacity(f.uids.len());
            for &uid in &f.uids {
                let id = f.by_uid.get(&uid).copied().unwrap_or_default();
                if let Some(m) = self.msgs.get(&id).filter(|m| f.matches(m)) {
                    keep.push(uid);
                    f.modseq = f.modseq.max(m.mod_seq);
                    continue;
                }
                f.by_uid.remove(&uid);
                f.uid_of.remove(&id);
                self.modseq += 1;
                f.modseq = self.modseq;
            }
            f.uids = keep;
            for m in self.msgs.values() {
                // arrival order
                if f.uid_of.contains_key(&m.gm_msg_id) || !f.matches(m) {
                    continue;
                }
                let uid = f.uid_next;
                f.uid_next += 1;
                f.uids.push(uid);
                f.by_uid.insert(uid, m.gm_msg_id);
                f.uid_of.insert(m.gm_msg_id, uid);
                f.modseq = f.modseq.max(m.mod_seq);
            }
        }
        self.folders = folders;
        self.changed.send_replace(());
    }
}

pub(super) fn canonical_flag(f: &str) -> String {
    for sys in [
        r"\Seen",
        r"\Answered",
        FLAG_FLAGGED,
        FLAG_DELETED,
        FLAG_DRAFT,
    ] {
        if f.eq_ignore_ascii_case(sys) {
            return sys.to_owned();
        }
    }
    f.to_owned()
}

/// Maps the system labels case-insensitively, as Gmail does.
pub(super) fn canonical_label(l: &str) -> String {
    for sys in SYSTEM_LABELS {
        if l.eq_ignore_ascii_case(sys) {
            return sys.to_owned();
        }
    }
    if l.eq_ignore_ascii_case(INBOX) {
        return LABEL_INBOX.to_owned();
    }
    l.to_owned()
}

/// Adds or removes one label, including the flag-backed ones.
pub(super) fn set_label(m: &mut Msg, label: &str, on: bool) {
    let label = canonical_label(label);
    match label.as_str() {
        LABEL_STARRED => set_flag(m, FLAG_FLAGGED, on),
        LABEL_DRAFT => set_flag(m, FLAG_DRAFT, on),
        _ => {
            if on {
                m.labels.insert(label);
            } else {
                m.labels.remove(&label);
            }
        }
    }
}

pub(super) fn set_flag(m: &mut Msg, flag: &str, on: bool) {
    if on {
        m.flags.insert(flag.to_owned());
    } else {
        m.flags.remove(flag);
    }
}
