//! Gmail writes. Mailbox changes map to labels: adding a label mailbox is
//! +X-GM-LABELS, removing one -X-GM-LABELS, Archive means "without \Inbox",
//! Trash and Spam are real moves. Moving to Trash remembers the email's
//! labels, so leaving Trash again restores them.

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Utc};

use super::gmail::{Gmail, gm_key};
use super::gmail_labels::{GM_INBOX, LabelRows, gm_labels, label_args, msg_keywords};
use super::message::first_id;
use super::sync::commit;
use super::write::{Refused, flags_of, header_value, missing, rejected, select_rw};
use crate::pkg::imapc;
use crate::service::mailindex::{self, IndexMailbox, IndexMembership, States, Tx};
use crate::service::upstream::Error;

/// An email with where it is.
#[derive(Clone, Debug, Default)]
pub(super) struct GmEmail {
    pub(super) id: String,
    /// X-GM-MSGID, decimal.
    pub(super) msg_id: String,
    /// The synced folder (mailbox id) the email is in.
    pub(super) src: String,
    pub(super) uid: u32,
    /// Current visible labels (All Mail only).
    pub(super) labels: Vec<String>,
    /// Labels remembered when the gateway trashed it.
    pub(super) trashed: Vec<String>,
}

/// The mailbox rows of a Gmail index.
pub(super) struct GmMailboxes {
    pub(super) lr: LabelRows,
    pub(super) all: IndexMailbox,
    pub(super) trash: IndexMailbox,
    pub(super) spam: Option<IndexMailbox>,
    pub(super) by_id: HashMap<String, IndexMailbox>,
}

impl GmMailboxes {
    /// A mailbox id a client may use, or a rejection.
    fn visible(&self, id: &str) -> Result<&IndexMailbox, Error> {
        match self.by_id.get(id) {
            Some(m) if !m.hidden => Ok(m),
            _ => Err(rejected("mailbox", missing(format!("mailbox {id}")))),
        }
    }

    fn rows(&self, ids: &[String]) -> Result<Vec<&IndexMailbox>, Error> {
        ids.iter().map(|id| self.visible(id)).collect()
    }

    fn is_spam(&self, id: &str) -> bool {
        self.spam.as_ref().is_some_and(|s| s.id == id)
    }
}

/// The server work for one SetMailboxes / Move call; emails are indices into
/// the call's email list.
#[derive(Debug, Default)]
struct GmPlan {
    /// label → All Mail emails
    add_label: BTreeMap<String, Vec<usize>>,
    remove_label: BTreeMap<String, Vec<usize>>,
    to_trash: Vec<usize>,
    to_spam: Vec<usize>,
    /// Out of Trash / Spam into All Mail.
    restore: Vec<usize>,
    /// email id → labels it gets back
    restore_to: HashMap<String, Vec<String>>,
}

fn dedupe(s: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for x in s {
        if !out.contains(x) {
            out.push(x.clone());
        }
    }
    out
}

impl GmPlan {
    /// Decides what one email needs for adding and removing mailboxes.
    fn plan(
        &mut self,
        mb: &GmMailboxes,
        i: usize,
        e: &GmEmail,
        add: &[&IndexMailbox],
        remove: &[&IndexMailbox],
    ) {
        let mut add_l: Vec<String> = Vec::new();
        let mut rem_l: Vec<String> = Vec::new();
        let (mut archive, mut to_trash, mut to_spam, mut leave) = (false, false, false, false);
        for m in add {
            if m.id == mb.trash.id {
                to_trash = true;
            } else if mb.is_spam(&m.id) {
                to_spam = true;
            } else if m.virtual_ && m.label.is_empty() {
                archive = true;
            } else {
                add_l.push(m.label.clone());
            }
        }
        for m in remove {
            if m.id == e.src {
                leave = true;
            } else if m.virtual_ && !m.label.is_empty() {
                rem_l.push(m.label.clone());
            }
        }
        if archive {
            rem_l.push(GM_INBOX.to_owned());
        }
        let in_all_mail = e.src == mb.all.id;
        if to_trash && e.src != mb.trash.id {
            self.to_trash.push(i);
        } else if to_spam && !mb.is_spam(&e.src) {
            self.to_spam.push(i);
        } else if !in_all_mail && (leave || !add_l.is_empty() || archive) {
            let mut labels = add_l;
            if e.src == mb.trash.id {
                labels = e.trashed.iter().cloned().chain(labels).collect();
            } else if labels.is_empty() && !archive {
                labels = vec![GM_INBOX.to_owned()]; // "not spam" goes to the inbox
            }
            labels.retain(|l| !rem_l.contains(l));
            self.restore.push(i);
            self.restore_to.insert(e.id.clone(), dedupe(&labels));
        } else if in_all_mail {
            for l in dedupe(&add_l) {
                if !e.labels.contains(&l) {
                    self.add_label.entry(l).or_default().push(i);
                }
            }
            for l in dedupe(&rem_l) {
                if e.labels.contains(&l) && !add_l.contains(&l) {
                    self.remove_label.entry(l).or_default().push(i);
                }
            }
        }
    }
}

/// What a planned write does.
enum PlanOp<'a> {
    Set {
        email_ids: &'a [String],
        add: &'a [String],
        remove: &'a [String],
    },
    Move {
        email_ids: &'a [String],
        to: &'a str,
    },
}

fn uid_set(emails: &[GmEmail], list: &[usize]) -> imapc::UidSet {
    list.iter()
        .filter_map(|&i| emails.get(i).map(|e| e.uid))
        .collect()
}

async fn store_labels(
    c: &mut imapc::Client,
    uids: &imapc::UidSet,
    mode: &str,
    labels: &[String],
) -> Result<(), Error> {
    c.execute(
        "UID STORE",
        None,
        &[
            imapc::Arg::atom(uids.compact()),
            imapc::Arg::atom(format!("{mode}.SILENT")),
            imapc::Arg::List(label_args(labels)),
        ],
    )
    .await?;
    Ok(())
}

/// Selects `folder` and finds each (key, X-GM-MSGID) by X-GM-MSGID. This is
/// how a message is found in All Mail after APPEND or a move into a label
/// folder: a UID from another folder means nothing there (jmap-perl#125's
/// first trap).
pub(super) async fn search_msg_ids(
    c: &mut imapc::Client,
    folder: &str,
    list: &[(String, String)],
) -> Result<HashMap<String, u32>, Error> {
    if c.selected().is_none_or(|s| s.name != folder) {
        c.select(folder, imapc::SelectOptions::default()).await?;
    }
    let mut out = HashMap::new();
    for (key, msg_id) in list {
        if msg_id.is_empty() {
            continue;
        }
        let uids = c
            .search_uids(&[imapc::Arg::atom("X-GM-MSGID"), imapc::Arg::atom(msg_id)])
            .await?;
        if let Some(&uid) = uids.first() {
            out.insert(key.clone(), uid);
        }
    }
    Ok(out)
}

/// Finds emails in a folder after a move: from COPYUID when the server gave
/// one, else by X-GM-MSGID.
async fn uids_in(
    c: &mut imapc::Client,
    folder: &str,
    emails: &[GmEmail],
    list: &[usize],
    mapping: &HashMap<u32, u32>,
) -> Result<HashMap<String, u32>, Error> {
    let mut out = HashMap::new();
    let mut missing = Vec::new();
    for e in list.iter().filter_map(|&i| emails.get(i)) {
        match mapping.get(&e.uid) {
            Some(&to) if to != 0 => {
                out.insert(e.id.clone(), to);
            }
            _ => missing.push((e.id.clone(), e.msg_id.clone())),
        }
    }
    if missing.is_empty() {
        return Ok(out);
    }
    out.extend(search_msg_ids(c, folder, &missing).await?);
    Ok(out)
}

/// Reads the X-GM-MSGID of a message just appended to `folder`: by its
/// APPENDUID UID there, else by its Message-ID header.
async fn appended_msg_id(
    c: &mut imapc::Client,
    folder: &str,
    au: Option<&imapc::AppendUid>,
    raw: &[u8],
) -> Result<String, Error> {
    let sel = imapc::SelectOptions {
        read_only: true,
        ..imapc::SelectOptions::default()
    };
    c.select(folder, sel).await?;
    let set = if let Some(au) = au {
        au.uid.to_string()
    } else {
        let mid = first_id(&header_value(raw, "Message-Id"));
        if mid.is_empty() {
            return Err(rejected(
                "append",
                Refused("no APPENDUID and no Message-ID".into()),
            ));
        }
        let found = c
            .search_uids(&[
                imapc::Arg::atom("HEADER"),
                imapc::Arg::atom("Message-ID"),
                imapc::Arg::from(format!("<{mid}>")),
            ])
            .await;
        match found.ok().and_then(|u| u.last().copied()) {
            Some(uid) => uid.to_string(),
            None => {
                return Err(rejected(
                    "append",
                    Refused(format!("appended message not found in {folder}")),
                ));
            }
        }
    };
    let mut msg_id = String::new();
    c.fetch(
        &set,
        &["UID", "X-GM-MSGID"],
        imapc::FetchOptions {
            uid: true,
            ..imapc::FetchOptions::default()
        },
        Some(&mut |m: imapc::Message| {
            let k = gm_key(&m, "X-GM-MSGID");
            if let Some(id) = k.strip_prefix("gm:") {
                msg_id = id.to_owned();
            }
        }),
        None,
    )
    .await?;
    if msg_id.is_empty() {
        return Err(rejected(
            "append",
            Refused("no X-GM-MSGID for the appended message".into()),
        ));
    }
    Ok(msg_id)
}

impl Gmail {
    pub(super) async fn load_mailboxes(&self) -> Result<GmMailboxes, Error> {
        let rows = super::sync::load_rows(&self.u.idx).await?;
        let mut all = None;
        let mut trash = None;
        let mut spam = None;
        let mut by_id = HashMap::new();
        for m in &rows {
            by_id.insert(m.id.clone(), m.clone());
            if m.hidden {
                all = Some(m.clone());
            } else if !m.virtual_ && m.role == "trash" {
                trash = Some(m.clone());
            } else if !m.virtual_ && m.role == "junk" {
                spam = Some(m.clone());
            }
        }
        let (Some(all), Some(trash)) = (all, trash) else {
            return Err(rejected(
                "gmail",
                Refused("All Mail or Trash not found; is IMAP enabled for this account?".into()),
            ));
        };
        Ok(GmMailboxes {
            lr: LabelRows::from_rows(rows),
            all,
            trash,
            spam,
            by_id,
        })
    }

    pub(super) async fn load_emails(
        &self,
        mb: &GmMailboxes,
        ids: &[String],
    ) -> Result<Vec<GmEmail>, Error> {
        let db = self.u.idx.db();
        let mut by_id: HashMap<String, GmEmail> = HashMap::new();
        let mut ms: Vec<IndexMembership> = Vec::new();
        for chunk in ids.chunks(500) {
            let marks = vec!["?"; chunk.len()].join(", ");
            let sql = format!(
                "SELECT id, upstream_id, trash_labels FROM emails \
                 WHERE id IN ({marks}) AND +orphaned_from = ''"
            );
            let mut q = sqlx::query_as::<_, (String, Option<String>, Option<String>)>(
                sqlx::AssertSqlSafe(sql),
            );
            for id in chunk {
                q = q.bind(id);
            }
            for (id, upstream_id, trash_labels) in q.fetch_all(db).await? {
                let upstream_id = upstream_id.unwrap_or_default();
                by_id.insert(
                    id.clone(),
                    GmEmail {
                        id,
                        msg_id: upstream_id
                            .strip_prefix("gm:")
                            .unwrap_or(&upstream_id)
                            .to_owned(),
                        trashed: mailindex::decode_strings(&trash_labels.unwrap_or_default()),
                        ..GmEmail::default()
                    },
                );
            }
            let sql = format!("SELECT * FROM memberships WHERE email_id IN ({marks})");
            let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
            for id in chunk {
                q = q.bind(id);
            }
            for r in q.fetch_all(db).await? {
                ms.push(IndexMembership::from_row(&r)?);
            }
        }
        for m in ms {
            let (Some(e), Some(bx)) = (by_id.get_mut(&m.email_id), mb.by_id.get(&m.mailbox_id))
            else {
                continue;
            };
            if bx.virtual_ {
                if !bx.label.is_empty() {
                    e.labels.push(bx.label.clone());
                }
            } else {
                e.src.clone_from(&bx.id);
                e.uid = m.uid;
            }
        }
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            match by_id.get(id) {
                Some(e) if !e.src.is_empty() => out.push(e.clone()),
                _ => return Err(rejected("email", missing(format!("email {id}")))),
            }
        }
        Ok(out)
    }

    /// Adds and removes mailboxes (labels) on emails; see
    /// `upstream::MailboxSetter`.
    pub(super) async fn set_labels_of(
        &self,
        email_ids: &[String],
        add: &[String],
        remove: &[String],
    ) -> Result<States, Error> {
        self.planned(PlanOp::Set {
            email_ids,
            add,
            remove,
        })
        .await
    }

    /// Puts emails in exactly one mailbox: the others are removed.
    pub(super) async fn move_to(
        &self,
        email_ids: &[String],
        to_mailbox_id: &str,
    ) -> Result<States, Error> {
        self.planned(PlanOp::Move {
            email_ids,
            to: to_mailbox_id,
        })
        .await
    }

    /// Adds a mailbox (label) to emails. On Gmail a copy is the same message
    /// with one more label, so the returned ids are the emails' own.
    pub(super) async fn copy_to(
        &self,
        email_ids: &[String],
        to_mailbox_id: &str,
    ) -> Result<(Vec<String>, States), Error> {
        let mb = self.load_mailboxes().await?;
        let to = mb.visible(to_mailbox_id)?;
        let states = if to.virtual_ {
            self.set_labels_of(email_ids, &[to_mailbox_id.to_owned()], &[])
                .await?
        } else {
            self.move_to(email_ids, to_mailbox_id).await? // Trash / Spam hold the only copy
        };
        Ok((email_ids.to_vec(), states))
    }

    async fn build_plan(
        &self,
        mb: &GmMailboxes,
        op: &PlanOp<'_>,
    ) -> Result<(Vec<GmEmail>, GmPlan), Error> {
        let mut p = GmPlan::default();
        match op {
            PlanOp::Set {
                email_ids,
                add,
                remove,
            } => {
                let add_rows = mb.rows(add)?;
                let rem_rows = mb.rows(remove)?;
                let emails = self.load_emails(mb, email_ids).await?;
                for (i, e) in emails.iter().enumerate() {
                    p.plan(mb, i, e, &add_rows, &rem_rows);
                }
                Ok((emails, p))
            }
            PlanOp::Move { email_ids, to } => {
                let to = mb.visible(to)?;
                let emails = self.load_emails(mb, email_ids).await?;
                for (i, e) in emails.iter().enumerate() {
                    let mut remove: Vec<&IndexMailbox> = Vec::new();
                    if e.src != mb.all.id
                        && e.src != to.id
                        && let Some(src) = mb.by_id.get(&e.src)
                    {
                        remove.push(src);
                    }
                    for l in &e.labels {
                        if let Some(m) = mb.lr.by_label.get(l)
                            && m.id != to.id
                        {
                            remove.push(m);
                        }
                    }
                    p.plan(mb, i, e, &[to], &remove);
                }
                Ok((emails, p))
            }
        }
    }

    /// Builds a plan from the index under the op lock (a sync round cannot
    /// change the emails' labels in between), runs it and refreshes the index
    /// from the server.
    async fn planned(&self, op: PlanOp<'_>) -> Result<States, Error> {
        let u = &self.u;
        let _op = u.op.lock().await;
        let mut states = States::new();
        with_conn!(u, c, {
            let mb = self.load_mailboxes().await?;
            let (mut emails, p) = self.build_plan(&mb, &op).await?;
            self.execute(c, &mut states, &mb, &mut emails, &p).await
        })?;
        Ok(states)
    }

    async fn execute(
        &self,
        c: &mut imapc::Client,
        states: &mut States,
        mb: &GmMailboxes,
        emails: &mut [GmEmail],
        p: &GmPlan,
    ) -> Result<(), Error> {
        // All Mail emails whose labels changed: email id → index.
        let mut touched: BTreeMap<String, usize> = BTreeMap::new();
        if !p.add_label.is_empty() || !p.remove_label.is_empty() {
            select_rw(c, &mb.all).await?;
            for (mode, by_label) in [
                ("+X-GM-LABELS", &p.add_label),
                ("-X-GM-LABELS", &p.remove_label),
            ] {
                for (l, list) in by_label {
                    store_labels(c, &uid_set(emails, list), mode, std::slice::from_ref(l)).await?;
                    for &i in list {
                        if let Some(e) = emails.get(i) {
                            touched.insert(e.id.clone(), i);
                        }
                    }
                }
            }
        }
        self.move_out(c, states, mb, emails, &p.to_trash, Some(&mb.trash), true)
            .await?;
        self.move_out(c, states, mb, emails, &p.to_spam, mb.spam.as_ref(), false)
            .await?;
        self.restore(c, states, mb, emails, p, &mut touched).await?;
        self.refresh_labels(c, states, mb, emails, &touched).await
    }

    /// Moves emails to Trash (remembering their labels) or Spam, keeping ids.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn move_out(
        &self,
        c: &mut imapc::Client,
        states: &mut States,
        mb: &GmMailboxes,
        emails: &mut [GmEmail],
        list: &[usize],
        dest: Option<&IndexMailbox>,
        remember: bool,
    ) -> Result<(), Error> {
        if list.is_empty() {
            return Ok(());
        }
        let Some(dest) = dest else {
            return Err(rejected(
                "move",
                Refused("the account has no Spam folder".into()),
            ));
        };
        let mut by_src: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for &i in list {
            if let Some(e) = emails.get(i) {
                by_src.entry(e.src.clone()).or_default().push(i);
            }
        }
        for (src_id, list) in by_src {
            let Some(src) = mb.by_id.get(&src_id) else {
                continue;
            };
            select_rw(c, src).await?;
            let uids = uid_set(emails, &list);
            let cu = c.move_uids(&uids, &dest.name).await?;
            let mapping = cu.map(|cu| cu.map()).unwrap_or_default();
            let new_uids = uids_in(c, &dest.name, emails, &list, &mapping).await?;
            let snapshot: Vec<&GmEmail> = list.iter().filter_map(|&i| emails.get(i)).collect();
            commit(&self.u.idx, states, async |tx: &mut Tx| {
                for e in &snapshot {
                    let Some(&to) = new_uids.get(&e.id) else {
                        continue; // not found again; the next sync settles it
                    };
                    tx.set_virtual(&e.id, 0, &[]).await?;
                    tx.rebind(&e.id, &src.id, e.uid, &dest.id, to).await?;
                    let keep = if src.role == "trash" || src.role == "junk" {
                        &e.trashed
                    } else {
                        &e.labels
                    };
                    tx.set_trash_labels(&e.id, remember.then_some(keep.as_slice()))
                        .await?;
                }
                Ok(())
            })
            .await?;
            for &i in &list {
                if let Some(e) = emails.get_mut(i)
                    && let Some(&to) = new_uids.get(&e.id)
                {
                    e.src.clone_from(&dest.id);
                    e.uid = to;
                    e.labels.clear();
                }
            }
        }
        Ok(())
    }

    /// Takes emails out of Trash / Spam: MOVE to the first label's folder (or
    /// All Mail), then the rest of the labels on All Mail.
    async fn restore(
        &self,
        c: &mut imapc::Client,
        states: &mut States,
        mb: &GmMailboxes,
        emails: &mut [GmEmail],
        p: &GmPlan,
        touched: &mut BTreeMap<String, usize>,
    ) -> Result<(), Error> {
        if p.restore.is_empty() {
            return Ok(());
        }
        let all = &mb.all;
        let mut groups: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
        for &i in &p.restore {
            let Some(e) = emails.get(i) else { continue };
            let mut dest = all.name.clone();
            if let Some(first) = p.restore_to.get(&e.id).and_then(|ls| ls.first())
                && let Some(m) = mb.lr.by_label.get(first)
            {
                dest.clone_from(&m.name);
            }
            groups.entry((e.src.clone(), dest)).or_default().push(i);
        }
        for ((src_id, dest), list) in groups {
            let Some(src) = mb.by_id.get(&src_id) else {
                continue;
            };
            select_rw(c, src).await?;
            let uids = uid_set(emails, &list);
            let cu = c.move_uids(&uids, &dest).await?;
            let mapping = match cu {
                Some(cu) if dest == all.name => cu.map(), // only All Mail UIDs are usable
                _ => HashMap::new(),
            };
            let new_uids = uids_in(c, &all.name, emails, &list, &mapping).await?;
            let snapshot: Vec<&GmEmail> = list.iter().filter_map(|&i| emails.get(i)).collect();
            commit(&self.u.idx, states, async |tx: &mut Tx| {
                for e in &snapshot {
                    let Some(&to) = new_uids.get(&e.id) else {
                        continue;
                    };
                    tx.rebind(&e.id, &src.id, e.uid, &all.id, to).await?;
                    tx.set_trash_labels(&e.id, None).await?;
                }
                Ok(())
            })
            .await?;
            for &i in &list {
                if let Some(e) = emails.get_mut(i)
                    && let Some(&to) = new_uids.get(&e.id)
                {
                    e.src.clone_from(&all.id);
                    e.uid = to;
                    e.labels.clear();
                    touched.insert(e.id.clone(), i);
                }
            }
        }
        // The other labels, on All Mail.
        select_rw(c, all).await?;
        let mut by_label: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for &i in &p.restore {
            let Some(e) = emails.get(i) else { continue };
            if e.src != all.id {
                continue;
            }
            for (j, l) in p.restore_to.get(&e.id).into_iter().flatten().enumerate() {
                if j == 0 && mb.lr.by_label.contains_key(l) {
                    continue; // moved into its folder already
                }
                by_label.entry(l.clone()).or_default().push(i);
            }
        }
        for (l, list) in &by_label {
            store_labels(
                c,
                &uid_set(emails, list),
                "+X-GM-LABELS",
                std::slice::from_ref(l),
            )
            .await?;
        }
        Ok(())
    }

    /// Reads flags and labels of changed All Mail messages back and applies
    /// them, so the index shows what Gmail made of the change.
    async fn refresh_labels(
        &self,
        c: &mut imapc::Client,
        states: &mut States,
        mb: &GmMailboxes,
        emails: &[GmEmail],
        touched: &BTreeMap<String, usize>,
    ) -> Result<(), Error> {
        if touched.is_empty() {
            return Ok(());
        }
        let all = &mb.all;
        if c.selected().is_none_or(|s| s.name != all.name) {
            c.select(&all.name, imapc::SelectOptions::default()).await?;
        }
        let mut by_uid: HashMap<u32, &GmEmail> = HashMap::new();
        let mut uids = imapc::UidSet::default();
        for &i in touched.values() {
            if let Some(e) = emails.get(i) {
                by_uid.insert(e.uid, e);
                uids.push(e.uid);
            }
        }
        let items = self.u.flag_items(&["UID", "FLAGS", "MODSEQ"]);
        let items: Vec<&str> = items.iter().map(String::as_str).collect();
        let mut msgs: Vec<imapc::Message> = Vec::new();
        c.fetch(
            &uids.compact(),
            &items,
            imapc::FetchOptions {
                uid: true,
                ..imapc::FetchOptions::default()
            },
            Some(&mut |m: imapc::Message| {
                if m.uid != 0 {
                    msgs.push(m);
                }
            }),
            None,
        )
        .await?;
        let u = &self.u;
        commit(&u.idx, states, async |tx: &mut Tx| {
            let lr = LabelRows::load(tx).await?;
            for m in &msgs {
                let Some(e) = by_uid.get(&m.uid) else {
                    continue;
                };
                tx.set_keywords(&all.id, m.uid, &msg_keywords(m), m.mod_seq)
                    .await?;
                let labels = gm_labels(m).unwrap_or_default();
                u.set_labels(tx, &lr, all, &e.id, m.uid, &labels).await?;
            }
            Ok(())
        })
        .await
    }

    /// Deletes emails for good: into Trash first (EXPUNGE in All Mail or a
    /// label folder would only remove a label), then \Deleted + EXPUNGE there.
    pub(super) async fn destroy_emails(&self, email_ids: &[String]) -> Result<States, Error> {
        let u = &self.u;
        let _op = u.op.lock().await;
        let mut states = States::new();
        with_conn!(u, c, {
            let mb = self.load_mailboxes().await?;
            let mut emails = self.load_emails(&mb, email_ids).await?;
            let to_trash: Vec<usize> = emails
                .iter()
                .enumerate()
                .filter(|(_, e)| e.src == mb.all.id)
                .map(|(i, _)| i)
                .collect();
            self.move_out(
                c,
                &mut states,
                &mb,
                &mut emails,
                &to_trash,
                Some(&mb.trash),
                false,
            )
            .await?;
            let mut by_src: BTreeMap<String, imapc::UidSet> = BTreeMap::new();
            for e in &emails {
                if e.src != mb.all.id {
                    by_src.entry(e.src.clone()).or_default().push(e.uid);
                }
            }
            for (src_id, uids) in by_src {
                let Some(src) = mb.by_id.get(&src_id) else {
                    continue;
                };
                select_rw(c, src).await?;
                c.store(&uids, imapc::STORE_ADD, &["\\Deleted"], None)
                    .await?;
                c.uid_expunge(&uids).await?;
                commit(&u.idx, &mut states, async |tx: &mut Tx| {
                    tx.remove_uids(&src.id, &uids).await?;
                    Ok(())
                })
                .await?;
            }
            Ok(())
        })?;
        Ok(states)
    }

    /// Stores a message in a mailbox. The APPENDUID UID belongs to the folder
    /// appended to; the message is found in All Mail by its X-GM-MSGID and
    /// indexed there with its labels.
    pub(super) async fn append_message(
        &self,
        mailbox_id: &str,
        raw: &[u8],
        keywords: &[String],
        received_at: Option<DateTime<Utc>>,
    ) -> Result<(String, States), Error> {
        let mb = self.load_mailboxes().await?;
        let to = mb.visible(mailbox_id)?;
        let mut folder = to.name.clone();
        if to.virtual_ && to.label.is_empty() {
            folder.clone_from(&mb.all.name); // Archive: no label
        }
        // Where the message is indexed: All Mail, or Trash / Spam.
        let home = if to.virtual_ { &mb.all } else { to };
        let u = &self.u;
        let _op = u.op.lock().await;
        let mut states = States::new();
        let mut id = String::new();
        with_conn!(u, c, {
            let date = received_at.map(|d| d.fixed_offset());
            let au = c.append(&folder, &flags_of(keywords), date, raw).await?;
            let uid = match &au {
                Some(au) if folder == home.name => au.uid,
                _ => {
                    let msg_id = appended_msg_id(c, &folder, au.as_ref(), raw).await?;
                    let found =
                        search_msg_ids(c, &home.name, &[("new".to_owned(), msg_id)]).await?;
                    match found.get("new") {
                        Some(&uid) if uid != 0 => uid,
                        _ => {
                            return Err(rejected(
                                "append",
                                Refused(format!("appended message not found in {}", home.name)),
                            ));
                        }
                    }
                }
            };
            let ids = u.import_uids(c, &mut states, home, &[uid]).await?;
            id = ids.get(&uid).cloned().unwrap_or_default();
            Ok(())
        })?;
        Ok((id, states))
    }
}
