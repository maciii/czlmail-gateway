use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};

use super::gmail_labels::{GmailEntry, classify_gmail};
use super::roles::{assign_roles, no_select, parent_name, sort_order};
use super::sync_folder::FolderDelta;
use super::sync_import::OrphanMatcher;
use super::{ServerCaps, Upstream, is_operational};
use crate::pkg::imapc;
use crate::service::mailindex::{self, IndexMailbox, States, Store, Tx};
use crate::service::upstream::{Error, SyncOutcome, SyncRequest};

/// Runs `f` in one index transaction and adds the changed states to `states`.
pub(super) async fn commit(
    idx: &Store,
    states: &mut States,
    f: impl AsyncFnOnce(&mut Tx) -> Result<(), Error>,
) -> Result<(), Error> {
    if let Some(st) = idx.write(f).await? {
        states.extend(st);
    }
    Ok(())
}

/// Every mailbox row of the index.
pub(super) async fn load_rows(idx: &Store) -> Result<Vec<IndexMailbox>, Error> {
    let rows = sqlx::query("SELECT * FROM mailboxes")
        .fetch_all(idx.db())
        .await?;
    Ok(rows
        .iter()
        .map(IndexMailbox::from_row)
        .collect::<Result<_, _>>()?)
}

impl Upstream {
    /// Runs one round; see `upstream::Upstream::sync`.
    pub(super) async fn sync_round(&self, req: SyncRequest) -> SyncOutcome {
        let _op = self.op.lock().await;
        let mut states = States::new();
        let now = self.now();
        let res = with_conn!(
            self,
            c,
            Round::new(self, c, req.clone(), now, &mut states)
                .run()
                .await
        );
        (states, res)
    }
}

/// One sync round on one connection.
pub(super) struct Round<'a> {
    pub(super) u: &'a Upstream,
    pub(super) c: &'a mut imapc::Client,
    pub(super) req: SyncRequest,
    now: DateTime<Utc>,
    pub(super) caps: ServerCaps,
    pub(super) states: &'a mut States,

    by_name: HashMap<String, IndexMailbox>,
    statuses: HashMap<String, imapc::Status>,
    listed: bool,
    /// Mailbox ids compared this round.
    checked: HashMap<String, bool>,
    deltas: Vec<FolderDelta>,
    pub(super) matcher: Option<OrphanMatcher>,

    pub(super) done: usize,
    pub(super) total: usize,
}

impl<'a> Round<'a> {
    pub(super) fn new(
        u: &'a Upstream,
        c: &'a mut imapc::Client,
        req: SyncRequest,
        now: DateTime<Utc>,
        states: &'a mut States,
    ) -> Self {
        Self {
            u,
            c,
            req,
            now,
            caps: ServerCaps::default(),
            states,
            by_name: HashMap::new(),
            statuses: HashMap::new(),
            listed: false,
            checked: HashMap::new(),
            deltas: Vec::new(),
            matcher: None,
            done: 0,
            total: 0,
        }
    }

    pub(super) async fn run(&mut self) -> Result<(), Error> {
        self.caps = self.u.server_caps();
        let ready = self.u.idx.ready();
        let full = self.req.full || self.req.deep || !ready;
        self.checked.clear();
        self.statuses.clear();

        // STATUS (and LIST-STATUS) of the selected mailbox reports the
        // session's own, possibly stale view (RFC 3501 §6.3.10); a pooled
        // connection may still have one.
        if let Err(e) = self.c.unselect().await {
            let e = Error::from(e);
            if !is_operational(&e) {
                return Err(e);
            }
        }
        let hinted: HashSet<String> = self.req.mailboxes.iter().cloned().collect();
        if full || self.u.list_due(self.now) {
            self.list().await?;
        } else {
            self.load_mailboxes().await?;
        }

        let candidates: Vec<IndexMailbox> = self
            .by_name
            .values()
            .filter(|m| !m.no_select && !m.virtual_)
            .filter(|m| full || hinted.contains(&m.name) || self.u.is_due(&m.id, self.now))
            .cloned()
            .collect();
        if candidates.is_empty() {
            return Ok(());
        }
        self.examine(candidates, &hinted, false).await?;
        // A message that appeared or vanished here may have moved from or to a
        // folder this round did not look at. Check the others by STATUS before
        // importing, so the move is matched (same id) instead of showing up as
        // a new message.
        if self.any_changed() {
            self.sweep().await?;
        }
        for d in &self.deltas {
            tracing::debug!(
                account = %self.u.cfg.account_id,
                mailbox = %d.mbox.name,
                vanished = d.vanished.len(),
                new = d.new_uids.len(),
                flags = d.flags.len(),
                reset = d.reset,
                full,
                hinted = ?self.req.mailboxes,
                "sync folder"
            );
        }
        self.apply().await?;
        self.finish(ready).await
    }

    fn any_changed(&self) -> bool {
        self.deltas
            .iter()
            .any(|d| !d.new_uids.is_empty() || !d.vanished.is_empty() || d.reset)
    }

    /// Runs LIST (with STATUS when the server has LIST-STATUS) and reconciles
    /// folders.
    async fn list(&mut self) -> Result<(), Error> {
        let entries = self.c.list(true).await?;
        self.listed = true;
        self.reconcile_mailboxes(entries).await?;
        self.u.listed(self.now, self.req.idle);
        self.load_mailboxes().await
    }

    async fn load_mailboxes(&mut self) -> Result<(), Error> {
        self.by_name = load_rows(&self.u.idx)
            .await?
            .into_iter()
            .map(|m| (m.name.clone(), m))
            .collect();
        Ok(())
    }

    /// Decides which candidates changed and computes their deltas. In a sweep,
    /// STATUS is always asked and a folder counts as changed only when its
    /// counts or UIDs moved (the flag-window compare of the plain tier waits
    /// for its turn).
    async fn examine(
        &mut self,
        mut candidates: Vec<IndexMailbox>,
        hinted: &HashSet<String>,
        sweep: bool,
    ) -> Result<(), Error> {
        candidates.sort_by(|a, b| {
            a.sort_order
                .cmp(&b.sort_order)
                .then_with(|| a.name.cmp(&b.name))
        });
        for m in candidates {
            if self.checked.get(&m.id).copied().unwrap_or(false) {
                continue;
            }
            let mut st = self.statuses.get(&m.name).cloned();
            if st.is_none() && (!self.caps.qresync || sweep) {
                match self.c.status(&m.name).await {
                    Ok(s) => {
                        self.statuses.insert(m.name.clone(), s.clone());
                        st = Some(s);
                    }
                    Err(e) => {
                        let e = Error::from(e);
                        if is_operational(&e) {
                            continue; // the folder vanished between LIST and STATUS
                        }
                        return Err(e);
                    }
                }
            }
            self.checked.insert(m.id.clone(), true);
            let forced = hinted.contains(&m.name) || self.req.deep;
            if !self.needs_sync(&m, st.as_ref(), forced, sweep) {
                self.u
                    .checked(&m.id, &m.role, false, self.req.idle, self.now);
                continue;
            }
            match self.folder_delta(&m).await {
                Ok(d) => self.deltas.push(d),
                Err(e) if is_operational(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Compares STATUS with the stored sync point. Without CONDSTORE a flag
    /// change is invisible to STATUS, so due folders are always compared
    /// (window).
    fn needs_sync(
        &self,
        m: &IndexMailbox,
        st: Option<&imapc::Status>,
        forced: bool,
        sweep: bool,
    ) -> bool {
        let Some(st) = st else { return true };
        if m.uid_validity == 0 || forced || self.u.relabelling(m) {
            return true;
        }
        if st.uid_validity != m.uid_validity
            || st.uid_next != m.uid_next
            || st.messages != m.messages
        {
            return true;
        }
        let modseq = self.caps.condstore && st.has_mod_seq;
        if sweep && !modseq {
            return false;
        }
        if modseq {
            return st.highest_mod_seq != m.highest_mod_seq;
        }
        true
    }

    /// Commits detachments and flag changes, then imports new messages.
    async fn apply(&mut self) -> Result<(), Error> {
        let u = self.u;
        let deltas = &self.deltas;
        commit(&u.idx, self.states, async |tx: &mut Tx| {
            for d in deltas {
                if d.removed {
                    continue; // applied before a sweep; a second detach_all would undo the import
                }
                d.apply_removals(tx).await?;
                u.apply_flag_labels(tx, d).await?;
            }
            Ok(())
        })
        .await?;
        for d in &mut self.deltas {
            d.removed = true;
        }
        if let Some(m) = self.matcher.as_mut() {
            commit(&u.idx, self.states, async |tx: &mut Tx| m.refresh(tx).await).await?;
        } else {
            self.matcher = Some(OrphanMatcher::new(&u.idx).await?);
        }
        self.total = self.deltas.iter().map(|d| d.new_uids.len()).sum();
        let mut deltas = std::mem::take(&mut self.deltas);
        let mut res = Ok(());
        for d in &mut deltas {
            if d.imported {
                continue;
            }
            res = self.import_folder(d).await;
            if res.is_err() {
                break;
            }
            d.imported = true;
        }
        self.deltas = deltas;
        res
    }

    /// Compares the folders not looked at yet by STATUS (their message counts
    /// change with a move); only those that changed get a delta.
    async fn sweep(&mut self) -> Result<(), Error> {
        if !self.listed {
            self.list().await?;
        }
        // Every folder without changes this round is checked again with a
        // fresh STATUS: one judged unchanged from this round's LIST-STATUS may
        // have received the moved message after that snapshot (another client
        // moving INBOX → Trash between our LIST and our SELECT of INBOX).
        let has: HashSet<&str> = self.deltas.iter().map(|d| d.mbox.id.as_str()).collect();
        let rest: Vec<IndexMailbox> = self
            .by_name
            .values()
            .filter(|m| !m.no_select && !m.virtual_ && !has.contains(m.id.as_str()))
            .cloned()
            .collect();
        for m in &rest {
            self.statuses.remove(&m.name);
            self.checked.insert(m.id.clone(), false);
        }
        self.examine(rest, &HashSet::new(), true).await
    }

    /// Destroys what never turned up again, commits the folders' sync points,
    /// and marks the index ready after the first complete round.
    async fn finish(&mut self, was_ready: bool) -> Result<(), Error> {
        let now = self.now;
        let u = self.u;
        let deltas = &self.deltas;
        let statuses = &self.statuses;
        let deep = self.req.deep;
        commit(&u.idx, self.states, async |tx: &mut Tx| {
            let m = tx.merge_orphans().await?;
            if m > 0 {
                tracing::debug!(account = %u.cfg.account_id, count = m, "sync merged half-seen moves");
            }
            let n = tx.destroy_orphans().await?;
            if n > 0 {
                tracing::debug!(account = %u.cfg.account_id, count = n, "sync destroyed orphans");
            }
            let mut rows: HashMap<String, IndexMailbox> = tx
                .mailboxes()
                .await?
                .into_iter()
                .map(|m| (m.id.clone(), m))
                .collect();
            for d in deltas {
                if d.skip {
                    continue;
                }
                // Only the sync point: LIST may have updated other columns this round.
                let Some(row) = rows.get_mut(&d.mbox.id) else {
                    continue;
                };
                row.uid_validity = d.next.uid_validity;
                row.uid_next = d.next.uid_next;
                row.highest_mod_seq = d.next.highest_mod_seq;
                row.messages = d.next.messages;
                row.synced_at = Some(now);
                if let Some(st) = statuses.get(&d.mbox.name) {
                    row.unseen = st.unseen;
                }
                if d.changed() {
                    row.changed_at = Some(now);
                }
                tx.update_mailbox(row, false).await?;
            }
            if !was_ready {
                tx.set_ready();
            }
            if deep {
                tx.set_last_full_sync(now);
            }
            Ok(())
        })
        .await?;
        for d in &self.deltas {
            u.checked(
                &d.mbox.id,
                &d.mbox.role,
                d.changed(),
                self.req.idle,
                self.now,
            );
            if d.relabel {
                u.relabelled();
            }
        }
        Ok(())
    }

    /// Brings the mailbox rows in line with LIST: new folders are created, gone
    /// ones removed (their messages orphaned, so a message moved out of a
    /// deleted folder keeps its id), renames keep the id when MAILBOXID or
    /// UIDVALIDITY shows it is the same folder.
    async fn reconcile_mailboxes(&mut self, all: Vec<imapc::ListEntry>) -> Result<(), Error> {
        let u = self.u;
        let mut existing = load_rows(&u.idx).await?;
        // Gmail: only All Mail, Trash and Spam are synced folders; the other
        // folders are labels, reconciled as virtual mailboxes below.
        let mut kinds: Vec<Option<GmailEntry>> = Vec::new();
        let mut all_mail_name = String::new();
        let entries: Vec<&imapc::ListEntry> = if u.gm.is_some() {
            kinds = all.iter().map(classify_gmail).collect();
            existing.retain(|m| !m.virtual_);
            all.iter()
                .zip(&kinds)
                .filter(|(_, k)| k.as_ref().is_some_and(|k| k.sync))
                .map(|(e, k)| {
                    if k.as_ref().is_some_and(|k| k.hidden) {
                        all_mail_name.clone_from(&e.name);
                    }
                    e
                })
                .collect()
        } else {
            all.iter().collect()
        };
        let by_name: HashMap<&str, usize> = existing
            .iter()
            .enumerate()
            .map(|(i, m)| (m.name.as_str(), i))
            .collect();
        let by_upstream: HashMap<&str, usize> = existing
            .iter()
            .enumerate()
            .filter(|(_, m)| !m.upstream_id.is_empty())
            .map(|(i, m)| (m.upstream_id.as_str(), i))
            .collect();

        struct Pending<'e> {
            e: &'e imapc::ListEntry,
            /// Index into `existing`, `None` for a new folder.
            row: Option<usize>,
        }
        let mut seen = HashSet::new();
        let mut list: Vec<Pending<'_>> = Vec::new();
        for e in entries {
            if u.opts.dialect.skip_mailbox.as_ref().is_some_and(|f| f(e)) {
                continue;
            }
            if let Some(st) = &e.status {
                self.statuses.insert(e.name.clone(), st.clone());
            }
            let mut row = by_name.get(e.name.as_str()).copied();
            if row.is_none()
                && let Some(st) = &e.status
                && !st.mailbox_id.is_empty()
            {
                row = by_upstream.get(st.mailbox_id.as_str()).copied();
            }
            if let Some(i) = row {
                seen.insert(i);
            }
            list.push(Pending { e, row });
        }
        let mut gone: Vec<usize> = (0..existing.len()).filter(|i| !seen.contains(i)).collect();
        // Rename without MAILBOXID: a gone folder and a new one with the same UIDVALIDITY.
        for p in &mut list {
            if p.row.is_some() || gone.is_empty() || no_select(p.e) {
                continue;
            }
            let st = match self.statuses.get(&p.e.name) {
                Some(st) => st.clone(),
                None => match self.c.status(&p.e.name).await {
                    Ok(s) => {
                        self.statuses.insert(p.e.name.clone(), s.clone());
                        s
                    }
                    Err(e) => {
                        let e = Error::from(e);
                        if is_operational(&e) {
                            continue;
                        }
                        return Err(e);
                    }
                },
            };
            if let Some(j) = gone.iter().position(|&g| {
                existing
                    .get(g)
                    .is_some_and(|m| m.uid_validity != 0 && m.uid_validity == st.uid_validity)
            }) {
                p.row = Some(gone.remove(j));
            }
        }

        let statuses = &self.statuses;
        let existing = &existing;
        commit(&u.idx, self.states, async |tx: &mut Tx| {
            let mut rows: Vec<(IndexMailbox, bool)> = list
                .iter()
                .map(|p| match p.row.and_then(|i| existing.get(i)) {
                    Some(m) => (m.clone(), false),
                    None => (
                        IndexMailbox {
                            id: mailindex::new_mailbox_id(),
                            subscribed: true,
                            ..IndexMailbox::default()
                        },
                        true,
                    ),
                })
                .collect();
            // name → id, for parents
            let ids: HashMap<&str, String> = list
                .iter()
                .zip(&rows)
                .map(|(p, (m, _))| (p.e.name.as_str(), m.id.clone()))
                .collect();
            for g in &gone {
                if let Some(m) = existing.get(*g) {
                    tx.remove_mailbox(&m.id).await?;
                    u.forget(&m.id);
                }
            }
            let listed: Vec<&imapc::ListEntry> = list.iter().map(|p| p.e).collect();
            let roles = assign_roles(&listed);
            for ((p, (m, new)), role) in list.iter().zip(&mut rows).zip(roles) {
                let before = m.clone();
                m.name.clone_from(&p.e.name);
                m.delimiter.clone_from(&p.e.delimiter);
                m.no_select = no_select(p.e);
                if u.gm.is_some() {
                    m.hidden = role == "all";
                }
                m.parent_id = ids
                    .get(parent_name(&p.e.name, &p.e.delimiter))
                    .cloned()
                    .unwrap_or_default();
                m.sort_order = sort_order(&role);
                m.role = role;
                m.attrs = mailindex::encode_json(&p.e.attrs);
                if let Some(st) = statuses.get(&p.e.name)
                    && !st.mailbox_id.is_empty()
                {
                    m.upstream_id.clone_from(&st.mailbox_id);
                }
                if *new {
                    tx.create_mailbox(m).await?;
                    continue;
                }
                let visible = before.name != m.name
                    || before.parent_id != m.parent_id
                    || before.role != m.role
                    || before.no_select != m.no_select
                    || before.hidden != m.hidden;
                if visible
                    || before.attrs != m.attrs
                    || before.delimiter != m.delimiter
                    || before.upstream_id != m.upstream_id
                    || before.sort_order != m.sort_order
                {
                    tx.update_mailbox(m, visible).await?;
                }
            }
            if u.gm.is_some() {
                u.reconcile_labels(tx, &all, &kinds, &all_mail_name).await?;
            }
            Ok(())
        })
        .await
    }
}
