use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use sqlx::AssertSqlSafe;
use sqlx::{Sqlite, SqliteConnection, Transaction};

use super::model::{IndexEmail, IndexMailbox, IndexMembership, IndexMeta, i64_of};
use super::values::{Keywords, encode_json, format_time};
use super::{
    DELETED_DRAFT_GRACE, Error, KIND_COUNTS, KIND_CREATED, KIND_DESTROYED, KIND_UPDATED, States,
    Store, TYPE_EMAIL, TYPE_MAILBOX, TYPE_THREAD, TYPES, format_state, new_email_id,
    new_mailbox_id, new_thread_id, type_seq,
};

/// One (mailbox, uid) of an email.
pub type Membership = IndexMembership;

/// Tx is one write transaction. Its methods change index rows and record the
/// matching changelog entries; nothing is logged before the first import finished.
pub struct Tx {
    pub(super) db: Transaction<'static, Sqlite>,
    pub(super) meta: IndexMeta,
    pending: HashMap<(String, String), &'static str>,
    order: Vec<(String, String)>,
    /// Emails the sync engine found new on the server, for push.
    delivered: Vec<String>,
}

/// `?, ?, ?` for an IN list.
pub(super) fn placeholders(n: usize) -> String {
    vec!["?"; n].join(", ")
}

impl Store {
    /// Runs `f` in one transaction and commits its changelog entries with it.
    /// Returns the new state of every type that changed (None when none, or
    /// before the first import finished). An error from `f` rolls back.
    pub async fn write<F, E>(&self, f: F) -> Result<Option<States>, E>
    where
        F: AsyncFnOnce(&mut Tx) -> Result<(), E>,
        E: From<Error>,
    {
        let _w = self.wmu.lock().await;
        let db = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(Error::from)?;
        let mut tx = Tx {
            db,
            meta: self.meta(),
            pending: HashMap::new(),
            order: Vec::new(),
            delivered: Vec::new(),
        };
        f(&mut tx).await?;
        tx.flush().await?;
        let Tx {
            db,
            meta,
            delivered,
            ..
        } = tx;
        db.commit().await.map_err(Error::from)?;
        let before = self.meta();
        self.set_meta(meta.clone());
        if !meta.ready {
            return Ok(None);
        }
        let (on_delivered, on_commit) = self.hooks();
        if !delivered.is_empty()
            && let Some(hook) = on_delivered
        {
            hook(delivered);
        }
        let mut changed: Option<States> = None;
        for t in TYPES {
            if !before.ready || type_seq(&before, t) != type_seq(&meta, t) {
                changed.get_or_insert_default().insert(
                    t.to_owned(),
                    format_state(meta.generation, type_seq(&meta, t)),
                );
            }
        }
        if let (Some(c), Some(hook)) = (&changed, on_commit) {
            hook(c.clone());
        }
        Ok(changed)
    }

    /// uid → (email, modseq, keywords) for a mailbox.
    pub async fn folder_uids(&self, mailbox_id: &str) -> Result<HashMap<u32, UidInfo>, Error> {
        let rows = sqlx::query(
            "SELECT m.uid, m.email_id, m.mod_seq, e.keywords FROM memberships m \
             JOIN emails e ON e.id = m.email_id WHERE m.mailbox_id = ?",
        )
        .bind(mailbox_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = HashMap::with_capacity(rows.len());
        for r in rows {
            out.insert(
                super::model::uint32(&r, "uid")?,
                UidInfo {
                    email_id: super::model::text(&r, "email_id")?,
                    mod_seq: super::model::uint64(&r, "mod_seq")?,
                    keywords: super::model::text(&r, "keywords")?,
                },
            );
        }
        Ok(out)
    }

    /// uid → keywords of some UIDs of a mailbox. A keyword change touches a
    /// few messages; [`Store::folder_uids`] would read the whole folder.
    pub async fn uid_keywords(
        &self,
        mailbox_id: &str,
        uids: &[u32],
    ) -> Result<HashMap<u32, String>, Error> {
        let mut out = HashMap::with_capacity(uids.len());
        for chunk in uids.chunks(500) {
            let sql = format!(
                "SELECT m.uid, e.keywords FROM memberships m JOIN emails e ON e.id = m.email_id \
                 WHERE m.mailbox_id = ? AND m.uid IN ({})",
                placeholders(chunk.len())
            );
            let mut q = sqlx::query(AssertSqlSafe(sql)).bind(mailbox_id);
            for uid in chunk {
                q = q.bind(i64::from(*uid));
            }
            for r in q.fetch_all(&self.pool).await? {
                out.insert(
                    super::model::uint32(&r, "uid")?,
                    super::model::text(&r, "keywords")?,
                );
            }
        }
        Ok(out)
    }
}

/// What a sync compare needs per UID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UidInfo {
    pub email_id: String,
    pub mod_seq: u64,
    pub keywords: String,
}

/// An email waiting to be re-attached.
#[derive(Debug, Clone, PartialEq)]
pub struct Orphan {
    pub id: String,
    pub upstream_id: String,
    pub message_id: String,
    pub size: i64,
    pub received_at: DateTime<Utc>,
    /// OrphanedFrom.
    pub from: String,
}

/// How recent a twin must be to be taken for the copy half of a move.
const MERGE_WINDOW: Duration = Duration::minutes(30);

impl Tx {
    /// The transaction's connection, for reads inside the transaction.
    pub fn db(&mut self) -> &mut SqliteConnection {
        &mut self.db
    }

    /// Reports whether the index has a state (changes are being logged).
    pub fn ready(&self) -> bool {
        self.meta.ready
    }

    /// Marks the first import finished; the states start at "<gen>-0".
    pub fn set_ready(&mut self) {
        self.meta.ready = true;
    }

    /// Marks an email created in this transaction as newly arrived on the
    /// server (not created by a gateway write), so the on_delivered hook sees
    /// it once the transaction commits. Nothing is reported before the first
    /// import finished.
    pub fn delivered(&mut self, email_id: &str) {
        if self.meta.ready {
            self.delivered.push(email_id.to_owned());
        }
    }

    /// Records a nightly full compare.
    pub fn set_last_full_sync(&mut self, t: DateTime<Utc>) {
        self.meta.last_full_sync = Some(t);
    }

    /// Merges a change into this transaction's pending entries.
    pub(super) fn record(&mut self, typ: &str, id: &str, kind: &'static str) {
        if !self.meta.ready {
            return;
        }
        let k = (typ.to_owned(), id.to_owned());
        let Some(prev) = self.pending.get(&k).copied() else {
            self.pending.insert(k.clone(), kind);
            self.order.push(k);
            return;
        };
        let next = if prev == KIND_CREATED && kind == KIND_DESTROYED {
            "" // never seen by anyone: drop
        } else if prev == KIND_CREATED {
            prev
        } else if kind == KIND_DESTROYED {
            KIND_DESTROYED
        } else if prev == KIND_DESTROYED {
            prev // ids are never reused
        } else if prev == KIND_COUNTS && kind == KIND_UPDATED {
            KIND_UPDATED
        } else {
            prev
        };
        self.pending.insert(k, next);
    }

    async fn flush(&mut self) -> Result<(), Error> {
        let now = Utc::now();
        let created_at = format_time(&now);
        for k in &self.order {
            let kind = self.pending.get(k).copied().unwrap_or("");
            if kind.is_empty() {
                continue;
            }
            self.meta.seq += 1;
            sqlx::query("INSERT INTO changelog (seq, type, object_id, kind, created_at) VALUES (?, ?, ?, ?, ?)")
                .bind(self.meta.seq)
                .bind(k.0.as_str())
                .bind(k.1.as_str())
                .bind(kind)
                .bind(created_at.as_str())
                .execute(&mut *self.db)
                .await?;
            match k.0.as_str() {
                TYPE_MAILBOX => self.meta.mailbox_seq = self.meta.seq,
                TYPE_EMAIL => self.meta.email_seq = self.meta.seq,
                TYPE_THREAD => self.meta.thread_seq = self.meta.seq,
                _ => {}
            }
        }
        self.meta.updated_at = now;
        self.meta.save(&mut self.db).await?;
        Ok(())
    }

    /// Every mailbox.
    pub async fn mailboxes(&mut self) -> Result<Vec<IndexMailbox>, Error> {
        let rows = sqlx::query("SELECT * FROM mailboxes ORDER BY name")
            .fetch_all(&mut *self.db)
            .await?;
        Ok(rows
            .iter()
            .map(IndexMailbox::from_row)
            .collect::<Result<_, _>>()?)
    }

    /// Inserts a mailbox (allocating its id when empty).
    pub async fn create_mailbox(&mut self, m: &mut IndexMailbox) -> Result<(), Error> {
        if m.id.is_empty() {
            m.id = new_mailbox_id();
        }
        m.insert(&mut self.db).await?;
        self.record(TYPE_MAILBOX, &m.id, KIND_CREATED);
        Ok(())
    }

    /// Saves a mailbox. `visible` logs an update for clients (name, parent,
    /// role, subscription); sync-point-only saves pass false.
    pub async fn update_mailbox(&mut self, m: &IndexMailbox, visible: bool) -> Result<(), Error> {
        m.save(&mut self.db).await?;
        if visible {
            self.record(TYPE_MAILBOX, &m.id, KIND_UPDATED);
        }
        Ok(())
    }

    /// Removes a mailbox and destroys the emails only it contained.
    pub async fn destroy_mailbox(&mut self, id: &str) -> Result<(), Error> {
        let ids = self
            .strings(
                "SELECT email_id FROM memberships WHERE mailbox_id = ?",
                &[id],
            )
            .await?;
        sqlx::query("DELETE FROM memberships WHERE mailbox_id = ?")
            .bind(id)
            .execute(&mut *self.db)
            .await?;
        for eid in &ids {
            self.destroy_if_unplaced(eid, id).await?;
        }
        // Orphans that last lived here have nowhere to go back to.
        let orphans = self
            .strings("SELECT id FROM emails WHERE orphaned_from = ?", &[id])
            .await?;
        for eid in &orphans {
            self.destroy_email(eid).await?;
        }
        sqlx::query("DELETE FROM mailboxes WHERE id = ?")
            .bind(id)
            .execute(&mut *self.db)
            .await?;
        self.record(TYPE_MAILBOX, id, KIND_DESTROYED);
        Ok(())
    }

    /// Runs a one-column text query with text arguments.
    pub(super) async fn strings(&mut self, sql: &str, args: &[&str]) -> Result<Vec<String>, Error> {
        let mut q = sqlx::query_scalar::<_, Option<String>>(AssertSqlSafe(sql));
        for a in args {
            q = q.bind(*a);
        }
        Ok(q.fetch_all(&mut *self.db)
            .await?
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect())
    }

    async fn count(&mut self, sql: &str, args: &[&str]) -> Result<i64, Error> {
        let mut q = sqlx::query_scalar::<_, i64>(AssertSqlSafe(sql));
        for a in args {
            q = q.bind(*a);
        }
        Ok(q.fetch_one(&mut *self.db).await?)
    }

    /// uid → membership for a mailbox.
    pub async fn mailbox_uids(
        &mut self,
        mailbox_id: &str,
    ) -> Result<HashMap<u32, Membership>, Error> {
        let rows = sqlx::query("SELECT * FROM memberships WHERE mailbox_id = ?")
            .bind(mailbox_id)
            .fetch_all(&mut *self.db)
            .await?;
        let mut out = HashMap::with_capacity(rows.len());
        for r in &rows {
            let m = Membership::from_row(r)?;
            out.insert(m.uid, m);
        }
        Ok(out)
    }

    /// Reports whether (mailbox, uid) is indexed.
    pub async fn has_uid(&mut self, mailbox_id: &str, uid: u32) -> Result<bool, Error> {
        let n: i64 =
            sqlx::query_scalar("SELECT count(*) FROM memberships WHERE mailbox_id = ? AND uid = ?")
                .bind(mailbox_id)
                .bind(i64::from(uid))
                .fetch_one(&mut *self.db)
                .await?;
        Ok(n > 0)
    }

    /// Inserts a new email in one mailbox. `e.id` is allocated when empty;
    /// `e.thread_id` is resolved from upstream_thread_id or the references when
    /// empty. `refs` are the Message-IDs from In-Reply-To and References.
    pub async fn create_email(
        &mut self,
        e: &mut IndexEmail,
        refs: &[String],
        mailbox_id: &str,
        uid: u32,
        modseq: u64,
    ) -> Result<(), Error> {
        if e.id.is_empty() {
            e.id = new_email_id();
        }
        let thread_existed;
        if e.thread_id.is_empty() {
            let tid = self.find_thread(e, refs).await?;
            if tid.is_empty() {
                e.thread_id = new_thread_id();
                thread_existed = false;
            } else {
                e.thread_id = tid;
                thread_existed = true;
            }
        } else {
            let tid = e.thread_id.clone();
            thread_existed = self
                .count("SELECT count(*) FROM emails WHERE thread_id = ?", &[&tid])
                .await?
                > 0;
        }
        if e.keywords.is_empty() {
            e.keywords = "{}".to_owned();
        }
        if e.created_at == super::zero_time() {
            e.created_at = Utc::now();
        }
        e.insert(&mut self.db).await?;
        Membership {
            mailbox_id: mailbox_id.to_owned(),
            uid,
            email_id: e.id.clone(),
            mod_seq: modseq,
        }
        .insert(&mut self.db)
        .await?;
        self.add_refs(&e.id, refs).await?;
        self.record(TYPE_EMAIL, &e.id, KIND_CREATED);
        let kind = if thread_existed {
            KIND_UPDATED
        } else {
            KIND_CREATED
        };
        self.record(TYPE_THREAD, &e.thread_id, kind);
        self.record(TYPE_MAILBOX, mailbox_id, KIND_COUNTS);
        Ok(())
    }

    async fn add_refs(&mut self, email_id: &str, refs: &[String]) -> Result<(), Error> {
        let mut seen = HashSet::new();
        for r in refs {
            if r.is_empty() || r.len() > 998 || !seen.insert(r.as_str()) {
                continue;
            }
            sqlx::query("INSERT INTO email_refs (message_id, email_id) VALUES (?, ?) ON CONFLICT DO NOTHING")
                .bind(r.as_str())
                .bind(email_id)
                .execute(&mut *self.db)
                .await?;
        }
        Ok(())
    }

    /// The thread of an email this one references or that references this one, or "".
    async fn find_thread(&mut self, e: &IndexEmail, refs: &[String]) -> Result<String, Error> {
        if !e.upstream_thread_id.is_empty() {
            let tid = self
                .strings(
                    "SELECT thread_id FROM emails WHERE upstream_thread_id = ? LIMIT 1",
                    &[&e.upstream_thread_id],
                )
                .await?;
            return Ok(tid.into_iter().next().unwrap_or_default());
        }
        if !refs.is_empty() {
            let sql = format!(
                "SELECT thread_id FROM emails WHERE message_id IN ({}) LIMIT 1",
                placeholders(refs.len())
            );
            let args: Vec<&str> = refs.iter().map(String::as_str).collect();
            if let Some(t) = self.strings(&sql, &args).await?.into_iter().next() {
                return Ok(t);
            }
        }
        if !e.message_id.is_empty() {
            let tids = self
                .strings(
                    "SELECT e.thread_id FROM email_refs r JOIN emails e ON e.id = r.email_id \
                     WHERE r.message_id = ? LIMIT 1",
                    &[&e.message_id],
                )
                .await?;
            if let Some(t) = tids.into_iter().next() {
                return Ok(t);
            }
        }
        Ok(String::new())
    }

    /// Email ids of (mailbox, uids).
    async fn uid_emails(&mut self, mailbox_id: &str, uids: &[u32]) -> Result<Vec<String>, Error> {
        let sql = format!(
            "SELECT email_id FROM memberships WHERE mailbox_id = ? AND uid IN ({})",
            placeholders(uids.len())
        );
        let mut q = sqlx::query_scalar::<_, Option<String>>(AssertSqlSafe(sql)).bind(mailbox_id);
        for u in uids {
            q = q.bind(i64::from(*u));
        }
        Ok(q.fetch_all(&mut *self.db)
            .await?
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect())
    }

    async fn delete_uids(&mut self, mailbox_id: &str, uids: &[u32]) -> Result<(), Error> {
        let sql = format!(
            "DELETE FROM memberships WHERE mailbox_id = ? AND uid IN ({})",
            placeholders(uids.len())
        );
        let mut q = sqlx::query(AssertSqlSafe(sql)).bind(mailbox_id);
        for u in uids {
            q = q.bind(i64::from(*u));
        }
        q.execute(&mut *self.db).await?;
        Ok(())
    }

    /// Removes memberships, leaving their emails orphaned (see
    /// IndexEmail::orphaned_from) until attach or destroy_orphans. Nothing is
    /// logged: the email either reappears unchanged or is destroyed later in
    /// the round.
    pub async fn detach(&mut self, mailbox_id: &str, uids: &[u32]) -> Result<(), Error> {
        for chunk in uids.chunks(500) {
            let ids = self.uid_emails(mailbox_id, chunk).await?;
            self.delete_uids(mailbox_id, chunk).await?;
            self.orphan(&ids, mailbox_id).await?;
        }
        Ok(())
    }

    /// Orphans every email of a mailbox (UIDVALIDITY changed).
    pub async fn detach_all(&mut self, mailbox_id: &str) -> Result<(), Error> {
        let ids = self
            .strings(
                "SELECT email_id FROM memberships WHERE mailbox_id = ?",
                &[mailbox_id],
            )
            .await?;
        sqlx::query("DELETE FROM memberships WHERE mailbox_id = ?")
            .bind(mailbox_id)
            .execute(&mut *self.db)
            .await?;
        self.orphan(&ids, mailbox_id).await
    }

    async fn orphan(&mut self, ids: &[String], mailbox_id: &str) -> Result<(), Error> {
        for chunk in ids.chunks(500) {
            // Still in another real folder: only its mailboxIds changed. Only
            // emails left without a real membership become orphans; their
            // virtual memberships (Gmail labels) depended on the one that went.
            let sql = format!(
                "SELECT DISTINCT m.email_id FROM memberships m JOIN mailboxes b ON b.id = m.mailbox_id \
                 WHERE m.email_id IN ({}) AND b.\"virtual\" = ?",
                placeholders(chunk.len())
            );
            let mut q = sqlx::query_scalar::<_, Option<String>>(AssertSqlSafe(sql));
            for id in chunk {
                q = q.bind(id.as_str());
            }
            let placed: Vec<String> = q
                .bind(false)
                .fetch_all(&mut *self.db)
                .await?
                .into_iter()
                .map(Option::unwrap_or_default)
                .collect();
            for id in &placed {
                self.record(TYPE_EMAIL, id, KIND_UPDATED);
            }
            if !placed.is_empty() {
                self.record(TYPE_MAILBOX, mailbox_id, KIND_COUNTS);
            }
            let still: HashSet<&str> = placed.iter().map(String::as_str).collect();
            let gone: Vec<String> = chunk
                .iter()
                .filter(|id| !still.contains(id.as_str()))
                .cloned()
                .collect();
            if gone.is_empty() {
                continue;
            }
            self.drop_virtual(&gone).await?;
            let sql = format!(
                "UPDATE emails SET orphaned_from = ? WHERE id IN ({}) AND \
                 NOT EXISTS (SELECT 1 FROM memberships m WHERE m.email_id = emails.id)",
                placeholders(gone.len())
            );
            let mut q = sqlx::query(AssertSqlSafe(sql)).bind(mailbox_id);
            for id in &gone {
                q = q.bind(id.as_str());
            }
            q.execute(&mut *self.db).await?;
        }
        Ok(())
    }

    /// Deletes the virtual memberships of emails, counting their mailboxes.
    async fn drop_virtual(&mut self, email_ids: &[String]) -> Result<(), Error> {
        let virt: Vec<String> = sqlx::query_scalar::<_, Option<String>>(
            "SELECT id FROM mailboxes WHERE \"virtual\" = ?",
        )
        .bind(true)
        .fetch_all(&mut *self.db)
        .await?
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect();
        if virt.is_empty() {
            return Ok(());
        }
        let cond = format!(
            "email_id IN ({}) AND mailbox_id IN ({})",
            placeholders(email_ids.len()),
            placeholders(virt.len())
        );
        let args: Vec<&str> = email_ids
            .iter()
            .chain(virt.iter())
            .map(String::as_str)
            .collect();
        let mboxes = self
            .strings(
                &format!("SELECT DISTINCT mailbox_id FROM memberships WHERE {cond}"),
                &args,
            )
            .await?;
        if mboxes.is_empty() {
            return Ok(());
        }
        for m in &mboxes {
            self.record(TYPE_MAILBOX, m, KIND_COUNTS);
        }
        let sql = format!("DELETE FROM memberships WHERE {cond}");
        let mut q = sqlx::query(AssertSqlSafe(sql));
        for a in &args {
            q = q.bind(*a);
        }
        q.execute(&mut *self.db).await?;
        Ok(())
    }

    /// The virtual mailboxes an email is in.
    pub async fn virtual_mailboxes(&mut self, email_id: &str) -> Result<Vec<String>, Error> {
        let rows = sqlx::query_scalar::<_, Option<String>>(
            "SELECT m.mailbox_id FROM memberships m JOIN mailboxes b ON b.id = m.mailbox_id \
             WHERE m.email_id = ? AND b.\"virtual\" = ? ORDER BY m.mailbox_id",
        )
        .bind(email_id)
        .bind(true)
        .fetch_all(&mut *self.db)
        .await?;
        Ok(rows.into_iter().map(Option::unwrap_or_default).collect())
    }

    /// Replaces an email's virtual memberships (Gmail labels) with
    /// `mailbox_ids`, under the source folder's uid. A change is an Email
    /// update and changes the counts of the mailboxes it entered or left.
    pub async fn set_virtual(
        &mut self,
        email_id: &str,
        uid: u32,
        mailbox_ids: &[String],
    ) -> Result<(), Error> {
        let cur = self.virtual_mailboxes(email_id).await?;
        let want: HashSet<&str> = mailbox_ids.iter().map(String::as_str).collect();
        let have: HashSet<&str> = cur.iter().map(String::as_str).collect();
        let mut changed = false;
        for m in &cur {
            if !want.contains(m.as_str()) {
                sqlx::query("DELETE FROM memberships WHERE mailbox_id = ? AND email_id = ?")
                    .bind(m.as_str())
                    .bind(email_id)
                    .execute(&mut *self.db)
                    .await?;
                self.record(TYPE_MAILBOX, m, KIND_COUNTS);
                changed = true;
            }
        }
        let mut added = HashSet::new();
        for m in mailbox_ids {
            if have.contains(m.as_str()) || !added.insert(m.as_str()) {
                continue;
            }
            Membership {
                mailbox_id: m.clone(),
                uid,
                email_id: email_id.to_owned(),
                mod_seq: 0,
            }
            .upsert(&mut self.db)
            .await?;
            self.record(TYPE_MAILBOX, m, KIND_COUNTS);
            changed = true;
        }
        if changed {
            self.record(TYPE_EMAIL, email_id, KIND_UPDATED);
        }
        Ok(())
    }

    /// Remembers the labels an email had before the gateway trashed it (None
    /// clears them).
    pub async fn set_trash_labels(
        &mut self,
        email_id: &str,
        labels: Option<&[String]>,
    ) -> Result<(), Error> {
        let v = labels.map(encode_json).unwrap_or_default();
        sqlx::query("UPDATE emails SET trash_labels = ? WHERE id = ?")
            .bind(v)
            .bind(email_id)
            .execute(&mut *self.db)
            .await?;
        Ok(())
    }

    /// Every orphaned email.
    pub async fn orphans(&mut self) -> Result<Vec<Orphan>, Error> {
        let rows = sqlx::query(
            "SELECT id, upstream_id, message_id, size, received_at, orphaned_from FROM emails \
             WHERE orphaned_from <> ''",
        )
        .fetch_all(&mut *self.db)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(Orphan {
                id: super::model::text(r, "id")?,
                upstream_id: super::model::text(r, "upstream_id")?,
                message_id: super::model::text(r, "message_id")?,
                size: super::model::int(r, "size")?,
                received_at: super::model::time(r, "received_at")?,
                from: super::model::text(r, "orphaned_from")?,
            });
        }
        Ok(out)
    }

    /// Gives an orphan its new place. Moving to another mailbox is an Email
    /// update (mailboxIds) and changes both mailboxes' counts; reappearing in
    /// the same mailbox under a new UID (UIDVALIDITY reset) is invisible to
    /// clients.
    pub async fn attach(
        &mut self,
        o: &Orphan,
        mailbox_id: &str,
        uid: u32,
        modseq: u64,
    ) -> Result<(), Error> {
        Membership {
            mailbox_id: mailbox_id.to_owned(),
            uid,
            email_id: o.id.clone(),
            mod_seq: modseq,
        }
        .insert(&mut self.db)
        .await?;
        sqlx::query("UPDATE emails SET orphaned_from = ? WHERE id = ?")
            .bind("")
            .bind(o.id.as_str())
            .execute(&mut *self.db)
            .await?;
        if o.from != mailbox_id {
            self.record(TYPE_EMAIL, &o.id, KIND_UPDATED);
            self.record(TYPE_MAILBOX, mailbox_id, KIND_COUNTS);
            // The folder it left may be gone already (moved out, then deleted).
            if self
                .count("SELECT count(*) FROM mailboxes WHERE id = ?", &[&o.from])
                .await?
                > 0
            {
                self.record(TYPE_MAILBOX, &o.from, KIND_COUNTS);
            }
        }
        Ok(())
    }

    /// Moves a membership to another (mailbox, uid) after the gateway's own
    /// MOVE (COPYUID known): the email keeps its id.
    pub async fn rebind(
        &mut self,
        email_id: &str,
        from_mailbox: &str,
        from_uid: u32,
        to_mailbox: &str,
        to_uid: u32,
    ) -> Result<(), Error> {
        self.delete_uids(from_mailbox, &[from_uid]).await?;
        Membership {
            mailbox_id: to_mailbox.to_owned(),
            uid: to_uid,
            email_id: email_id.to_owned(),
            mod_seq: 0,
        }
        .upsert(&mut self.db)
        .await?;
        sqlx::query("UPDATE emails SET orphaned_from = ? WHERE id = ? AND orphaned_from <> ''")
            .bind("")
            .bind(email_id)
            .execute(&mut *self.db)
            .await?;
        if from_mailbox != to_mailbox {
            self.record(TYPE_EMAIL, email_id, KIND_UPDATED);
            self.record(TYPE_MAILBOX, from_mailbox, KIND_COUNTS);
            self.record(TYPE_MAILBOX, to_mailbox, KIND_COUNTS);
        }
        Ok(())
    }

    /// Deletes a mailbox row whose emails were detached (the folder is gone
    /// upstream; its messages may turn up elsewhere in the same round).
    pub async fn remove_mailbox(&mut self, id: &str) -> Result<(), Error> {
        self.detach_all(id).await?;
        sqlx::query("DELETE FROM mailboxes WHERE id = ?")
            .bind(id)
            .execute(&mut *self.db)
            .await?;
        self.record(TYPE_MAILBOX, id, KIND_DESTROYED);
        Ok(())
    }

    /// Destroys every orphan still unplaced at the end of a round.
    pub async fn destroy_orphans(&mut self) -> Result<usize, Error> {
        let ids = self
            .strings(
                "SELECT id FROM emails WHERE orphaned_from <> '' AND \
                 NOT EXISTS (SELECT 1 FROM memberships m WHERE m.email_id = emails.id)",
                &[],
            )
            .await?;
        // Emails re-placed by a write (rebind) only lose the marker.
        sqlx::query("UPDATE emails SET orphaned_from = ? WHERE orphaned_from <> ''")
            .bind("")
            .execute(&mut *self.db)
            .await?;
        for id in &ids {
            self.destroy_email(id).await?;
        }
        Ok(ids.len())
    }

    /// Deletes memberships and destroys emails left without one (the
    /// gateway's own EXPUNGE).
    pub async fn remove_uids(&mut self, mailbox_id: &str, uids: &[u32]) -> Result<(), Error> {
        for chunk in uids.chunks(500) {
            let ids = self.uid_emails(mailbox_id, chunk).await?;
            self.delete_uids(mailbox_id, chunk).await?;
            for id in &ids {
                self.destroy_if_unplaced(id, mailbox_id).await?;
            }
        }
        Ok(())
    }

    async fn destroy_if_unplaced(&mut self, email_id: &str, mailbox_id: &str) -> Result<(), Error> {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM memberships m JOIN mailboxes b ON b.id = m.mailbox_id \
             WHERE m.email_id = ? AND b.\"virtual\" = ?",
        )
        .bind(email_id)
        .bind(false)
        .fetch_one(&mut *self.db)
        .await?;
        if n > 0 {
            self.record(TYPE_EMAIL, email_id, KIND_UPDATED);
            self.record(TYPE_MAILBOX, mailbox_id, KIND_COUNTS);
            return Ok(());
        }
        // Virtual memberships cannot outlive the real one.
        self.destroy_email(email_id).await?;
        self.record(TYPE_MAILBOX, mailbox_id, KIND_COUNTS);
        Ok(())
    }

    /// Deletes an email with its memberships and references.
    pub async fn destroy_email(&mut self, email_id: &str) -> Result<(), Error> {
        let mboxes = self
            .strings(
                "SELECT mailbox_id FROM memberships WHERE email_id = ?",
                &[email_id],
            )
            .await?;
        sqlx::query("DELETE FROM memberships WHERE email_id = ?")
            .bind(email_id)
            .execute(&mut *self.db)
            .await?;
        self.destroy(email_id, mboxes).await
    }

    /// Records a destroyed draft for Store::deleted_draft and drops the records
    /// past the grace period.
    async fn keep_deleted_draft(
        &mut self,
        email_id: &str,
        body_structure: &str,
    ) -> Result<(), Error> {
        let now = Utc::now();
        sqlx::query("DELETE FROM deleted_drafts WHERE deleted_at <= ?")
            .bind(format_time(&(now - DELETED_DRAFT_GRACE)))
            .execute(&mut *self.db)
            .await?;
        let deleted_at = format_time(&now);
        let res = sqlx::query(
            "UPDATE deleted_drafts SET body_structure = ?, deleted_at = ? WHERE email_id = ?",
        )
        .bind(body_structure)
        .bind(deleted_at.as_str())
        .bind(email_id)
        .execute(&mut *self.db)
        .await?;
        if res.rows_affected() == 0 {
            sqlx::query("INSERT INTO deleted_drafts (email_id, body_structure, deleted_at) VALUES (?, ?, ?)")
                .bind(email_id)
                .bind(body_structure)
                .bind(deleted_at.as_str())
                .execute(&mut *self.db)
                .await?;
        }
        Ok(())
    }

    async fn destroy(&mut self, email_id: &str, mut mboxes: Vec<String>) -> Result<(), Error> {
        let row = sqlx::query(
            "SELECT id, thread_id, orphaned_from, draft, body_structure FROM emails WHERE id = ? ORDER BY id LIMIT 1",
        )
        .bind(email_id)
        .fetch_optional(&mut *self.db)
        .await?;
        let Some(row) = row else { return Ok(()) };
        let thread_id = super::model::text(&row, "thread_id")?;
        let orphaned_from = super::model::text(&row, "orphaned_from")?;
        if super::model::boolean(&row, "draft")? {
            let bs = super::model::text(&row, "body_structure")?;
            self.keep_deleted_draft(email_id, &bs).await?;
        }
        if !orphaned_from.is_empty() {
            mboxes.push(orphaned_from);
        }
        sqlx::query("DELETE FROM email_refs WHERE email_id = ?")
            .bind(email_id)
            .execute(&mut *self.db)
            .await?;
        sqlx::query("DELETE FROM emails WHERE id = ?")
            .bind(email_id)
            .execute(&mut *self.db)
            .await?;
        self.record(TYPE_EMAIL, email_id, KIND_DESTROYED);
        if !mboxes.is_empty() {
            let sql = format!(
                "SELECT id FROM mailboxes WHERE id IN ({})",
                placeholders(mboxes.len())
            );
            let args: Vec<&str> = mboxes.iter().map(String::as_str).collect();
            let live = self.strings(&sql, &args).await?;
            for m in &live {
                self.record(TYPE_MAILBOX, m, KIND_COUNTS);
            }
        }
        let left = self
            .count(
                "SELECT count(*) FROM emails WHERE thread_id = ?",
                &[&thread_id],
            )
            .await?;
        let kind = if left == 0 {
            KIND_DESTROYED
        } else {
            KIND_UPDATED
        };
        self.record(TYPE_THREAD, &thread_id, kind);
        Ok(())
    }

    /// Stores an email's keywords (from IMAP flags) when they changed, and the
    /// membership's MODSEQ. A modseq lower than the stored one is stale data
    /// from a slower reader and is ignored (when both are known).
    pub async fn set_keywords(
        &mut self,
        mailbox_id: &str,
        uid: u32,
        kw: &Keywords,
        modseq: u64,
    ) -> Result<(), Error> {
        let row = sqlx::query("SELECT * FROM memberships WHERE mailbox_id = ? AND uid = ? ORDER BY mailbox_id, uid LIMIT 1")
            .bind(mailbox_id)
            .bind(i64::from(uid))
            .fetch_optional(&mut *self.db)
            .await?;
        let Some(row) = row else { return Ok(()) };
        let m = Membership::from_row(&row)?;
        if modseq != 0 && m.mod_seq != 0 && modseq < m.mod_seq {
            return Ok(());
        }
        if modseq != m.mod_seq && modseq != 0 {
            sqlx::query("UPDATE memberships SET mod_seq = ? WHERE mailbox_id = ? AND uid = ?")
                .bind(i64_of(modseq)?)
                .bind(mailbox_id)
                .bind(i64::from(uid))
                .execute(&mut *self.db)
                .await?;
        }
        let row = sqlx::query("SELECT id, thread_id, keywords, seen, draft FROM emails WHERE id = ? ORDER BY id LIMIT 1")
            .bind(m.email_id.as_str())
            .fetch_optional(&mut *self.db)
            .await?
            .ok_or(Error::NotFound)?;
        let id = super::model::text(&row, "id")?;
        let thread_id = super::model::text(&row, "thread_id")?;
        let enc = kw.json();
        if enc == super::model::text(&row, "keywords")? {
            return Ok(());
        }
        let (seen, draft) = (
            super::model::boolean(&row, "seen")?,
            super::model::boolean(&row, "draft")?,
        );
        sqlx::query("UPDATE emails SET answered = ?, draft = ?, flagged = ?, keywords = ?, seen = ? WHERE id = ?")
            .bind(kw.has("$answered"))
            .bind(kw.has("$draft"))
            .bind(kw.has("$flagged"))
            .bind(enc)
            .bind(kw.has("$seen"))
            .bind(id.as_str())
            .execute(&mut *self.db)
            .await?;
        self.record(TYPE_EMAIL, &id, KIND_UPDATED);
        if seen != kw.has("$seen") || draft != kw.has("$draft") {
            return self.thread_counts(&thread_id).await;
        }
        Ok(())
    }

    /// Marks the counts of every mailbox holding an email of the thread as
    /// changed: unreadEmails of the email's own mailboxes and unreadThreads of
    /// the rest. The flags arrive through one folder (Gmail's hidden All Mail),
    /// so that folder alone is not enough: its change never reaches clients,
    /// and INBOX kept a stale unread count under the new state.
    async fn thread_counts(&mut self, thread_id: &str) -> Result<(), Error> {
        let mboxes = self
            .strings(
                "SELECT DISTINCT m.mailbox_id FROM memberships m JOIN emails e ON e.id = m.email_id \
                 WHERE e.thread_id = ? ORDER BY m.mailbox_id",
                &[thread_id],
            )
            .await?;
        for m in &mboxes {
            self.record(TYPE_MAILBOX, m, KIND_COUNTS);
        }
        Ok(())
    }

    /// Makes `email_id` stand for another message: its row takes `e`'s
    /// content (keeping id, thread and creation time) and its memberships
    /// become the one (mailbox_id, uid). Gmail uses it to give a sent message
    /// its draft's id.
    pub async fn replace_content(
        &mut self,
        email_id: &str,
        e: &mut IndexEmail,
        refs: &[String],
        mailbox_id: &str,
        uid: u32,
        modseq: u64,
    ) -> Result<(), Error> {
        let old = sqlx::query(
            "SELECT id, thread_id, created_at FROM emails WHERE id = ? ORDER BY id LIMIT 1",
        )
        .bind(email_id)
        .fetch_optional(&mut *self.db)
        .await?
        .ok_or(Error::NotFound)?;
        let old_thread = super::model::text(&old, "thread_id")?;
        let old_created = super::model::time(&old, "created_at")?;
        let mboxes = self
            .strings(
                "SELECT mailbox_id FROM memberships WHERE email_id = ?",
                &[email_id],
            )
            .await?;
        for m in &mboxes {
            self.record(TYPE_MAILBOX, m, KIND_COUNTS);
        }
        sqlx::query("DELETE FROM memberships WHERE email_id = ?")
            .bind(email_id)
            .execute(&mut *self.db)
            .await?;
        sqlx::query("DELETE FROM email_refs WHERE email_id = ?")
            .bind(email_id)
            .execute(&mut *self.db)
            .await?;
        e.id = email_id.to_owned();
        e.thread_id = old_thread.clone();
        e.created_at = old_created;
        e.orphaned_from = String::new();
        if e.keywords.is_empty() {
            e.keywords = "{}".to_owned();
        }
        e.update_all(&mut self.db, email_id).await?;
        Membership {
            mailbox_id: mailbox_id.to_owned(),
            uid,
            email_id: email_id.to_owned(),
            mod_seq: modseq,
        }
        .upsert(&mut self.db)
        .await?;
        self.add_refs(email_id, refs).await?;
        self.record(TYPE_EMAIL, email_id, KIND_UPDATED);
        self.record(TYPE_THREAD, &old_thread, KIND_UPDATED);
        self.record(TYPE_MAILBOX, mailbox_id, KIND_COUNTS);
        Ok(())
    }

    /// Gives each orphan the place of its twin: an email with the same stable
    /// key (else the same Message-ID, size and date) that is placed in a real
    /// folder. That is a move another session saw half-done: the copy in the
    /// destination was indexed as a new email while the source still had the
    /// message, and the source lost it only now. The orphan takes the twin's
    /// memberships and keywords and keeps its id; the twin is destroyed (a
    /// client that never saw it sees nothing). It runs before destroy_orphans.
    pub async fn merge_orphans(&mut self) -> Result<usize, Error> {
        let orphans = self.orphans().await?;
        let mut merged = 0;
        for o in &orphans {
            // Only a recent twin: a half-seen move is one or two rounds old,
            // while an old twin is a genuine second copy that must keep its own id.
            let base = "SELECT * FROM emails WHERE created_at >= ? AND (id <> ? AND orphaned_from = '' AND EXISTS (\
                SELECT 1 FROM memberships m JOIN mailboxes b ON b.id = m.mailbox_id \
                WHERE m.email_id = emails.id AND b.\"virtual\" = ?))";
            let window = format_time(&(Utc::now() - MERGE_WINDOW));
            let twin = if !o.upstream_id.is_empty() {
                sqlx::query(AssertSqlSafe(format!(
                    "{base} AND upstream_id = ? ORDER BY created_at DESC LIMIT 1"
                )))
                .bind(window)
                .bind(o.id.as_str())
                .bind(false)
                .bind(o.upstream_id.as_str())
                .fetch_optional(&mut *self.db)
                .await?
            } else {
                if o.message_id.is_empty() {
                    continue;
                }
                sqlx::query(AssertSqlSafe(format!(
                    "{base} AND (upstream_id = '' AND message_id = ? AND size = ? AND received_at = ?) \
                     ORDER BY created_at DESC LIMIT 1"
                )))
                .bind(window)
                .bind(o.id.as_str())
                .bind(false)
                .bind(o.message_id.as_str())
                .bind(o.size)
                .bind(format_time(&o.received_at))
                .fetch_optional(&mut *self.db)
                .await?
            };
            let Some(twin) = twin else { continue };
            let twin = IndexEmail::from_row(&twin)?;
            if twin.id.is_empty() {
                continue;
            }
            let mboxes = self
                .strings(
                    "SELECT mailbox_id FROM memberships WHERE email_id = ?",
                    &[&twin.id],
                )
                .await?;
            sqlx::query("UPDATE memberships SET email_id = ? WHERE email_id = ?")
                .bind(o.id.as_str())
                .bind(twin.id.as_str())
                .execute(&mut *self.db)
                .await?;
            sqlx::query(
                "UPDATE emails SET answered = ?, draft = ?, flagged = ?, keywords = ?, orphaned_from = ?, seen = ? \
                 WHERE id = ?",
            )
            .bind(twin.answered)
            .bind(twin.draft)
            .bind(twin.flagged)
            .bind(twin.keywords.as_str())
            .bind("")
            .bind(twin.seen)
            .bind(o.id.as_str())
            .execute(&mut *self.db)
            .await?;
            // No memberships left: only the row goes.
            self.destroy_email(&twin.id).await?;
            self.record(TYPE_EMAIL, &o.id, KIND_UPDATED);
            self.record(TYPE_MAILBOX, &o.from, KIND_COUNTS);
            for m in &mboxes {
                self.record(TYPE_MAILBOX, m, KIND_COUNTS);
            }
            merged += 1;
        }
        Ok(merged)
    }
}
