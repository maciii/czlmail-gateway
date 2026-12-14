use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{DateTime, Utc};
use tokio::io::AsyncWrite;

use super::Upstream;
use super::message::first_id;
use super::roles::sort_order;
use super::sync::{Round, commit, load_rows};
use crate::pkg::imapc;
use crate::service::mailindex::{self, IndexMailbox, IndexMembership, States, Tx};
use crate::service::upstream::{BoxError, Error, ErrorKind, NotFound, SyncRequest};

/// A rejected operation (the connection is fine).
pub(super) fn rejected(op: &str, err: impl Into<BoxError>) -> Error {
    Error::new(ErrorKind::Rejected, op, err)
}

/// [`NotFound`] with what was missing.
#[derive(Debug, thiserror::Error)]
#[error("{source}: {what}")]
pub(super) struct Missing {
    what: String,
    source: NotFound,
}

pub(super) fn missing(what: impl Into<String>) -> Missing {
    Missing {
        what: what.into(),
        source: NotFound,
    }
}

/// A plain-text reason for a refused operation.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(super) struct Refused(pub(super) String);

/// The folder's UIDVALIDITY changed since the index was synced: the stored
/// UIDs may now name other messages, so nothing is written.
#[derive(Debug, thiserror::Error)]
#[error("folder was rebuilt on the server; sync first")]
struct StaleUids;

#[derive(Clone, Debug)]
pub(super) struct Placed {
    pub(super) email_id: String,
    pub(super) uid: u32,
}

/// How often a move is tried again for messages that the server stored again
/// under a new UID while they were being moved.
const MOVE_ATTEMPTS: u32 = 3;

pub(super) fn uids_of(list: &[Placed]) -> imapc::UidSet {
    list.iter().map(|p| p.uid).collect()
}

pub(super) fn flags_of(keywords: &[String]) -> Vec<String> {
    keywords
        .iter()
        .map(|k| mailindex::keyword_to_flag(k))
        .collect()
}

/// `?, ?, ?` for an IN list.
fn placeholders(n: usize) -> String {
    vec!["?"; n].join(", ")
}

/// Selects `m` for writing (reusing the current selection) and checks that its
/// UIDVALIDITY is still the indexed one.
pub(super) async fn select_rw(c: &mut imapc::Client, m: &IndexMailbox) -> Result<(), Error> {
    let current = c
        .selected()
        .filter(|s| s.name == m.name && !s.read_only)
        .map(|s| s.uid_validity);
    let validity = match current {
        Some(v) => v,
        None => {
            c.select(&m.name, imapc::SelectOptions::default())
                .await?
                .uid_validity
        }
    };
    if m.uid_validity != 0 && validity != m.uid_validity {
        return Err(Error::new(ErrorKind::Unreachable, "select", StaleUids));
    }
    Ok(())
}

/// Marks `uids` \Deleted and expunges them.
pub(super) async fn expunge_uids(
    c: &mut imapc::Client,
    m: &IndexMailbox,
    uids: &imapc::UidSet,
) -> Result<(), Error> {
    select_rw(c, m).await?;
    c.store(uids, imapc::STORE_ADD, &["\\Deleted"], None)
        .await?;
    c.uid_expunge(uids).await?;
    Ok(())
}

/// The first value of header `name` in a raw message.
pub(super) fn header_value(raw: &[u8], name: &str) -> String {
    let text = String::from_utf8_lossy(raw);
    let head = text
        .find("\r\n\r\n")
        .or_else(|| text.find("\n\n"))
        .map_or(&*text, |i| &text[..i]);
    let prefix = format!("{}:", name.to_lowercase());
    for line in head.split('\n') {
        if line.to_lowercase().starts_with(&prefix) {
            return line
                .get(prefix.len()..)
                .unwrap_or_default()
                .trim()
                .to_owned();
        }
    }
    String::new()
}

impl Upstream {
    /// Groups emails by mailbox.
    pub(super) async fn locate(
        &self,
        email_ids: &[String],
    ) -> Result<BTreeMap<String, Vec<Placed>>, Error> {
        let mut out: BTreeMap<String, Vec<Placed>> = BTreeMap::new();
        for chunk in email_ids.chunks(500) {
            // Virtual memberships (Gmail labels) carry another folder's UID.
            let sql = format!(
                "SELECT m.* FROM memberships m JOIN mailboxes b ON b.id = m.mailbox_id \
                 WHERE m.email_id IN ({}) AND b.\"virtual\" = ?",
                placeholders(chunk.len())
            );
            let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
            for id in chunk {
                q = q.bind(id);
            }
            for r in q.bind(false).fetch_all(self.idx.db()).await? {
                let m = IndexMembership::from_row(&r)?;
                out.entry(m.mailbox_id).or_default().push(Placed {
                    email_id: m.email_id,
                    uid: m.uid,
                });
            }
        }
        Ok(out)
    }

    pub(super) async fn mailbox(&self, id: &str) -> Result<IndexMailbox, Error> {
        let row = sqlx::query("SELECT * FROM mailboxes WHERE id = ? ORDER BY id LIMIT 1")
            .bind(id)
            .fetch_optional(self.idx.db())
            .await;
        match row {
            Ok(Some(r)) => Ok(IndexMailbox::from_row(&r)?),
            _ => Err(rejected("mailbox", missing(format!("mailbox {id}")))),
        }
    }

    /// Adds and removes keywords on emails.
    pub(super) async fn store_keywords(
        &self,
        email_ids: &[String],
        add: &[String],
        remove: &[String],
    ) -> Result<States, Error> {
        let _op = self.op.lock().await;
        let mut states = States::new();
        with_conn!(self, c, {
            let wher = self.locate(email_ids).await?;
            for (mbox_id, list) in &wher {
                let m = self.mailbox(mbox_id).await?;
                select_rw(c, &m).await?;
                let mut modseq: HashMap<u32, u64> = HashMap::new();
                let uids = uids_of(list);
                if !add.is_empty() {
                    c.store(
                        &uids,
                        imapc::STORE_ADD,
                        &flags_of(add),
                        Some(&mut |msg: imapc::Message| {
                            if msg.uid != 0 {
                                modseq.insert(msg.uid, msg.mod_seq);
                            }
                        }),
                    )
                    .await?;
                }
                if !remove.is_empty() {
                    c.store(
                        &uids,
                        imapc::STORE_REMOVE,
                        &flags_of(remove),
                        Some(&mut |msg: imapc::Message| {
                            if msg.uid != 0 {
                                modseq.insert(msg.uid, msg.mod_seq);
                            }
                        }),
                    )
                    .await?;
                }
                let uid_list: Vec<u32> = list.iter().map(|p| p.uid).collect();
                let infos = self.idx.uid_keywords(mbox_id, &uid_list).await?;
                commit(&self.idx, &mut states, async |tx: &mut Tx| {
                    for p in list {
                        let mut kw =
                            mailindex::parse_keywords(infos.get(&p.uid).map_or("", String::as_str));
                        for k in add {
                            kw.set(k.to_lowercase());
                        }
                        for k in remove {
                            kw.0.remove(&k.to_lowercase());
                        }
                        let ms = modseq.get(&p.uid).copied().unwrap_or_default();
                        tx.set_keywords(mbox_id, p.uid, &kw, ms).await?;
                    }
                    Ok(())
                })
                .await?;
            }
            Ok(())
        })?;
        Ok(states)
    }

    /// Moves emails to a mailbox; they keep their ids.
    pub(super) async fn move_to(
        &self,
        email_ids: &[String],
        to_mailbox_id: &str,
    ) -> Result<States, Error> {
        let _op = self.op.lock().await;
        let mut states = States::new();
        with_conn!(
            self,
            c,
            self.move_locked(c, &mut states, email_ids, to_mailbox_id)
                .await
        )?;
        Ok(states)
    }

    /// [`Upstream::move_to`] inside a write that already holds the op lock.
    ///
    /// A server may store a message again under a new UID right before the
    /// MOVE (Exchange re-saves a fresh draft when another client of the mailbox
    /// touches it): the MOVE of the old UID then moves nothing and still
    /// answers OK. The sync after the move binds the message's new UID to the
    /// same email, so the move is tried again with it; a message that cannot
    /// be moved is an error, not a silent success.
    pub(super) async fn move_locked(
        &self,
        c: &mut imapc::Client,
        states: &mut States,
        email_ids: &[String],
        to_mailbox_id: &str,
    ) -> Result<(), Error> {
        let mut ids = email_ids.to_vec();
        let mut attempt = 1;
        loop {
            self.move_once_locked(c, states, &ids, to_mailbox_id)
                .await?;
            let left = self.not_in(&ids, to_mailbox_id).await?;
            if left.is_empty() {
                return Ok(());
            }
            if attempt >= MOVE_ATTEMPTS {
                return Err(rejected(
                    "move",
                    Refused(format!(
                        "{} message(s) stayed in their folder after {attempt} moves",
                        left.len()
                    )),
                ));
            }
            tracing::info!(account = %self.cfg.account_id, emails = ?left, attempt, "message changed on the server during a move; moving again");
            ids = left;
            attempt += 1;
        }
    }

    /// The emails that still have a (non-virtual) folder other than `mailbox_id`.
    async fn not_in(&self, email_ids: &[String], mailbox_id: &str) -> Result<Vec<String>, Error> {
        let wher = self.locate(email_ids).await?;
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for (mbox_id, list) in wher {
            if mbox_id == mailbox_id {
                continue;
            }
            for p in list {
                if seen.insert(p.email_id.clone()) {
                    out.push(p.email_id);
                }
            }
        }
        out.sort();
        Ok(out)
    }

    async fn move_once_locked(
        &self,
        c: &mut imapc::Client,
        states: &mut States,
        email_ids: &[String],
        to_mailbox_id: &str,
    ) -> Result<(), Error> {
        let wher = self.locate(email_ids).await?;
        let dest = self.mailbox(to_mailbox_id).await?;
        for (mbox_id, list) in &wher {
            if mbox_id == to_mailbox_id {
                continue;
            }
            let src = self.mailbox(mbox_id).await?;
            select_rw(c, &src).await?;
            let uids = uids_of(list);
            let cu = if self.server_caps().move_ {
                c.move_uids(&uids, &dest.name).await?
            } else {
                let cu = c.copy(&uids, &dest.name).await?;
                c.store(&uids, imapc::STORE_ADD, &["\\Deleted"], None)
                    .await?;
                c.uid_expunge(&uids).await?;
                cu
            };
            self.rebind_or_resync(c, states, list, &src, &dest, cu.as_ref())
                .await?;
        }
        Ok(())
    }

    /// Records a move. With COPYUID every email is rebound to its new UID;
    /// without it the source loses the UIDs and the destination is synced,
    /// which matches the moved messages to their old ids.
    async fn rebind_or_resync(
        &self,
        c: &mut imapc::Client,
        states: &mut States,
        list: &[Placed],
        src: &IndexMailbox,
        dest: &IndexMailbox,
        cu: Option<&imapc::CopyUid>,
    ) -> Result<(), Error> {
        if let Some(cu) = cu
            && cu.uid_validity == dest.uid_validity
        {
            let mapping = cu.map();
            if list.iter().all(|p| mapping.contains_key(&p.uid)) {
                return commit(&self.idx, states, async |tx: &mut Tx| {
                    for p in list {
                        if let Some(&to) = mapping.get(&p.uid) {
                            tx.rebind(&p.email_id, &src.id, p.uid, &dest.id, to).await?;
                        }
                    }
                    Ok(())
                })
                .await;
            }
        }
        // No COPYUID, or one without some of the UIDs (they were gone from the
        // source when the MOVE ran): sync both folders so every email is found
        // where it is now.
        let uids = uids_of(list);
        commit(&self.idx, states, async |tx: &mut Tx| {
            tx.detach(&src.id, &uids).await?;
            Ok(())
        })
        .await?;
        self.resync(c, states, vec![dest.name.clone(), src.name.clone()])
            .await
    }

    /// Runs a sync round for some folders inside a write (the op lock is held).
    pub(super) async fn resync(
        &self,
        c: &mut imapc::Client,
        states: &mut States,
        names: Vec<String>,
    ) -> Result<(), Error> {
        let req = SyncRequest {
            mailboxes: names,
            ..SyncRequest::default()
        };
        Round::new(self, c, req, self.now(), states).run().await
    }

    /// Copies emails; the copies are new emails.
    pub(super) async fn copy_to(
        &self,
        email_ids: &[String],
        to_mailbox_id: &str,
    ) -> Result<(Vec<String>, States), Error> {
        let _op = self.op.lock().await;
        let mut states = States::new();
        let mut created: HashMap<String, String> = HashMap::new(); // source email → copy
        with_conn!(self, c, {
            let wher = self.locate(email_ids).await?;
            let dest = self.mailbox(to_mailbox_id).await?;
            for (mbox_id, list) in &wher {
                let src = self.mailbox(mbox_id).await?;
                select_rw(c, &src).await?;
                let Some(cu) = c.copy(&uids_of(list), &dest.name).await? else {
                    self.resync(c, &mut states, vec![dest.name.clone()]).await?;
                    continue;
                };
                let mapping = cu.map();
                let mut new_uids = Vec::new();
                let mut back: HashMap<u32, String> = HashMap::new();
                for p in list {
                    if let Some(&to) = mapping.get(&p.uid) {
                        new_uids.push(to);
                        back.insert(to, p.email_id.clone());
                    }
                }
                let ids = self.import_uids(c, &mut states, &dest, &new_uids).await?;
                for (uid, id) in ids {
                    if let Some(src_id) = back.get(&uid) {
                        created.insert(src_id.clone(), id);
                    }
                }
            }
            Ok(())
        })?;
        let out = email_ids
            .iter()
            .map(|id| created.get(id).cloned().unwrap_or_default())
            .collect();
        Ok((out, states))
    }

    /// Fetches and creates specific new messages of a folder (APPEND / COPY
    /// results), returning uid → new email id.
    pub(super) async fn import_uids(
        &self,
        c: &mut imapc::Client,
        states: &mut States,
        m: &IndexMailbox,
        uids: &[u32],
    ) -> Result<HashMap<u32, String>, Error> {
        let mut out = HashMap::new();
        if uids.is_empty() {
            return Ok(out);
        }
        let sel = imapc::SelectOptions {
            read_only: true,
            ..imapc::SelectOptions::default()
        };
        c.select(&m.name, sel).await?;
        let msgs = self.fetch_meta(c, uids).await?;
        commit(&self.idx, states, async |tx: &mut Tx| {
            let mut lr = self.label_rows_for(tx).await?;
            for f in &msgs {
                if tx.has_uid(&m.id, f.msg.uid).await? {
                    continue;
                }
                let (mut e, refs) = super::message::to_email(
                    &f.msg,
                    &self.stable_key(&f.msg),
                    &self.thread_key(&f.msg),
                );
                e.preview.clone_from(&f.preview);
                tx.create_email(&mut e, &refs, &m.id, f.msg.uid, f.msg.mod_seq)
                    .await?;
                self.place_labels(tx, lr.as_mut(), m, &e.id, &f.msg).await?;
                out.insert(f.msg.uid, e.id);
            }
            Ok(())
        })
        .await?;
        Ok(out)
    }

    /// Stores a new message and returns its email id.
    pub(super) async fn append_message(
        &self,
        mailbox_id: &str,
        raw: &[u8],
        keywords: &[String],
        received_at: Option<DateTime<Utc>>,
    ) -> Result<(String, States), Error> {
        let m = self.mailbox(mailbox_id).await?;
        let _op = self.op.lock().await;
        let mut states = States::new();
        let mut id = String::new();
        with_conn!(self, c, {
            let date = received_at.map(|d| d.fixed_offset());
            let au = c.append(&m.name, &flags_of(keywords), date, raw).await?;
            if let Some(au) = au
                && (m.uid_validity == 0 || au.uid_validity == m.uid_validity)
            {
                let ids = self.import_uids(c, &mut states, &m, &[au.uid]).await?;
                id = ids.get(&au.uid).cloned().unwrap_or_default();
                return Ok(());
            }
            // No APPENDUID: sync the folder, then find the message by its Message-ID.
            self.resync(c, &mut states, vec![m.name.clone()]).await?;
            let msg_id = first_id(&header_value(raw, "Message-Id"));
            if msg_id.is_empty() {
                return Ok(());
            }
            id = sqlx::query_scalar::<_, String>(
                "SELECT emails.id FROM emails JOIN memberships ms ON ms.email_id = emails.id \
                 WHERE ms.mailbox_id = ? AND emails.message_id = ? ORDER BY ms.uid DESC LIMIT 1",
            )
            .bind(&m.id)
            .bind(&msg_id)
            .fetch_optional(self.idx.db())
            .await?
            .unwrap_or_default();
            Ok(())
        })?;
        Ok((id, states))
    }

    /// Permanently removes emails (\Deleted + UID EXPUNGE).
    pub(super) async fn destroy_emails(&self, email_ids: &[String]) -> Result<States, Error> {
        let _op = self.op.lock().await;
        let mut states = States::new();
        with_conn!(self, c, {
            let wher = self.locate(email_ids).await?;
            for (mbox_id, list) in &wher {
                let m = self.mailbox(mbox_id).await?;
                let uids = uids_of(list);
                expunge_uids(c, &m, &uids).await?;
                commit(&self.idx, &mut states, async |tx: &mut Tx| {
                    tx.remove_uids(mbox_id, &uids).await?;
                    Ok(())
                })
                .await?;
                if !self.server_caps().uidplus {
                    // Plain EXPUNGE removed every \Deleted message of the folder.
                    self.resync(c, &mut states, vec![m.name.clone()]).await?;
                }
            }
            Ok(())
        })?;
        Ok(states)
    }

    /// Creates a folder under `parent_id` ("" for the top level).
    pub(super) async fn create_folder(
        &self,
        parent_id: &str,
        name: &str,
    ) -> Result<(String, States), Error> {
        let _op = self.op.lock().await;
        let mut states = States::new();
        let mut id = String::new();
        with_conn!(self, c, {
            let (full, delim) = self.child_name(c, parent_id, name).await?;
            c.create(&full).await?;
            let _ = c.subscribe(&full).await;
            let st = c.status(&full).await?;
            let mut m = IndexMailbox {
                name: full,
                delimiter: delim,
                parent_id: parent_id.to_owned(),
                subscribed: true,
                sort_order: sort_order(""),
                uid_validity: st.uid_validity,
                uid_next: st.uid_next,
                highest_mod_seq: st.highest_mod_seq,
                messages: st.messages,
                upstream_id: st.mailbox_id,
                attrs: "[]".into(),
                ..IndexMailbox::default()
            };
            commit(&self.idx, &mut states, async |tx: &mut Tx| {
                tx.create_mailbox(&mut m).await?;
                Ok(())
            })
            .await?;
            id = m.id;
            Ok(())
        })?;
        Ok((id, states))
    }

    /// The full IMAP name of `name` under `parent_id`, and the delimiter.
    async fn child_name(
        &self,
        c: &mut imapc::Client,
        parent_id: &str,
        name: &str,
    ) -> Result<(String, String), Error> {
        if parent_id.is_empty() {
            let delim = self.delimiter(c).await?;
            if !delim.is_empty() && name.contains(&delim) {
                return Err(rejected(
                    "name",
                    Refused(format!("name contains the hierarchy delimiter {delim:?}")),
                ));
            }
            return Ok((name.to_owned(), delim));
        }
        let p = self.mailbox(parent_id).await?;
        if p.delimiter.is_empty() {
            return Err(rejected(
                "name",
                Refused("the server has no folder hierarchy".into()),
            ));
        }
        if name.contains(&p.delimiter) {
            return Err(rejected(
                "name",
                Refused(format!(
                    "name contains the hierarchy delimiter {:?}",
                    p.delimiter
                )),
            ));
        }
        Ok((format!("{}{}{name}", p.name, p.delimiter), p.delimiter))
    }

    async fn delimiter(&self, c: &mut imapc::Client) -> Result<String, Error> {
        let known: Option<String> = sqlx::query_scalar(
            "SELECT delimiter FROM mailboxes WHERE delimiter <> '' ORDER BY id LIMIT 1",
        )
        .fetch_optional(self.idx.db())
        .await
        .ok()
        .flatten();
        if let Some(d) = known {
            return Ok(d);
        }
        let mut delim = String::new();
        c.execute(
            "LIST",
            Some(&mut |r: &imapc::Response| {
                if r.typ == "LIST"
                    && let Some(d) = r.fields.get(1)
                {
                    delim = d.string();
                }
            }),
            &[imapc::Arg::from(""), imapc::Arg::from("")],
        )
        .await?;
        Ok(delim)
    }

    /// Renames and/or moves a folder; children follow on the server and in the
    /// index, and every folder keeps its id.
    pub(super) async fn rename_folder(
        &self,
        mailbox_id: &str,
        parent_id: &str,
        name: &str,
    ) -> Result<States, Error> {
        let m = self.mailbox(mailbox_id).await?;
        let _op = self.op.lock().await;
        let mut states = States::new();
        with_conn!(self, c, {
            let (full, _) = self.child_name(c, parent_id, name).await?;
            if full == m.name {
                return Ok(());
            }
            c.rename(&m.name, &full).await?;
            let _ = c.subscribe(&full).await;
            let old = &m.name;
            commit(&self.idx, &mut states, async |tx: &mut Tx| {
                let child_prefix = format!("{old}{}", m.delimiter);
                for mut x in tx.mailboxes().await? {
                    if x.id == m.id {
                        x.name.clone_from(&full);
                        x.parent_id = parent_id.to_owned();
                    } else if !m.delimiter.is_empty() && x.name.starts_with(&child_prefix) {
                        x.name = format!("{full}{}", &x.name[old.len()..]);
                    } else {
                        continue;
                    }
                    tx.update_mailbox(&x, true).await?;
                }
                Ok(())
            })
            .await
        })?;
        Ok(states)
    }

    /// Deletes a folder and the emails in it.
    pub(super) async fn delete_folder(&self, mailbox_id: &str) -> Result<States, Error> {
        let m = self.mailbox(mailbox_id).await?;
        let _op = self.op.lock().await;
        let mut states = States::new();
        with_conn!(self, c, {
            if c.selected().is_some_and(|s| s.name == m.name) {
                let _ = c.unselect().await;
            }
            c.delete(&m.name).await?;
            self.forget(&m.id);
            commit(&self.idx, &mut states, async |tx: &mut Tx| {
                tx.destroy_mailbox(&m.id).await?;
                Ok(())
            })
            .await
        })?;
        Ok(states)
    }

    /// Streams BODY.PEEK[section] of an email; it does not take the op lock,
    /// so reading never waits for a sync round.
    pub(super) async fn fetch_part(
        &self,
        email_id: &str,
        section: &str,
        w: &mut (dyn AsyncWrite + Unpin + Send),
    ) -> Result<(), Error> {
        let row = sqlx::query(
            "SELECT m.* FROM memberships m JOIN mailboxes b ON b.id = m.mailbox_id \
             WHERE m.email_id = ? AND b.\"virtual\" = ? LIMIT 1",
        )
        .bind(email_id)
        .bind(false)
        .fetch_optional(self.idx.db())
        .await;
        let ms = match row {
            Ok(Some(r)) => IndexMembership::from_row(&r).ok(),
            _ => None,
        };
        let Some(ms) = ms.filter(|m| !m.email_id.is_empty()) else {
            return Err(rejected("fetch", missing(format!("email {email_id}"))));
        };
        let m = self.mailbox(&ms.mailbox_id).await?;
        with_conn!(self, c, {
            let mut reused = true;
            if c.selected().is_none_or(|s| s.name != m.name) {
                let sel = imapc::SelectOptions {
                    read_only: true,
                    ..imapc::SelectOptions::default()
                };
                c.select(&m.name, sel).await?;
                reused = false;
            }
            let mut found = c.fetch_body(ms.uid, section, &mut *w).await?;
            if !found && reused {
                // A pooled connection that had the folder selected before
                // another connection appended to it has not been told of the
                // new UID yet, and a UID FETCH beyond what the session knows
                // answers nothing (Gmail): NOOP brings the EXISTS, then the
                // message is there.
                c.noop().await?;
                found = c.fetch_body(ms.uid, section, &mut *w).await?;
            }
            if !found {
                return Err(rejected("fetch", missing("message gone from the server")));
            }
            Ok(())
        })
    }

    /// The first mailbox with `role`.
    pub(super) async fn role_mailbox(&self, role: &str) -> Result<IndexMailbox, Error> {
        let rows = load_rows(&self.idx).await?;
        rows.into_iter()
            .filter(|m| m.role == role)
            .min_by(|a, b| a.name.cmp(&b.name))
            .ok_or_else(|| rejected("mailbox", missing(format!("no {role} mailbox"))))
    }
}
