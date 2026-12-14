use std::collections::{HashMap, HashSet};

use super::gmail_labels::{gm_labels, msg_keywords};
use super::sync::Round;
use crate::pkg::imapc;
use crate::service::mailindex::{IndexMailbox, Keywords, Tx, UidInfo};
use crate::service::upstream::Error;

/// How many of the newest messages a server without CONDSTORE has its flags
/// compared on every check; older ones are compared nightly (deep).
const RECENT_WINDOW: u32 = 2000;

/// What changed in one folder since its sync point.
#[derive(Debug, Default)]
pub(super) struct FolderDelta {
    pub(super) mbox: IndexMailbox,
    pub(super) known: HashMap<u32, UidInfo>,
    /// UIDVALIDITY changed: every old UID is gone.
    pub(super) reset: bool,
    /// Known UIDs no longer there.
    pub(super) vanished: Vec<u32>,
    pub(super) flags: Vec<FlagChange>,
    /// Not indexed yet, newest first.
    pub(super) new_uids: Vec<u32>,
    pub(super) next: SyncPoint,
    /// apply_removals committed.
    pub(super) removed: bool,
    /// The folder could not be selected for import: keep its sync point.
    pub(super) skip: bool,
    pub(super) imported: bool,
    /// Gmail: every message's labels were fetched.
    pub(super) relabel: bool,
}

#[derive(Debug, Default)]
pub(super) struct FlagChange {
    pub(super) uid: u32,
    pub(super) kw: Keywords,
    pub(super) modseq: u64,
    /// Gmail's X-GM-LABELS, when fetched.
    pub(super) labels: Option<Vec<String>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct SyncPoint {
    pub(super) uid_validity: u32,
    pub(super) uid_next: u32,
    pub(super) highest_mod_seq: u64,
    pub(super) messages: u32,
}

impl FolderDelta {
    pub(super) fn changed(&self) -> bool {
        self.reset
            || !self.vanished.is_empty()
            || !self.flags.is_empty()
            || !self.new_uids.is_empty()
    }

    pub(super) async fn apply_removals(&self, tx: &mut Tx) -> Result<(), Error> {
        if self.reset {
            tx.detach_all(&self.mbox.id).await?;
        } else if !self.vanished.is_empty() {
            tx.detach(&self.mbox.id, &self.vanished).await?;
        }
        for f in &self.flags {
            tx.set_keywords(&self.mbox.id, f.uid, &f.kw, f.modseq)
                .await?;
        }
        Ok(())
    }

    /// Sorts one FETCH (UID FLAGS [MODSEQ]) into flag changes and new UIDs.
    pub(super) fn note_fetched(&mut self, m: &imapc::Message, is_new: &mut HashSet<u32>) {
        if m.uid == 0 {
            return;
        }
        let Some(info) = self.known.get(&m.uid) else {
            if is_new.insert(m.uid) {
                self.new_uids.push(m.uid);
            }
            return;
        };
        if !m.has_flags {
            return;
        }
        let kw = msg_keywords(m);
        let labels = gm_labels(m);
        // A label change is invisible in FLAGS: with labels, every fetched
        // message is compared (setting the same labels again is a no-op).
        if labels.is_some()
            || kw.json() != info.keywords
            || m.mod_seq != 0 && m.mod_seq != info.mod_seq
        {
            self.flags.push(FlagChange {
                uid: m.uid,
                kw,
                modseq: m.mod_seq,
                labels,
            });
        }
    }
}

fn point_of(mb: &imapc::Mailbox) -> SyncPoint {
    SyncPoint {
        uid_validity: mb.uid_validity,
        uid_next: mb.uid_next,
        highest_mod_seq: mb.highest_mod_seq,
        messages: mb.exists,
    }
}

fn len32(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

impl Round<'_> {
    /// Selects the folder (read-only) and computes its delta with the best
    /// tier the server offers.
    pub(super) async fn folder_delta(&mut self, m: &IndexMailbox) -> Result<FolderDelta, Error> {
        let known = self.u.idx.folder_uids(&m.id).await?;
        let mut d = FolderDelta {
            mbox: m.clone(),
            known,
            ..FolderDelta::default()
        };
        let mut is_new = HashSet::new();

        if self.caps.qresync && m.uid_validity != 0 && m.highest_mod_seq != 0 {
            let mb = self
                .c
                .select(
                    &m.name,
                    imapc::SelectOptions {
                        read_only: true,
                        qresync: Some(imapc::QResync {
                            uid_validity: m.uid_validity,
                            mod_seq: m.highest_mod_seq,
                        }),
                        ..imapc::SelectOptions::default()
                    },
                )
                .await?;
            d.next = point_of(&mb);
            if mb.uid_validity != m.uid_validity {
                self.reset_delta(&mut d).await?;
                return Ok(d);
            }
            if !mb.no_mod_seq {
                let mut gone = HashSet::new();
                for uid in mb.vanished.iter().copied() {
                    if d.known.contains_key(&uid) && gone.insert(uid) {
                        d.vanished.push(uid);
                    }
                }
                for msg in &mb.changed {
                    d.note_fetched(msg, &mut is_new);
                }
                let expect =
                    len32(d.known.len()) - len32(d.vanished.len()) + len32(d.new_uids.len());
                if i64::from(mb.exists) != expect {
                    self.compare_all(&mut d, &mut is_new).await?;
                    return Ok(d);
                }
                sort_desc(&mut d.new_uids);
                return Ok(d);
            }
        }

        let mb = self
            .c
            .select(
                &m.name,
                imapc::SelectOptions {
                    read_only: true,
                    cond_store: self.caps.condstore,
                    ..imapc::SelectOptions::default()
                },
            )
            .await?;
        d.next = point_of(&mb);
        if m.uid_validity == 0 || mb.uid_validity != m.uid_validity {
            self.reset_delta(&mut d).await?;
            return Ok(d);
        }
        if self.caps.condstore && !mb.no_mod_seq && m.highest_mod_seq != 0 {
            let mut since = m.highest_mod_seq;
            if self.u.relabelling(m) {
                // every message, not only the changed ones
                d.relabel = true;
                since = 0;
            }
            if mb.highest_mod_seq != m.highest_mod_seq || d.relabel {
                let items = self.u.flag_items(&["UID", "FLAGS", "MODSEQ"]);
                let items: Vec<&str> = items.iter().map(String::as_str).collect();
                self.c
                    .fetch(
                        "1:*",
                        &items,
                        imapc::FetchOptions {
                            uid: true,
                            changed_since: since,
                            ..imapc::FetchOptions::default()
                        },
                        Some(&mut |msg: imapc::Message| d.note_fetched(&msg, &mut is_new)),
                        None,
                    )
                    .await?;
            }
            if i64::from(mb.exists) != len32(d.known.len()) + len32(d.new_uids.len()) {
                self.compare_all(&mut d, &mut is_new).await?;
                return Ok(d);
            }
            sort_desc(&mut d.new_uids);
            return Ok(d);
        }
        self.compare_flags(&mut d, &mb, &mut is_new).await?;
        Ok(d)
    }

    /// A new folder or a changed UIDVALIDITY: every current UID is new, and
    /// every indexed one is detached so it can be matched again.
    async fn reset_delta(&mut self, d: &mut FolderDelta) -> Result<(), Error> {
        d.reset = d.mbox.uid_validity != 0 || !d.known.is_empty();
        let all = self.c.search_uids(&[imapc::Arg::atom("ALL")]).await?;
        d.new_uids = all.0;
        sort_desc(&mut d.new_uids);
        Ok(())
    }

    /// Lists every UID to find deletions the counts revealed.
    async fn compare_all(
        &mut self,
        d: &mut FolderDelta,
        is_new: &mut HashSet<u32>,
    ) -> Result<(), Error> {
        let all = self.c.search_uids(&[imapc::Arg::atom("ALL")]).await?;
        let present: HashSet<u32> = all.iter().copied().collect();
        for &uid in all.iter() {
            if !d.known.contains_key(&uid) && is_new.insert(uid) {
                d.new_uids.push(uid);
            }
        }
        d.vanished = d
            .known
            .keys()
            .copied()
            .filter(|u| !present.contains(u))
            .collect();
        // A UID listed as new that is no longer present was added and removed meanwhile.
        d.new_uids.retain(|u| present.contains(u));
        sort_desc(&mut d.new_uids);
        Ok(())
    }

    /// The tier without CONDSTORE: the newest RECENT_WINDOW messages have UIDs
    /// and flags compared; older ones only when their count is off, or
    /// everything on a deep round.
    async fn compare_flags(
        &mut self,
        d: &mut FolderDelta,
        mb: &imapc::Mailbox,
        is_new: &mut HashSet<u32>,
    ) -> Result<(), Error> {
        if mb.exists == 0 {
            d.vanished.extend(d.known.keys().copied());
            return Ok(());
        }
        let whole = self.req.deep || mb.exists <= RECENT_WINDOW;
        let lo = if whole {
            1
        } else {
            mb.exists - RECENT_WINDOW + 1
        };
        let mut present = HashSet::new();
        let mut min_uid = 0u32;
        let items = self.u.flag_items(&["UID", "FLAGS"]);
        let items: Vec<&str> = items.iter().map(String::as_str).collect();
        self.c
            .fetch(
                &imapc::range(lo, 0),
                &items,
                imapc::FetchOptions::default(),
                Some(&mut |msg: imapc::Message| {
                    if msg.uid == 0 {
                        return;
                    }
                    present.insert(msg.uid);
                    if min_uid == 0 || msg.uid < min_uid {
                        min_uid = msg.uid;
                    }
                    d.note_fetched(&msg, is_new);
                }),
                None,
            )
            .await?;
        let mut older = 0i64;
        for &uid in d.known.keys() {
            if whole || uid >= min_uid {
                if !present.contains(&uid) {
                    d.vanished.push(uid);
                }
            } else {
                older += 1;
            }
        }
        if !whole && older != i64::from(mb.exists) - len32(present.len()) {
            d.vanished.clear();
            return self.compare_all(d, is_new).await;
        }
        sort_desc(&mut d.new_uids);
        Ok(())
    }
}

pub(super) fn sort_desc(s: &mut [u32]) {
    s.sort_unstable_by(|a, b| b.cmp(a));
}
