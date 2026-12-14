use std::collections::{BTreeMap, HashMap, HashSet};

use futures_util::future::BoxFuture;

use super::gmail_labels::{LabelRows, msg_keywords};
use super::message::{PREVIEW_BYTES, fallback_key, make_preview, preview_part, to_email};
use super::sync::{Round, commit};
use super::sync_folder::FolderDelta;
use super::{Upstream, is_operational};
use crate::pkg::imapc;
use crate::service::mailindex::{Orphan, Store, Tx};
use crate::service::upstream::Error;
use crate::service::upstream::errors::find_status;

/// How many new messages are fetched and committed together.
pub(super) const IMPORT_BATCH: usize = 500;

/// Finds the orphan a newly seen message continues: the same stable server
/// id, else the same (Message-ID, size, INTERNALDATE).
#[derive(Debug, Default)]
pub(super) struct OrphanMatcher {
    by_key: HashMap<String, Vec<Orphan>>,
    by_fallback: HashMap<String, Vec<Orphan>>,
    used: HashSet<String>,
    left: usize,
}

impl OrphanMatcher {
    pub(super) async fn new(idx: &Store) -> Result<Self, Error> {
        let mut m = Self::default();
        idx.write(async |tx: &mut Tx| {
            for o in tx.orphans().await? {
                m.add(o);
            }
            Ok::<_, Error>(())
        })
        .await?;
        Ok(m)
    }

    fn add(&mut self, o: Orphan) {
        if !o.upstream_id.is_empty() {
            self.by_key
                .entry(o.upstream_id.clone())
                .or_default()
                .push(o.clone());
        }
        let fb = fallback_key(&o.message_id, o.size, o.received_at);
        self.by_fallback.entry(fb).or_default().push(o);
        self.left += 1;
    }

    /// Adds orphans created after the matcher was built (a sweep detached more).
    pub(super) async fn refresh(&mut self, tx: &mut Tx) -> Result<(), Error> {
        let list = tx.orphans().await?;
        let have: HashSet<String> = self
            .by_fallback
            .values()
            .flatten()
            .map(|o| o.id.clone())
            .collect();
        for o in list {
            if !have.contains(&o.id) && !self.used.contains(&o.id) {
                self.add(o);
            }
        }
        Ok(())
    }

    fn take(&mut self, key: &str, fallback: &str) -> Option<Orphan> {
        let list = if key.is_empty() {
            self.by_fallback.get(fallback)
        } else {
            // A stable key that does not match must not fall back: it is
            // another message.
            self.by_key.get(key)
        }?;
        let o = list.iter().find(|o| !self.used.contains(&o.id))?.clone();
        self.used.insert(o.id.clone());
        self.left = self.left.saturating_sub(1);
        Some(o)
    }
}

/// One new message with its preview.
#[derive(Debug)]
pub(super) struct Fetched {
    pub(super) msg: imapc::Message,
    pub(super) preview: String,
}

impl Upstream {
    /// The server's stable id for a message, "" when it has none.
    pub(super) fn stable_key(&self, m: &imapc::Message) -> String {
        if let Some(f) = &self.opts.dialect.stable_key {
            let k = f(m);
            if !k.is_empty() {
                return k;
            }
        }
        if !m.email_id.is_empty() {
            return format!("oid:{}", m.email_id);
        }
        if !m.x_guid.is_empty() {
            return format!("guid:{}", m.x_guid);
        }
        String::new()
    }

    pub(super) fn thread_key(&self, m: &imapc::Message) -> String {
        if let Some(f) = &self.opts.dialect.thread_key {
            let k = f(m);
            if !k.is_empty() {
                return k;
            }
        }
        if !m.thread_id.is_empty() {
            return format!("oid:{}", m.thread_id);
        }
        String::new()
    }

    /// The FETCH items of a new message.
    fn meta_items(&self) -> Vec<String> {
        let caps = self.server_caps();
        let mut items: Vec<String> = [
            "UID",
            "FLAGS",
            "INTERNALDATE",
            "RFC822.SIZE",
            "ENVELOPE",
            "BODY.PEEK[HEADER.FIELDS (REFERENCES)]",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        if !caps.no_body_structure {
            items.push("BODYSTRUCTURE".into());
        }
        if caps.condstore {
            items.push("MODSEQ".into());
        }
        if caps.object_id {
            items.push("EMAILID".into());
            items.push("THREADID".into());
        } else if caps.xguid {
            items.push("X-GUID".into());
        }
        items.extend(self.opts.dialect.fetch_items.iter().cloned());
        items
    }

    async fn fetch_items(
        &self,
        c: &mut imapc::Client,
        set: &str,
        order: &mut Vec<Fetched>,
        by_uid: &mut HashMap<u32, usize>,
    ) -> Result<(), imapc::Error> {
        let items = self.meta_items();
        let items: Vec<&str> = items.iter().map(String::as_str).collect();
        c.fetch(
            set,
            &items,
            imapc::FetchOptions {
                uid: true,
                ..imapc::FetchOptions::default()
            },
            Some(&mut |m: imapc::Message| {
                if m.uid == 0 || by_uid.contains_key(&m.uid) {
                    return;
                }
                by_uid.insert(m.uid, order.len());
                order.push(Fetched {
                    msg: m,
                    preview: String::new(),
                });
            }),
            None,
        )
        .await
    }

    /// Fetches metadata and previews of `uids` in the selected folder.
    pub(super) async fn fetch_meta(
        &self,
        c: &mut imapc::Client,
        uids: &[u32],
    ) -> Result<Vec<Fetched>, Error> {
        let mut order = Vec::new();
        let mut by_uid = HashMap::new();
        let set = imapc::UidSet(uids.to_vec()).compact();
        let mut res = self.fetch_items(c, &set, &mut order, &mut by_uid).await;
        if let Err(imapc::Error::Status(se)) = &res
            && se.status == "BAD"
            && !self.server_caps().no_body_structure
        {
            // A server without BODYSTRUCTURE: index without it (no attachment
            // flag, preview from the raw text).
            self.shared().caps.no_body_structure = true;
            tracing::warn!(account = %self.cfg.account_id, err = %se, "server rejects BODYSTRUCTURE; indexing without it");
            res = self.fetch_items(c, &set, &mut order, &mut by_uid).await;
        }
        res?;
        // One FETCH per distinct preview section ("1", "1.1", ...): usually a handful.
        let mut sections: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        for f in &order {
            if let Some(p) = preview_source(&f.msg) {
                sections.entry(p.path.clone()).or_default().push(f.msg.uid);
            }
        }
        for (sec, list) in sections {
            let item = format!("BODY.PEEK[{sec}]<0.{PREVIEW_BYTES}>");
            let mut got: Vec<(u32, Vec<u8>)> = Vec::new();
            c.fetch(
                &imapc::UidSet(list).compact(),
                &["UID", &item],
                imapc::FetchOptions {
                    uid: true,
                    ..imapc::FetchOptions::default()
                },
                Some(&mut |m: imapc::Message| {
                    if let Some(raw) = m.sections.get(&sec) {
                        got.push((m.uid, raw.clone()));
                    }
                }),
                None,
            )
            .await?;
            for (uid, raw) in got {
                if let Some(f) = by_uid.get(&uid).and_then(|&i| order.get_mut(i))
                    && let Some(p) = preview_source(&f.msg)
                {
                    f.preview = make_preview(&p, &raw);
                }
            }
        }
        Ok(order)
    }

    /// [`Upstream::fetch_meta`] that survives a NO for some messages (Gmail:
    /// "Some messages could not be FETCHed"): the batch is split until the
    /// failing UIDs are isolated and skipped, so one broken message cannot
    /// stall the sync. Skipped UIDs are tried again next round.
    pub(super) fn fetch_meta_tolerant<'a>(
        &'a self,
        c: &'a mut imapc::Client,
        uids: &'a [u32],
    ) -> BoxFuture<'a, Result<Vec<Fetched>, Error>> {
        Box::pin(async move {
            let err = match self.fetch_meta(c, uids).await {
                Ok(v) => return Ok(v),
                Err(e) => e,
            };
            if !find_status(&err).is_some_and(|se| se.status == "NO") {
                return Err(err);
            }
            if uids.len() == 1 {
                tracing::warn!(account = %self.cfg.account_id, uid = uids.first().copied().unwrap_or_default(), err = %err, "skipping a message the server cannot fetch");
                return Ok(Vec::new());
            }
            let (a, b) = uids.split_at(uids.len() / 2);
            let mut out = self.fetch_meta_tolerant(c, a).await?;
            out.extend(self.fetch_meta_tolerant(c, b).await?);
            Ok(out)
        })
    }
}

/// The part the preview is read from; without a body structure, the message
/// text as plain text.
pub(super) fn preview_source(m: &imapc::Message) -> Option<imapc::BodyPart> {
    match &m.body {
        None => Some(imapc::BodyPart {
            path: "TEXT".into(),
            typ: "text".into(),
            subtype: "plain".into(),
            ..imapc::BodyPart::default()
        }),
        Some(b) => preview_part(b).cloned(),
    }
}

impl Round<'_> {
    /// Fetches the folder's new messages in batches, newest first, and commits
    /// each batch: a continued orphan is re-attached, anything else created.
    pub(super) async fn import_folder(&mut self, d: &mut FolderDelta) -> Result<(), Error> {
        if d.new_uids.is_empty() {
            return Ok(());
        }
        if self.c.selected().is_none_or(|s| s.name != d.mbox.name) {
            let sel = imapc::SelectOptions {
                read_only: true,
                ..imapc::SelectOptions::default()
            };
            if let Err(e) = self.c.select(&d.mbox.name, sel).await {
                let e = Error::from(e);
                if is_operational(&e) {
                    // The folder went away meanwhile: keep its old sync point,
                    // the next LIST removes it.
                    d.skip = true;
                    return Ok(());
                }
                return Err(e);
            }
        }
        let u = self.u;
        let mut matcher = self.matcher.take().unwrap_or_default();
        let res = async {
            for batch in d.new_uids.chunks(IMPORT_BATCH) {
                let msgs = u.fetch_meta_tolerant(self.c, batch).await?;
                commit(&u.idx, self.states, async |tx: &mut Tx| {
                    let mut lr = u.label_rows_for(tx).await?;
                    for f in &msgs {
                        place(u, tx, lr.as_mut(), d, f, &mut matcher).await?;
                    }
                    Ok(())
                })
                .await?;
                self.done += batch.len();
                if let Some(p) = &self.req.progress
                    && !u.idx.ready()
                {
                    p(self.done.min(self.total), self.total);
                }
            }
            Ok::<_, Error>(())
        }
        .await;
        self.matcher = Some(matcher);
        res
    }
}

async fn place(
    u: &Upstream,
    tx: &mut Tx,
    lr: Option<&mut LabelRows>,
    d: &FolderDelta,
    f: &Fetched,
    matcher: &mut OrphanMatcher,
) -> Result<(), Error> {
    let m = &f.msg;
    if tx.has_uid(&d.mbox.id, m.uid).await? {
        return Ok(()); // already imported by an interrupted round
    }
    let key = u.stable_key(m);
    let (mut e, refs) = to_email(m, &key, &u.thread_key(m));
    e.preview = f.preview.clone();
    if let Some(o) = matcher.take(&key, &fallback_key(&e.message_id, e.size, e.received_at)) {
        tx.attach(&o, &d.mbox.id, m.uid, m.mod_seq).await?;
        tx.set_keywords(&d.mbox.id, m.uid, &msg_keywords(m), 0)
            .await?;
        return u.place_labels(tx, lr, &d.mbox, &o.id, m).await;
    }
    if u.bind_sent_copy(tx, &d.mbox.id, m, &e).await? {
        return Ok(()); // a sent draft's server copy: it keeps the draft's id, not a new delivery
    }
    tx.create_email(&mut e, &refs, &d.mbox.id, m.uid, m.mod_seq)
        .await?;
    u.place_labels(tx, lr, &d.mbox, &e.id, m).await?;
    tx.delivered(&e.id);
    Ok(())
}
