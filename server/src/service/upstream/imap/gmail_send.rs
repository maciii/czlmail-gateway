use std::time::Duration;

use super::gmail::Gmail;
use super::gmail_labels::{GM_DRAFT, LabelRows};
use super::gmail_write::{GmEmail, GmMailboxes, search_msg_ids};
use super::is_operational;
use super::message::{first_id, to_email};
use super::sync::commit;
use super::write::{Refused, header_value, select_rw};
use crate::pkg::imapc;
use crate::service::mailindex::{States, Tx};
use crate::service::upstream::{Error, ErrorKind, SendOptions, SendResult};

/// "gm:<decimal>" as the API's hexadecimal id, "" for any other key.
pub(super) fn gm_hex(key: &str) -> String {
    key.strip_prefix("gm:")
        .and_then(|d| d.parse::<u64>().ok())
        .map(|n| format!("{n:x}"))
        .unwrap_or_default()
}

impl Gmail {
    /// Sends through users.messages.send and indexes the sent message at
    /// once; see `upstream::MessageSender`. The API's id is the message's
    /// X-GM-MSGID (in hex): the message is found in All Mail by it. With a
    /// draft, the draft is deleted and the sent message takes the draft's
    /// Email id. Once the API accepted the message the result is a success;
    /// `email_id` is "" when it could not be indexed yet (the next sync does,
    /// under a new id).
    ///
    /// The whole send holds the op lock, so a sync round cannot index the
    /// sent message as a new email in between.
    pub(super) async fn send_via_api(
        &self,
        raw: &[u8],
        opts: &SendOptions,
    ) -> Result<SendResult, Error> {
        let u = &self.u;
        let _op = u.op.lock().await;
        let thread_id = self.gm_thread(opts, raw).await;
        // The API call runs once, outside with_conn: that body is retried on a
        // lost IMAP connection, which must never send the message twice.
        let sent = self.api.send(raw, &thread_id).await?;
        let mut res = SendResult::default();
        let n = u64::from_str_radix(&sent.id, 16);
        // From here on the message is sent: IMAP problems only mean the index
        // catches up on the next sync (email_id stays "").
        let indexed = with_conn!(u, c, {
            let n = n
                .clone()
                .map_err(|e| Error::new(ErrorKind::Unreachable, "gmail send", e))?;
            self.index_sent(c, &mut res.states, opts, n).await
        });
        match indexed {
            Ok(id) => res.email_id = id,
            Err(e) => {
                tracing::warn!(account = %u.cfg.account_id, id = %sent.id, err = %e, "gmail: message sent, indexing it failed; the next sync picks it up");
            }
        }
        if !res.email_id.is_empty() {
            let t: Option<Option<String>> =
                sqlx::query_scalar("SELECT thread_id FROM emails WHERE id = ? LIMIT 1")
                    .bind(&res.email_id)
                    .fetch_optional(u.idx.db())
                    .await
                    .ok()
                    .flatten();
            res.thread_id = t.flatten().unwrap_or_default();
        }
        Ok(res)
    }

    /// Finds the sent message (X-GM-MSGID `n`) in All Mail and indexes it,
    /// under the draft's id when a draft was sent.
    async fn index_sent(
        &self,
        c: &mut imapc::Client,
        states: &mut States,
        opts: &SendOptions,
        n: u64,
    ) -> Result<String, Error> {
        let u = &self.u;
        let mb = self.load_mailboxes().await?;
        let mut draft: Option<GmEmail> = None;
        if !opts.draft_email_id.is_empty() {
            // Only a draft is deleted: the caller may submit any email.
            let is_draft: bool =
                sqlx::query_scalar::<_, bool>("SELECT draft FROM emails WHERE id = ? LIMIT 1")
                    .bind(&opts.draft_email_id)
                    .fetch_optional(u.idx.db())
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or(false);
            // The \Draft label counts too: indexes written before msg_keywords
            // have Gmail drafts without $draft.
            if let Ok(list) = self
                .load_emails(&mb, std::slice::from_ref(&opts.draft_email_id))
                .await
                && let Some(e) = list.into_iter().next()
                && (is_draft || e.labels.iter().any(|l| l == GM_DRAFT))
            {
                draft = Some(e);
            }
        }
        let uid = self.find_in_all_mail(c, &mb, &n.to_string()).await?;
        if let Some(d) = &mut draft {
            // The draft goes in any case (it was sent); on a retry it is
            // already in Trash and only expunged again.
            self.drop_draft(c, states, &mb, d).await?;
        }
        if uid == 0 {
            return Ok(String::new()); // not visible yet: the next sync imports it under a new id
        }
        let Some(draft) = draft else {
            let ids = u.import_uids(c, states, &mb.all, &[uid]).await?;
            if let Some(id) = ids.get(&uid) {
                return Ok(id.clone());
            }
            return Ok(self.email_at(&mb.all.id, uid).await); // a retry indexed it already
        };
        self.bind_to(c, states, &mb, uid, &draft.id).await?;
        Ok(draft.id)
    }

    /// The email of (mailbox, uid), "" when not indexed.
    async fn email_at(&self, mailbox_id: &str, uid: u32) -> String {
        sqlx::query_scalar::<_, String>(
            "SELECT email_id FROM memberships WHERE mailbox_id = ? AND uid = ? LIMIT 1",
        )
        .bind(mailbox_id)
        .bind(i64::from(uid))
        .fetch_optional(self.u.idx.db())
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
    }

    /// The Gmail threadId (hex X-GM-THRID) for a message: the draft's, the
    /// answered email's, or the thread of its In-Reply-To.
    async fn gm_thread(&self, opts: &SendOptions, raw: &[u8]) -> String {
        let db = self.u.idx.db();
        for id in [&opts.draft_email_id, &opts.in_reply_to_email_id] {
            if id.is_empty() {
                continue;
            }
            let t: Option<Option<String>> =
                sqlx::query_scalar("SELECT upstream_thread_id FROM emails WHERE id = ? LIMIT 1")
                    .bind(id)
                    .fetch_optional(db)
                    .await
                    .ok()
                    .flatten();
            let t = gm_hex(&t.flatten().unwrap_or_default());
            if !t.is_empty() {
                return t;
            }
        }
        let irt = first_id(&header_value(raw, "In-Reply-To"));
        if !irt.is_empty() {
            let t: Option<Option<String>> = sqlx::query_scalar(
                "SELECT upstream_thread_id FROM emails WHERE message_id = ? AND orphaned_from = '' \
                 ORDER BY id LIMIT 1",
            )
            .bind(&irt)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
            return gm_hex(&t.flatten().unwrap_or_default());
        }
        String::new()
    }

    /// Finds a message just sent, retrying briefly while Gmail files it.
    async fn find_in_all_mail(
        &self,
        c: &mut imapc::Client,
        mb: &GmMailboxes,
        msg_id: &str,
    ) -> Result<u32, Error> {
        let mut attempt: u32 = 0;
        loop {
            // A fresh SELECT, so the folder view includes the new message.
            if let Err(e) = c.unselect().await {
                let e = Error::from(e);
                if !is_operational(&e) {
                    return Err(e);
                }
            }
            let found =
                search_msg_ids(c, &mb.all.name, &[("sent".to_owned(), msg_id.to_owned())]).await?;
            let uid = found.get("sent").copied().unwrap_or(0);
            if uid != 0 || attempt >= 3 {
                return Ok(uid);
            }
            tokio::time::sleep(Duration::from_millis(u64::from(attempt + 1) * 300)).await;
            attempt += 1;
        }
    }

    /// Deletes a sent draft on the server: to Trash, then expunged there. Its
    /// index row stays, for bind_to.
    async fn drop_draft(
        &self,
        c: &mut imapc::Client,
        states: &mut States,
        mb: &GmMailboxes,
        d: &mut GmEmail,
    ) -> Result<(), Error> {
        if d.src == mb.all.id {
            self.move_out(
                c,
                states,
                mb,
                std::slice::from_mut(d),
                &[0],
                Some(&mb.trash),
                false,
            )
            .await?;
            if d.src == mb.all.id {
                return Err(Error::new(
                    ErrorKind::Unreachable,
                    "gmail send",
                    Refused("gmail: draft not found in Trash after moving it".into()),
                ));
            }
        }
        if d.src != mb.trash.id {
            return Ok(()); // in Spam: leave it
        }
        select_rw(c, &mb.trash).await?;
        let uids = imapc::UidSet(vec![d.uid]);
        c.store(&uids, imapc::STORE_ADD, &["\\Deleted"], None)
            .await?;
        c.uid_expunge(&uids).await?;
        Ok(())
    }

    /// Indexes All Mail's `uid` as `email_id` (the sent draft).
    async fn bind_to(
        &self,
        c: &mut imapc::Client,
        states: &mut States,
        mb: &GmMailboxes,
        uid: u32,
        email_id: &str,
    ) -> Result<(), Error> {
        let u = &self.u;
        let all = &mb.all;
        let sel = imapc::SelectOptions {
            read_only: true,
            ..imapc::SelectOptions::default()
        };
        c.select(&all.name, sel).await?;
        let msgs = u.fetch_meta(c, &[uid]).await?;
        let Some(f) = msgs.first() else {
            return Ok(());
        };
        commit(&u.idx, states, async |tx: &mut Tx| {
            let (mut e, refs) = to_email(&f.msg, &u.stable_key(&f.msg), &u.thread_key(&f.msg));
            e.preview.clone_from(&f.preview);
            tx.replace_content(email_id, &mut e, &refs, &all.id, uid, f.msg.mod_seq)
                .await?;
            tx.set_trash_labels(email_id, None).await?;
            let mut lr = LabelRows::load(tx).await?;
            u.place_labels(tx, Some(&mut lr), all, email_id, &f.msg)
                .await
        })
        .await
    }
}
