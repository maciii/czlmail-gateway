use super::model::IndexEmail;
use sqlx::AssertSqlSafe;

use super::tx::{Membership, Tx};
use super::values::{format_time, parse_keywords};
use super::{Error, KIND_COUNTS, KIND_UPDATED, TYPE_EMAIL, TYPE_MAILBOX};

impl Tx {
    /// Makes a message the server stored on its own (its copy of a sent draft)
    /// continue an existing email: `email_id` gets the membership (mailbox_id,
    /// uid) and the copy's metadata, and keeps its id and thread. Memberships
    /// it already has stay until the caller removes them (remove_uids), so a
    /// sync round that sees the copy first never leaves the email without a
    /// mailbox.
    pub async fn bind(
        &mut self,
        email_id: &str,
        e: &IndexEmail,
        mailbox_id: &str,
        uid: u32,
        modseq: u64,
    ) -> Result<(), Error> {
        let exists: Option<String> =
            sqlx::query_scalar("SELECT id FROM emails WHERE id = ? ORDER BY id LIMIT 1")
                .bind(email_id)
                .fetch_optional(&mut *self.db)
                .await?;
        if exists.is_none() {
            return Err(Error::NotFound);
        }
        let kw = parse_keywords(&e.keywords);
        // The gateway may have added the Message-ID when sending.
        let message_id = if e.message_id.is_empty() {
            ""
        } else {
            ", message_id = ?"
        };
        let sql = format!(
            "UPDATE emails SET answered = ?, body_structure = ?, draft = ?, flagged = ?, has_attachment = ?, \
             keywords = ?{message_id}, orphaned_from = ?, preview = ?, received_at = ?, seen = ?, size = ?, \
             upstream_id = ? WHERE id = ?"
        );
        let mut q = sqlx::query(AssertSqlSafe(sql))
            .bind(kw.has("$answered"))
            .bind(e.body_structure.as_str())
            .bind(kw.has("$draft"))
            .bind(kw.has("$flagged"))
            .bind(e.has_attachment)
            .bind(kw.json());
        if !e.message_id.is_empty() {
            q = q.bind(e.message_id.as_str());
        }
        q.bind("")
            .bind(e.preview.as_str())
            .bind(format_time(&e.received_at))
            .bind(kw.has("$seen"))
            .bind(e.size)
            .bind(e.upstream_id.as_str())
            .bind(email_id)
            .execute(&mut *self.db)
            .await?;
        Membership {
            mailbox_id: mailbox_id.to_owned(),
            uid,
            email_id: email_id.to_owned(),
            mod_seq: modseq,
        }
        .upsert(&mut self.db)
        .await?;
        self.record(TYPE_EMAIL, email_id, KIND_UPDATED);
        self.record(TYPE_MAILBOX, mailbox_id, KIND_COUNTS);
        Ok(())
    }
}
