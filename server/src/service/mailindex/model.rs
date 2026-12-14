//! Rows of one upstream's own database (data/upstreams/<accountId>.sqlite),
//! never of gateway.sqlite. The mailindex package owns them.

use chrono::{DateTime, Utc};
use sqlx::AssertSqlSafe;
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, SqliteConnection};

use super::values::{format_time, parse_time, zero_time};

/// IndexMeta is the single row (id 1) describing the index and its changelog.
#[derive(Debug, Clone, PartialEq)]
pub struct IndexMeta {
    pub id: i64,
    /// Generation is the first half of every state string: the index's creation
    /// time in Unix seconds, so a recreated index never accepts an old state.
    pub generation: i64,
    /// Seq is the last changelog sequence number handed out.
    pub seq: i64,
    /// MailboxSeq, EmailSeq and ThreadSeq are the last seq of each type: the type's state.
    pub mailbox_seq: i64,
    pub email_seq: i64,
    pub thread_seq: i64,
    /// Changes since a state below MinSeq cannot be calculated (trimmed).
    pub min_seq: i64,
    /// Set once the first full import finished; before that there is no state.
    pub ready: bool,
    pub last_full_sync: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

impl Default for IndexMeta {
    fn default() -> Self {
        Self {
            id: 0,
            generation: 0,
            seq: 0,
            mailbox_seq: 0,
            email_seq: 0,
            thread_seq: 0,
            min_seq: 0,
            ready: false,
            last_full_sync: None,
            updated_at: zero_time(),
        }
    }
}

/// IndexMailbox is one upstream folder.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct IndexMailbox {
    pub id: String,
    /// Full IMAP name, decoded.
    pub name: String,
    pub delimiter: String,
    pub parent_id: String,
    /// JMAP role: inbox, sent, drafts, trash, junk, archive, all, flagged, important.
    pub role: String,
    /// JSON array of LIST attributes.
    pub attrs: String,
    pub no_select: bool,
    pub subscribed: bool,
    pub sort_order: i64,
    /// The OBJECTID MAILBOXID.
    pub upstream_id: String,
    /// Hidden rows are folders the engine syncs that are not JMAP mailboxes
    /// (Gmail's [Gmail]/All Mail, the source of the labels). Readers skip them
    /// and their memberships.
    pub hidden: bool,
    /// Virtual rows have no IMAP folder of their own: their memberships are
    /// derived from a source folder's messages (Gmail labels, the Archive
    /// mailbox), with the source folder's UID. The engine never selects them.
    pub virtual_: bool,
    /// The Gmail label a virtual mailbox stands for, as X-GM-LABELS shows it
    /// (\Inbox, \Sent, \Draft, Work/Projects); "" for Archive.
    pub label: String,
    // Sync point, committed with the index rows it covers.
    pub uid_validity: u32,
    pub uid_next: u32,
    pub highest_mod_seq: u64,
    // Last STATUS seen, for change detection.
    pub messages: u32,
    pub unseen: u32,
    /// The last time the folder was compared.
    pub synced_at: Option<DateTime<Utc>>,
    /// The last time the folder had changes.
    pub changed_at: Option<DateTime<Utc>>,
}

/// IndexEmail is one message. Address and list fields are JSON.
#[derive(Debug, Clone, PartialEq)]
pub struct IndexEmail {
    pub id: String,
    pub thread_id: String,
    /// The stable upstream key: "oid:<EMAILID>", "guid:<X-GUID>" or "".
    pub upstream_id: String,
    /// OBJECTID THREADID / X-GM-THRID.
    pub upstream_thread_id: String,
    /// Without angle brackets.
    pub message_id: String,
    /// JSON []string.
    pub in_reply_to: String,
    /// JSON []string (column refs).
    pub references: String,
    pub subject: String,
    /// JSON [{name,email}] (column from_addr).
    pub from: String,
    pub sender: String,
    pub reply_to: String,
    /// Column to_addr.
    pub to: String,
    pub cc: String,
    pub bcc: String,
    pub sent_at: Option<DateTime<Utc>>,
    pub received_at: DateTime<Utc>,
    pub size: i64,
    pub preview: String,
    pub has_attachment: bool,
    /// JSON object {"$seen":true}.
    pub keywords: String,
    pub seen: bool,
    pub flagged: bool,
    pub draft: bool,
    pub answered: bool,
    /// JSON imapc.BodyPart; paths are IMAP sections.
    pub body_structure: String,
    /// Set while the email has lost its membership during a sync round (it
    /// vanished from that mailbox) and may still be found elsewhere (an external
    /// move, or a UIDVALIDITY reset). The round either re-attaches or destroys
    /// it, so readers treat a non-empty value as "not found".
    pub orphaned_from: String,
    /// The Gmail labels (JSON []string) an email had when the gateway moved it
    /// to Trash, restored when it leaves Trash again.
    pub trash_labels: String,
    pub created_at: DateTime<Utc>,
}

impl Default for IndexEmail {
    fn default() -> Self {
        Self {
            id: String::new(),
            thread_id: String::new(),
            upstream_id: String::new(),
            upstream_thread_id: String::new(),
            message_id: String::new(),
            in_reply_to: String::new(),
            references: String::new(),
            subject: String::new(),
            from: String::new(),
            sender: String::new(),
            reply_to: String::new(),
            to: String::new(),
            cc: String::new(),
            bcc: String::new(),
            sent_at: None,
            received_at: zero_time(),
            size: 0,
            preview: String::new(),
            has_attachment: false,
            keywords: String::new(),
            seen: false,
            flagged: false,
            draft: false,
            answered: false,
            body_structure: String::new(),
            orphaned_from: String::new(),
            trash_labels: String::new(),
            created_at: zero_time(),
        }
    }
}

/// IndexMembership places an email in a mailbox under a UID.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IndexMembership {
    pub mailbox_id: String,
    pub uid: u32,
    pub email_id: String,
    pub mod_seq: u64,
}

// Column readers: NULL reads as the zero value, as GORM scans it.

pub(crate) fn text(row: &SqliteRow, col: &str) -> Result<String, sqlx::Error> {
    Ok(row.try_get::<Option<String>, _>(col)?.unwrap_or_default())
}

pub(crate) fn int(row: &SqliteRow, col: &str) -> Result<i64, sqlx::Error> {
    Ok(row.try_get::<Option<i64>, _>(col)?.unwrap_or_default())
}

pub(crate) fn uint32(row: &SqliteRow, col: &str) -> Result<u32, sqlx::Error> {
    u32::try_from(int(row, col)?).map_err(|e| sqlx::Error::ColumnDecode {
        index: col.to_owned(),
        source: Box::new(e),
    })
}

pub(crate) fn uint64(row: &SqliteRow, col: &str) -> Result<u64, sqlx::Error> {
    u64::try_from(int(row, col)?).map_err(|e| sqlx::Error::ColumnDecode {
        index: col.to_owned(),
        source: Box::new(e),
    })
}

pub(crate) fn boolean(row: &SqliteRow, col: &str) -> Result<bool, sqlx::Error> {
    Ok(row.try_get::<Option<bool>, _>(col)?.unwrap_or_default())
}

pub(crate) fn opt_time(row: &SqliteRow, col: &str) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    match row.try_get::<Option<String>, _>(col)? {
        None => Ok(None),
        Some(s) => parse_time(&s)
            .map(Some)
            .ok_or_else(|| sqlx::Error::ColumnDecode {
                index: col.to_owned(),
                source: format!("bad time {s:?}").into(),
            }),
    }
}

pub(crate) fn time(row: &SqliteRow, col: &str) -> Result<DateTime<Utc>, sqlx::Error> {
    Ok(opt_time(row, col)?.unwrap_or_else(zero_time))
}

pub(crate) fn opt_time_text(t: &Option<DateTime<Utc>>) -> Option<String> {
    t.as_ref().map(format_time)
}

/// Converts a u64 for binding; SQLite integers are signed.
pub(crate) fn i64_of(v: u64) -> Result<i64, sqlx::Error> {
    i64::try_from(v).map_err(|e| sqlx::Error::Encode(Box::new(e)))
}

impl IndexMeta {
    pub(crate) fn from_row(row: &SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: int(row, "id")?,
            generation: int(row, "generation")?,
            seq: int(row, "seq")?,
            mailbox_seq: int(row, "mailbox_seq")?,
            email_seq: int(row, "email_seq")?,
            thread_seq: int(row, "thread_seq")?,
            min_seq: int(row, "min_seq")?,
            ready: boolean(row, "ready")?,
            last_full_sync: opt_time(row, "last_full_sync")?,
            updated_at: time(row, "updated_at")?,
        })
    }

    /// Writes every column of the row (GORM Save).
    pub(crate) async fn save(&self, db: &mut SqliteConnection) -> Result<(), sqlx::Error> {
        let res = sqlx::query(
            "UPDATE index_meta SET generation = ?, seq = ?, mailbox_seq = ?, email_seq = ?, thread_seq = ?, \
             min_seq = ?, ready = ?, last_full_sync = ?, updated_at = ? WHERE id = ?",
        )
        .bind(self.generation)
        .bind(self.seq)
        .bind(self.mailbox_seq)
        .bind(self.email_seq)
        .bind(self.thread_seq)
        .bind(self.min_seq)
        .bind(self.ready)
        .bind(opt_time_text(&self.last_full_sync))
        .bind(format_time(&self.updated_at))
        .bind(self.id)
        .execute(&mut *db)
        .await?;
        if res.rows_affected() == 0 {
            self.insert(db).await?;
        }
        Ok(())
    }

    pub(crate) async fn insert(&self, db: &mut SqliteConnection) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO index_meta (id, generation, seq, mailbox_seq, email_seq, thread_seq, min_seq, ready, \
             last_full_sync, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(self.id)
        .bind(self.generation)
        .bind(self.seq)
        .bind(self.mailbox_seq)
        .bind(self.email_seq)
        .bind(self.thread_seq)
        .bind(self.min_seq)
        .bind(self.ready)
        .bind(opt_time_text(&self.last_full_sync))
        .bind(format_time(&self.updated_at))
        .execute(db)
        .await?;
        Ok(())
    }
}

const MAILBOX_SET: &str = "name = ?, delimiter = ?, parent_id = ?, role = ?, attrs = ?, no_select = ?, \
    subscribed = ?, sort_order = ?, upstream_id = ?, hidden = ?, \"virtual\" = ?, label = ?, uid_validity = ?, \
    uid_next = ?, highest_mod_seq = ?, messages = ?, unseen = ?, synced_at = ?, changed_at = ?";

impl IndexMailbox {
    pub(crate) fn from_row(row: &SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: text(row, "id")?,
            name: text(row, "name")?,
            delimiter: text(row, "delimiter")?,
            parent_id: text(row, "parent_id")?,
            role: text(row, "role")?,
            attrs: text(row, "attrs")?,
            no_select: boolean(row, "no_select")?,
            subscribed: boolean(row, "subscribed")?,
            sort_order: int(row, "sort_order")?,
            upstream_id: text(row, "upstream_id")?,
            hidden: boolean(row, "hidden")?,
            virtual_: boolean(row, "virtual")?,
            label: text(row, "label")?,
            uid_validity: uint32(row, "uid_validity")?,
            uid_next: uint32(row, "uid_next")?,
            highest_mod_seq: uint64(row, "highest_mod_seq")?,
            messages: uint32(row, "messages")?,
            unseen: uint32(row, "unseen")?,
            synced_at: opt_time(row, "synced_at")?,
            changed_at: opt_time(row, "changed_at")?,
        })
    }

    fn bind_fields<'q>(
        &self,
        q: sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments>,
    ) -> Result<sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments>, sqlx::Error>
    {
        Ok(q.bind(self.name.clone())
            .bind(self.delimiter.clone())
            .bind(self.parent_id.clone())
            .bind(self.role.clone())
            .bind(self.attrs.clone())
            .bind(self.no_select)
            .bind(self.subscribed)
            .bind(self.sort_order)
            .bind(self.upstream_id.clone())
            .bind(self.hidden)
            .bind(self.virtual_)
            .bind(self.label.clone())
            .bind(i64::from(self.uid_validity))
            .bind(i64::from(self.uid_next))
            .bind(i64_of(self.highest_mod_seq)?)
            .bind(i64::from(self.messages))
            .bind(i64::from(self.unseen))
            .bind(opt_time_text(&self.synced_at))
            .bind(opt_time_text(&self.changed_at)))
    }

    pub(crate) async fn insert(&self, db: &mut SqliteConnection) -> Result<(), sqlx::Error> {
        let q = sqlx::query(
            "INSERT INTO mailboxes (name, delimiter, parent_id, role, attrs, no_select, subscribed, sort_order, \
             upstream_id, hidden, \"virtual\", label, uid_validity, uid_next, highest_mod_seq, messages, unseen, \
             synced_at, changed_at, id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        );
        self.bind_fields(q)?
            .bind(self.id.clone())
            .execute(db)
            .await?;
        Ok(())
    }

    /// Writes every column of the row, inserting it when missing (GORM Save).
    pub(crate) async fn save(&self, db: &mut SqliteConnection) -> Result<(), sqlx::Error> {
        let sql = format!("UPDATE mailboxes SET {MAILBOX_SET} WHERE id = ?");
        let res = self
            .bind_fields(sqlx::query(AssertSqlSafe(sql)))?
            .bind(self.id.clone())
            .execute(&mut *db)
            .await?;
        if res.rows_affected() == 0 {
            self.insert(db).await?;
        }
        Ok(())
    }
}

const EMAIL_COLUMNS: &str = "thread_id, upstream_id, upstream_thread_id, message_id, in_reply_to, refs, subject, \
    from_addr, sender, reply_to, to_addr, cc, bcc, sent_at, received_at, size, preview, has_attachment, keywords, \
    seen, flagged, draft, answered, body_structure, orphaned_from, trash_labels, created_at";

impl IndexEmail {
    pub(crate) fn from_row(row: &SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: text(row, "id")?,
            thread_id: text(row, "thread_id")?,
            upstream_id: text(row, "upstream_id")?,
            upstream_thread_id: text(row, "upstream_thread_id")?,
            message_id: text(row, "message_id")?,
            in_reply_to: text(row, "in_reply_to")?,
            references: text(row, "refs")?,
            subject: text(row, "subject")?,
            from: text(row, "from_addr")?,
            sender: text(row, "sender")?,
            reply_to: text(row, "reply_to")?,
            to: text(row, "to_addr")?,
            cc: text(row, "cc")?,
            bcc: text(row, "bcc")?,
            sent_at: opt_time(row, "sent_at")?,
            received_at: time(row, "received_at")?,
            size: int(row, "size")?,
            preview: text(row, "preview")?,
            has_attachment: boolean(row, "has_attachment")?,
            keywords: text(row, "keywords")?,
            seen: boolean(row, "seen")?,
            flagged: boolean(row, "flagged")?,
            draft: boolean(row, "draft")?,
            answered: boolean(row, "answered")?,
            body_structure: text(row, "body_structure")?,
            orphaned_from: text(row, "orphaned_from")?,
            trash_labels: text(row, "trash_labels")?,
            created_at: time(row, "created_at")?,
        })
    }

    fn bind_fields<'q>(
        &self,
        q: sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments>,
    ) -> sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments> {
        q.bind(self.thread_id.clone())
            .bind(self.upstream_id.clone())
            .bind(self.upstream_thread_id.clone())
            .bind(self.message_id.clone())
            .bind(self.in_reply_to.clone())
            .bind(self.references.clone())
            .bind(self.subject.clone())
            .bind(self.from.clone())
            .bind(self.sender.clone())
            .bind(self.reply_to.clone())
            .bind(self.to.clone())
            .bind(self.cc.clone())
            .bind(self.bcc.clone())
            .bind(opt_time_text(&self.sent_at))
            .bind(format_time(&self.received_at))
            .bind(self.size)
            .bind(self.preview.clone())
            .bind(self.has_attachment)
            .bind(self.keywords.clone())
            .bind(self.seen)
            .bind(self.flagged)
            .bind(self.draft)
            .bind(self.answered)
            .bind(self.body_structure.clone())
            .bind(self.orphaned_from.clone())
            .bind(self.trash_labels.clone())
            .bind(format_time(&self.created_at))
    }

    pub(crate) async fn insert(&self, db: &mut SqliteConnection) -> Result<(), sqlx::Error> {
        let sql = format!(
            "INSERT INTO emails ({EMAIL_COLUMNS}, id) VALUES ({}?)",
            "?, ".repeat(27)
        );
        self.bind_fields(sqlx::query(AssertSqlSafe(sql)))
            .bind(self.id.clone())
            .execute(db)
            .await?;
        Ok(())
    }

    /// Writes every column of the row with id `id` (GORM Select("*").Updates).
    pub(crate) async fn update_all(
        &self,
        db: &mut SqliteConnection,
        id: &str,
    ) -> Result<(), sqlx::Error> {
        let set = EMAIL_COLUMNS
            .split(", ")
            .map(|c| format!("{c} = ?"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("UPDATE emails SET id = ?, {set} WHERE id = ?");
        self.bind_fields(sqlx::query(AssertSqlSafe(sql)).bind(self.id.clone()))
            .bind(id.to_owned())
            .execute(db)
            .await?;
        Ok(())
    }
}

impl IndexMembership {
    pub(crate) fn from_row(row: &SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            mailbox_id: text(row, "mailbox_id")?,
            uid: uint32(row, "uid")?,
            email_id: text(row, "email_id")?,
            mod_seq: uint64(row, "mod_seq")?,
        })
    }

    pub(crate) async fn insert(&self, db: &mut SqliteConnection) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO memberships (mailbox_id, uid, email_id, mod_seq) VALUES (?, ?, ?, ?)",
        )
        .bind(self.mailbox_id.clone())
        .bind(i64::from(self.uid))
        .bind(self.email_id.clone())
        .bind(i64_of(self.mod_seq)?)
        .execute(db)
        .await?;
        Ok(())
    }

    /// Inserts the row or overwrites the one with the same (mailbox, uid).
    pub(crate) async fn upsert(&self, db: &mut SqliteConnection) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO memberships (mailbox_id, uid, email_id, mod_seq) VALUES (?, ?, ?, ?) \
             ON CONFLICT (mailbox_id, uid) DO UPDATE SET email_id = excluded.email_id, mod_seq = excluded.mod_seq",
        )
        .bind(self.mailbox_id.clone())
        .bind(i64::from(self.uid))
        .bind(self.email_id.clone())
        .bind(i64_of(self.mod_seq)?)
        .execute(db)
        .await?;
        Ok(())
    }
}
