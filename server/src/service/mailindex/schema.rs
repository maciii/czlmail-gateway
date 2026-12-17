//! The index file's tables, written exactly as earlier versions (the Go gateway's GORM
//! AutoMigrate) wrote them, so existing index files open unchanged.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use sqlx::AssertSqlSafe;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqliteConnection, SqlitePool};

use super::Error;

struct Table {
    name: &'static str,
    columns: &'static [(&'static str, &'static str)],
    primary_key: &'static [&'static str],
    indexes: &'static [Index],
}

struct Index {
    name: &'static str,
    unique: bool,
    columns: &'static [&'static str],
}

const fn idx(name: &'static str, columns: &'static [&'static str]) -> Index {
    Index {
        name,
        unique: false,
        columns,
    }
}

const TABLES: &[Table] = &[
    Table {
        name: "index_meta",
        columns: &[
            ("id", "integer PRIMARY KEY AUTOINCREMENT"),
            ("generation", "integer NOT NULL"),
            ("seq", "integer NOT NULL DEFAULT 0"),
            ("mailbox_seq", "integer NOT NULL DEFAULT 0"),
            ("email_seq", "integer NOT NULL DEFAULT 0"),
            ("thread_seq", "integer NOT NULL DEFAULT 0"),
            ("min_seq", "integer NOT NULL DEFAULT 0"),
            ("ready", "numeric NOT NULL DEFAULT false"),
            ("last_full_sync", "datetime"),
            ("updated_at", "datetime"),
        ],
        primary_key: &[],
        indexes: &[],
    },
    Table {
        name: "mailboxes",
        columns: &[
            ("id", "text"),
            ("name", "text NOT NULL"),
            ("delimiter", "text"),
            ("parent_id", "text"),
            ("role", "text"),
            ("attrs", "text"),
            ("no_select", "numeric"),
            ("subscribed", "numeric"),
            ("sort_order", "integer"),
            ("upstream_id", "text"),
            ("hidden", "numeric NOT NULL DEFAULT false"),
            ("virtual", "numeric NOT NULL DEFAULT false"),
            ("label", "text"),
            ("uid_validity", "integer"),
            ("uid_next", "integer"),
            ("highest_mod_seq", "integer"),
            ("messages", "integer"),
            ("unseen", "integer"),
            ("synced_at", "datetime"),
            ("changed_at", "datetime"),
        ],
        primary_key: &["id"],
        indexes: &[
            Index {
                name: "idx_mailboxes_name",
                unique: true,
                columns: &["name"],
            },
            idx("idx_mailboxes_parent_id", &["parent_id"]),
            idx("idx_mailboxes_role", &["role"]),
            idx("idx_mailboxes_upstream_id", &["upstream_id"]),
        ],
    },
    Table {
        name: "emails",
        columns: &[
            ("id", "text"),
            ("thread_id", "text NOT NULL"),
            ("upstream_id", "text"),
            ("upstream_thread_id", "text"),
            ("message_id", "text"),
            ("in_reply_to", "text"),
            ("refs", "text"),
            ("subject", "text"),
            ("from_addr", "text"),
            ("sender", "text"),
            ("reply_to", "text"),
            ("to_addr", "text"),
            ("cc", "text"),
            ("bcc", "text"),
            ("sent_at", "datetime"),
            ("received_at", "datetime NOT NULL"),
            ("size", "integer NOT NULL"),
            ("preview", "text"),
            ("has_attachment", "numeric NOT NULL DEFAULT false"),
            ("keywords", "text NOT NULL"),
            ("seen", "numeric NOT NULL DEFAULT false"),
            ("flagged", "numeric NOT NULL DEFAULT false"),
            ("draft", "numeric NOT NULL DEFAULT false"),
            ("answered", "numeric NOT NULL DEFAULT false"),
            ("body_structure", "text"),
            ("orphaned_from", "text"),
            ("trash_labels", "text"),
            ("created_at", "datetime"),
        ],
        primary_key: &["id"],
        indexes: &[
            idx("idx_emails_thread_id", &["thread_id"]),
            idx("idx_emails_upstream_id", &["upstream_id"]),
            idx("idx_emails_upstream_thread_id", &["upstream_thread_id"]),
            idx("idx_emails_message_id", &["message_id"]),
            idx("idx_emails_received_at", &["received_at"]),
            idx("idx_emails_orphaned_from", &["orphaned_from"]),
        ],
    },
    Table {
        name: "memberships",
        columns: &[
            ("mailbox_id", "text"),
            ("uid", "integer"),
            ("email_id", "text NOT NULL"),
            ("mod_seq", "integer"),
        ],
        primary_key: &["mailbox_id", "uid"],
        indexes: &[idx("idx_memberships_email_id", &["email_id"])],
    },
    Table {
        name: "email_refs",
        columns: &[("message_id", "text"), ("email_id", "text")],
        primary_key: &["message_id", "email_id"],
        indexes: &[idx("idx_email_refs_email_id", &["email_id"])],
    },
    Table {
        name: "changelog",
        columns: &[
            ("seq", "integer"),
            ("type", "text NOT NULL"),
            ("object_id", "text NOT NULL"),
            ("kind", "text NOT NULL"),
            ("created_at", "datetime NOT NULL"),
        ],
        primary_key: &["seq"],
        indexes: &[
            idx("idx_changelog_type_seq", &["type", "seq"]),
            idx("idx_changelog_created_at", &["created_at"]),
        ],
    },
    Table {
        name: "deleted_drafts",
        columns: &[
            ("email_id", "text"),
            ("body_structure", "text NOT NULL"),
            ("deleted_at", "datetime NOT NULL"),
        ],
        primary_key: &["email_id"],
        indexes: &[idx("idx_deleted_drafts_deleted_at", &["deleted_at"])],
    },
];

fn quoted(cols: &[&str]) -> String {
    cols.iter()
        .map(|c| format!("`{c}`"))
        .collect::<Vec<_>>()
        .join(",")
}

fn create_table_sql(t: &Table) -> String {
    let mut parts: Vec<String> = t
        .columns
        .iter()
        .map(|(c, def)| format!("`{c}` {def}"))
        .collect();
    if !t.primary_key.is_empty() {
        parts.push(format!("PRIMARY KEY ({})", quoted(t.primary_key)));
    }
    format!("CREATE TABLE `{}` ({})", t.name, parts.join(","))
}

fn create_index_sql(t: &Table, i: &Index) -> String {
    let unique = if i.unique { "UNIQUE " } else { "" };
    format!(
        "CREATE {unique}INDEX `{}` ON `{}`({})",
        i.name,
        t.name,
        quoted(i.columns)
    )
}

/// The statements a fresh index file is created with, in order.
pub fn create_statements() -> Vec<String> {
    let mut out = Vec::new();
    for t in TABLES {
        out.push(create_table_sql(t));
        out.extend(t.indexes.iter().map(|i| create_index_sql(t, i)));
    }
    out
}

/// Creates missing tables, columns and indexes, as AutoMigrate does.
/// Case- and accent-insensitive substring search over the addresses, subject
/// and preview of `emails` ("novak" finds "Nováková"): a trigram FTS5 table
/// keyed by the emails rowid, kept by triggers, filled once from the rows
/// already there. Servers cannot do this (Exchange searches US-ASCII only).
const EMAIL_TEXT: &[&str] = &[
    "CREATE VIRTUAL TABLE email_text USING fts5(from_addr, to_addr, cc, subject, preview, \
     tokenize = 'trigram remove_diacritics 1')",
    "CREATE TRIGGER email_text_insert AFTER INSERT ON emails BEGIN \
     INSERT OR REPLACE INTO email_text(rowid, from_addr, to_addr, cc, subject, preview) \
     VALUES (new.rowid, new.from_addr, new.to_addr, new.cc, new.subject, new.preview); END",
    "CREATE TRIGGER email_text_delete AFTER DELETE ON emails BEGIN \
     DELETE FROM email_text WHERE rowid = old.rowid; END",
    "CREATE TRIGGER email_text_update AFTER UPDATE OF from_addr, to_addr, cc, subject, preview \
     ON emails BEGIN \
     INSERT OR REPLACE INTO email_text(rowid, from_addr, to_addr, cc, subject, preview) \
     VALUES (new.rowid, new.from_addr, new.to_addr, new.cc, new.subject, new.preview); END",
    "INSERT INTO email_text(rowid, from_addr, to_addr, cc, subject, preview) \
     SELECT rowid, from_addr, to_addr, cc, subject, preview FROM emails",
];

async fn migrate_email_text(db: &mut SqliteConnection) -> Result<(), sqlx::Error> {
    let exists: Option<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'email_text'",
    )
    .fetch_optional(&mut *db)
    .await?;
    if exists.is_some() {
        return Ok(());
    }
    for stmt in EMAIL_TEXT {
        sqlx::query(AssertSqlSafe(*stmt)).execute(&mut *db).await?;
    }
    Ok(())
}

pub(crate) async fn migrate(db: &mut SqliteConnection) -> Result<(), sqlx::Error> {
    for t in TABLES {
        let exists: Option<String> =
            sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?")
                .bind(t.name)
                .fetch_optional(&mut *db)
                .await?;
        if exists.is_none() {
            sqlx::query(AssertSqlSafe(create_table_sql(t)))
                .execute(&mut *db)
                .await?;
        } else {
            let have: HashSet<String> = sqlx::query("SELECT name FROM pragma_table_info(?)")
                .bind(t.name)
                .fetch_all(&mut *db)
                .await?
                .iter()
                .map(|r| r.try_get::<String, _>(0))
                .collect::<Result<_, _>>()?;
            for (c, def) in t.columns {
                if !have.contains(*c) {
                    sqlx::query(AssertSqlSafe(format!(
                        "ALTER TABLE `{}` ADD `{c}` {def}",
                        t.name
                    )))
                    .execute(&mut *db)
                    .await?;
                }
            }
        }
        for i in t.indexes {
            let exists: Option<String> = sqlx::query_scalar(
                "SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?",
            )
            .bind(i.name)
            .fetch_optional(&mut *db)
            .await?;
            if exists.is_none() {
                sqlx::query(AssertSqlSafe(create_index_sql(t, i)))
                    .execute(&mut *db)
                    .await?;
            }
        }
    }
    migrate_email_text(db).await
}

fn valid_account_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// The file holding one upstream's index and changelog.
pub fn upstream_path(data_dir: &Path, account_id: &str) -> Result<PathBuf, Error> {
    if !valid_account_id(account_id) {
        return Err(Error::InvalidAccountId(account_id.to_owned()));
    }
    Ok(data_dir
        .join("upstreams")
        .join(format!("{account_id}.sqlite")))
}

/// The most of an index file read through mmap.
const MMAP_SIZE: u64 = 256 << 20;

/// Opens (and creates) one upstream's database with the gateway's
/// pragmas. Writers start their transactions with BEGIN IMMEDIATE.
pub(crate) async fn open_upstream(path: &Path) -> Result<SqlitePool, Error> {
    if let Some(dir) = path.parent() {
        create_private_dir(dir).await.map_err(Error::CreateDir)?;
    }
    let opts = SqliteConnectOptions::from_str("sqlite:")
        .map_err(Error::Db)?
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(5))
        .foreign_keys(true)
        .synchronous(SqliteSynchronous::Normal)
        // Reads go through a shared memory map instead of each connection's
        // 2 MB page cache: an index of a few thousand messages is bigger than
        // that, so Email/query re-read every page from the file on each call
        // (30 ms instead of 3 ms at 5,000 messages). The map is address space,
        // not memory; it only covers the file's size.
        .pragma("mmap_size", MMAP_SIZE.to_string());
    SqlitePoolOptions::new()
        .connect_with(opts)
        .await
        .map_err(|e| Error::Open(path.display().to_string(), e))
}

#[cfg(unix)]
async fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let dir = dir.to_owned();
    tokio::task::spawn_blocking(move || {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    })
    .await
    .map_err(std::io::Error::other)?
}

#[cfg(not(unix))]
async fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    tokio::fs::create_dir_all(dir).await
}
