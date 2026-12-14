//! One upstream's index and changelog, in its own SQLite file.
//!
//! The sync engine writes through [`Store::write`]: one transaction holds the
//! index rows, the upstream sync point (UIDVALIDITY / UIDNEXT / HIGHESTMODSEQ)
//! and the changelog entries, so the three never disagree. JMAP methods read
//! with [`Store::db`] / [`Store::begin_read`] and compute /changes with
//! [`Store::changes`]. States are "<generation>-<seq>" per type.

mod changes;
mod model;
mod schema;
mod tx;
mod tx_bind;
mod values;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod commit_hook_test;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};

use chrono::{Duration, Utc};
use sqlx::{Sqlite, SqlitePool, Transaction};

pub use changes::Changes;
pub use model::{IndexEmail, IndexMailbox, IndexMembership, IndexMeta};
pub use schema::{create_statements, upstream_path};
pub use tx::{Membership, Orphan, Tx, UidInfo};
pub use values::{
    Address, Keywords, decode_addresses, decode_strings, encode_json, flags_to_keywords,
    keyword_to_flag, parse_keywords, zero_time,
};

use values::format_time;

/// Object types of the changelog and states.
pub const TYPE_MAILBOX: &str = "Mailbox";
pub const TYPE_EMAIL: &str = "Email";
pub const TYPE_THREAD: &str = "Thread";

/// Every type with a state, in a fixed order.
pub const TYPES: [&str; 3] = [TYPE_MAILBOX, TYPE_EMAIL, TYPE_THREAD];

/// Change kinds. KIND_COUNTS is a Mailbox update that only changed counts.
pub const KIND_CREATED: &str = "created";
pub const KIND_UPDATED: &str = "updated";
pub const KIND_COUNTS: &str = "counts";
pub const KIND_DESTROYED: &str = "destroyed";

/// How long a destroyed draft's parts stay resolvable.
pub const DELETED_DRAFT_GRACE: Duration = Duration::hours(24);

/// The state of each changed type, keyed by type name.
pub type States = HashMap<String, String>;

/// Runs after a commit with the new state of each changed type.
pub type CommitHook = Arc<dyn Fn(States) + Send + Sync>;
/// Runs after a commit that added emails found new on the server.
pub type DeliveredHook = Arc<dyn Fn(Vec<String>) + Send + Sync>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The first import has not finished: there is no state yet.
    #[error("mailindex: first sync not finished")]
    NotReady,
    /// The state is malformed, from another generation of the index, or older
    /// than the trimmed changelog.
    #[error("mailindex: cannot calculate changes")]
    CannotCalculateChanges,
    #[error("record not found")]
    NotFound,
    #[error("invalid account id {0:?}")]
    InvalidAccountId(String),
    #[error("create upstream dir: {0}")]
    CreateDir(#[source] std::io::Error),
    #[error("open {0}: {1}")]
    Open(String, #[source] sqlx::Error),
    #[error("migrate index: {0}")]
    Migrate(#[source] sqlx::Error),
    #[error("remove index: {0}")]
    Remove(#[source] std::io::Error),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

struct Hooks {
    meta: IndexMeta,
    on_delivered: Option<DeliveredHook>,
    on_commit: Option<CommitHook>,
}

/// Store is one upstream's index.
pub struct Store {
    pool: SqlitePool,
    path: PathBuf,
    /// One writer at a time.
    wmu: tokio::sync::Mutex<()>,
    inner: RwLock<Hooks>,
}

impl Store {
    /// Opens (creating and migrating) the index of `account_id`.
    pub async fn open(data_dir: &Path, account_id: &str) -> Result<Self, Error> {
        let path = upstream_path(data_dir, account_id)?;
        let pool = schema::open_upstream(&path).await?;
        match Self::init(&pool).await {
            Ok(meta) => Ok(Self {
                pool,
                path,
                wmu: tokio::sync::Mutex::new(()),
                inner: RwLock::new(Hooks {
                    meta,
                    on_delivered: None,
                    on_commit: None,
                }),
            }),
            Err(e) => {
                pool.close().await;
                Err(e)
            }
        }
    }

    async fn init(pool: &SqlitePool) -> Result<IndexMeta, Error> {
        let mut db = pool.begin_with("BEGIN IMMEDIATE").await?;
        schema::migrate(&mut db).await.map_err(Error::Migrate)?;
        let row = sqlx::query("SELECT * FROM index_meta WHERE id = 1 ORDER BY id LIMIT 1")
            .fetch_optional(&mut *db)
            .await?;
        let meta = match row {
            Some(r) => IndexMeta::from_row(&r)?,
            None => {
                let now = Utc::now();
                let m = IndexMeta {
                    id: 1,
                    generation: now.timestamp(),
                    updated_at: now,
                    ..IndexMeta::default()
                };
                m.insert(&mut db).await?;
                m
            }
        };
        db.commit().await?;
        Ok(meta)
    }

    /// Deletes the index files of `account_id` (database plus WAL and SHM).
    /// The store must be closed.
    pub async fn remove(data_dir: &Path, account_id: &str) -> Result<(), Error> {
        let path = upstream_path(data_dir, account_id)?;
        let mut wal = path.clone().into_os_string();
        wal.push("-wal");
        let mut shm = path.clone().into_os_string();
        shm.push("-shm");
        for p in [path.into_os_string(), wal, shm] {
            match tokio::fs::remove_file(&p).await {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(Error::Remove(e)),
                _ => {}
            }
        }
        Ok(())
    }

    /// Closes the database.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// The index file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The index database for reads. Writes go through [`Store::write`] only.
    pub fn db(&self) -> &SqlitePool {
        &self.pool
    }

    /// Starts a read transaction: every query in it sees the same snapshot
    /// (WAL), whatever commits meanwhile. Dropping it ends it.
    pub async fn begin_read(&self) -> Result<Transaction<'static, Sqlite>, Error> {
        Ok(self.pool.begin().await?)
    }

    /// Sets `f` to run after every commit that changed a state, with the new
    /// state of each changed type: sync rounds and gateway writes alike, so
    /// push never depends on a caller remembering to publish. Like
    /// [`Store::on_delivered`] it runs under the write lock and must not write
    /// to the index.
    pub fn on_commit(&self, f: impl Fn(States) + Send + Sync + 'static) {
        self.inner
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .on_commit = Some(Arc::new(f));
    }

    /// Sets `f` to run after each commit that added emails the sync engine
    /// found new on the server (see [`Tx::delivered`]). It runs on the writer's
    /// task while the write lock is held, so it must not write to the index;
    /// reading through [`Store::db`] is fine.
    pub fn on_delivered(&self, f: impl Fn(Vec<String>) + Send + Sync + 'static) {
        self.inner
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .on_delivered = Some(Arc::new(f));
    }

    fn hooks(&self) -> (Option<DeliveredHook>, Option<CommitHook>) {
        let g = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        (g.on_delivered.clone(), g.on_commit.clone())
    }

    fn set_meta(&self, meta: IndexMeta) {
        self.inner
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .meta = meta;
    }

    /// The body structure of a draft destroyed within [`DELETED_DRAFT_GRACE`].
    pub async fn deleted_draft(&self, email_id: &str) -> Option<String> {
        let floor = format_time(&(Utc::now() - DELETED_DRAFT_GRACE));
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT body_structure FROM deleted_drafts WHERE email_id = ? AND deleted_at > ? LIMIT 1",
        )
        .bind(email_id)
        .bind(floor)
        .fetch_optional(&self.pool)
        .await
        .ok()
        .flatten()
        .map(Option::unwrap_or_default)
    }

    /// A copy of the index metadata.
    pub fn meta(&self) -> IndexMeta {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .meta
            .clone()
    }

    /// Reports whether the first import finished.
    pub fn ready(&self) -> bool {
        self.meta().ready
    }

    /// The current state of a type.
    pub fn state(&self, typ: &str) -> Result<String, Error> {
        let m = self.meta();
        if !m.ready {
            return Err(Error::NotReady);
        }
        Ok(format_state(m.generation, type_seq(&m, typ)))
    }

    /// The state of every type, or None before the first import finished.
    pub fn states(&self) -> Option<States> {
        let m = self.meta();
        if !m.ready {
            return None;
        }
        Some(
            TYPES
                .iter()
                .map(|t| ((*t).to_owned(), format_state(m.generation, type_seq(&m, t))))
                .collect(),
        )
    }
}

fn type_seq(m: &IndexMeta, typ: &str) -> i64 {
    match typ {
        TYPE_MAILBOX => m.mailbox_seq,
        TYPE_EMAIL => m.email_seq,
        TYPE_THREAD => m.thread_seq,
        _ => 0,
    }
}

fn format_state(generation: i64, seq: i64) -> String {
    format!("{generation}-{seq}")
}

/// Splits a state string; None when it is malformed.
pub fn parse_state(state: &str) -> Option<(i64, i64)> {
    let (g, q) = state.split_once('-')?;
    let generation = parse_go_int(g)?;
    let seq = parse_go_int(q)?;
    (seq >= 0).then_some((generation, seq))
}

/// strconv.ParseInt base 10: optional sign, digits only.
fn parse_go_int(s: &str) -> Option<i64> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

const ID_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// prefix + 16 random base32 characters (80 bits).
fn new_id(prefix: char) -> String {
    let mut b = [0u8; 10];
    // The OS generator does not fail on supported platforms; a zeroed buffer
    // would still give a well-formed id.
    let _ = getrandom::fill(&mut b);
    let mut out = String::with_capacity(17);
    out.push(prefix);
    let bits = b.iter().fold(0u128, |acc, x| (acc << 8) | u128::from(*x));
    for i in (0..16).rev() {
        let v = ((bits >> (i * 5)) & 31) as usize;
        out.push(char::from(ID_ALPHABET[v]));
    }
    out
}

/// Allocates a public JMAP mailbox id.
pub fn new_mailbox_id() -> String {
    new_id('m')
}

/// Allocates a public JMAP email id.
pub fn new_email_id() -> String {
    new_id('e')
}

/// Allocates a public JMAP thread id.
pub fn new_thread_id() -> String {
    new_id('t')
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn state_parsing() {
        assert_eq!(parse_state("17-3"), Some((17, 3)));
        assert_eq!(parse_state("17--3"), None);
        assert_eq!(parse_state("garbage"), None);
        assert_eq!(parse_state("1-"), None);
        assert_eq!(parse_state("+1-+2"), Some((1, 2)));
    }

    #[test]
    fn ids() {
        let id = new_email_id();
        assert_eq!(id.len(), 17);
        assert!(id.starts_with('e'));
        assert!(id[1..].bytes().all(|b| ID_ALPHABET.contains(&b)));
        assert_ne!(new_email_id(), id);
    }
}
