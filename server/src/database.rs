//! Opens the gateway's SQLite files.
//!
//! `data/gateway.sqlite` holds users, upstream settings, secrets and audit records. Each
//! upstream gets its own file under `data/upstreams/` for its index and changelog, so
//! upstreams never wait on each other's writes and removing one deletes one file.
//!
//! Every file is opened with the same pragmas: WAL, `busy_timeout` 5 s, foreign keys on,
//! `synchronous=NORMAL`. Transactions that write must start with [`begin_immediate`].

use std::path::{Path, PathBuf};
use std::time::Duration;

use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
};
use sqlx::{ConnectOptions, Sqlite, Transaction};

/// Name of the main database inside the data directory.
pub const MAIN_FILE: &str = "gateway.sqlite";

/// Pool size of one SQLite file. WAL lets readers run beside the single writer; more
/// connections than this would only queue on the write lock.
const MAX_CONNECTIONS: u32 = 16;

/// The schema of gateway.sqlite. The baseline is exactly what the Go gateway's GORM
/// AutoMigrate creates, written with `IF NOT EXISTS`, so it is a no-op on a Go-created
/// database.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("create {dir}: {source}")]
    CreateDir { dir: String, source: std::io::Error },
    #[error("open {file}: {source}")]
    Open { file: String, source: sqlx::Error },
    #[error("migrate {MAIN_FILE}: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("invalid account id {0:?}")]
    InvalidAccountId(String),
    #[error("begin transaction: {0}")]
    Begin(sqlx::Error),
}

/// Opens (and creates) the main database and migrates its schema.
pub async fn open(data_dir: impl AsRef<Path>) -> Result<SqlitePool, Error> {
    let data_dir = data_dir.as_ref();
    create_private_dir(data_dir)?;
    let pool = open_file(&data_dir.join(MAIN_FILE)).await?;
    if let Err(e) = MIGRATOR.run(&pool).await {
        pool.close().await;
        return Err(e.into());
    }
    Ok(pool)
}

/// The file holding one upstream's index and changelog.
pub fn upstream_path(data_dir: impl AsRef<Path>, account_id: &str) -> Result<PathBuf, Error> {
    let valid = (1..=64).contains(&account_id.len())
        && account_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !valid {
        return Err(Error::InvalidAccountId(account_id.to_owned()));
    }
    Ok(data_dir
        .as_ref()
        .join("upstreams")
        .join(format!("{account_id}.sqlite")))
}

/// Opens (and creates) one upstream's database. The caller migrates it.
pub async fn open_upstream(
    data_dir: impl AsRef<Path>,
    account_id: &str,
) -> Result<SqlitePool, Error> {
    let path = upstream_path(data_dir, account_id)?;
    if let Some(dir) = path.parent() {
        create_private_dir(dir)?;
    }
    open_file(&path).await
}

/// Opens (and creates) any SQLite file with the gateway's pragmas. The directory must
/// exist.
pub async fn open_file(path: &Path) -> Result<SqlitePool, Error> {
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_millis(5000))
        .foreign_keys(true)
        .synchronous(SqliteSynchronous::Normal)
        // Queries are not logged, as with the Go gateway; failures surface as errors.
        .disable_statement_logging();
    SqlitePoolOptions::new()
        .max_connections(MAX_CONNECTIONS)
        .connect_with(opts)
        .await
        .map_err(|source| Error::Open {
            file: path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            source,
        })
}

/// Starts a write transaction with `BEGIN IMMEDIATE`: a transaction that reads and then
/// writes takes the write lock up front and waits (busy_timeout) for other writers. A
/// deferred one fails at once with SQLITE_BUSY when another connection committed after
/// its read, which busy_timeout cannot help (WAL snapshot upgrade).
pub async fn begin_immediate(pool: &SqlitePool) -> Result<Transaction<'static, Sqlite>, Error> {
    pool.begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(Error::Begin)
}

fn create_private_dir(dir: &Path) -> Result<(), Error> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir).map_err(|source| Error::CreateDir {
        dir: dir.display().to_string(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // A transaction that reads, then writes after another connection committed, must
    // not fail with SQLITE_BUSY (the read-to-write upgrade in WAL mode).
    #[tokio::test]
    async fn transaction_read_then_write() {
        let dir = tempfile::tempdir().unwrap();
        let db = open_file(&dir.path().join("t.sqlite")).await.unwrap();
        sqlx::query("CREATE TABLE rows (id integer PRIMARY KEY, n integer)")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO rows (id) VALUES (1)")
            .execute(&db)
            .await
            .unwrap();

        let mut tx = begin_immediate(&db).await.unwrap();
        let _n: i64 = sqlx::query_scalar("SELECT count(*) FROM rows")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        let other_db = db.clone();
        let other = tokio::spawn(async move {
            sqlx::query("INSERT INTO rows (id) VALUES (2)")
                .execute(&other_db)
                .await
        });
        // The other writer commits (deferred) or waits (immediate).
        tokio::time::sleep(Duration::from_millis(100)).await;
        sqlx::query("INSERT INTO rows (id) VALUES (3)")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        other.await.unwrap().unwrap();
        db.close().await;
    }

    #[test]
    fn upstream_path_validates() {
        assert!(upstream_path("/data", "acc_1-x").is_ok());
        for bad in ["", "../x", "a/b", "a.b", &"x".repeat(65)] {
            assert!(upstream_path("/data", bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn pragmas() {
        let dir = tempfile::tempdir().unwrap();
        let db = open_upstream(dir.path(), "acc1").await.unwrap();
        let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&db)
            .await
            .unwrap();
        let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&db)
            .await
            .unwrap();
        let busy: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
            .fetch_one(&db)
            .await
            .unwrap();
        let sync: i64 = sqlx::query_scalar("PRAGMA synchronous")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!((mode.as_str(), fk, busy, sync), ("wal", 1, 5000, 1));
        assert!(dir.path().join("upstreams/acc1.sqlite").exists());
        db.close().await;
    }
}
