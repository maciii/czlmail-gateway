use std::sync::{Mutex, PoisonError};

use sqlx::{AssertSqlSafe, SqliteExecutor, SqlitePool};

use super::errors::Error;
use super::settings;
use crate::database;
use crate::model::{GoTime, META_MASTER_KEY_CHECK, META_MASTER_KEY_VERSION};
use crate::pkg::crypto::{self, Aad, Keyring};

/// Sealed once with the master key; opening it at startup proves that
/// GATEWAY_MASTER_KEY is the key the stored secrets were encrypted with.
const KEY_CHECK_PLAINTEXT: &str = "czlmail-gateway master key check";

const KEY_CHECK_AAD: Aad<'static> = Aad {
    table: "meta",
    row_id: META_MASTER_KEY_CHECK,
    column: "value",
};

/// Returns the keyring for the current master key. On a fresh database it records
/// version 1 and its check value; afterwards it refuses a different key instead of
/// letting every stored secret fail to open later.
pub async fn load_keyring(db: &SqlitePool, master: &[u8]) -> Result<Keyring, Error> {
    let (version, check) = read_key_meta(db).await?;
    if check.is_empty() {
        let ring = Keyring::new(1, master)?;
        write_key_meta(db, &ring).await?;
        return Ok(ring);
    }
    let ring = Keyring::new(version, master)?;
    if ring
        .open(crypto::PURPOSE_KEY_CHECK, KEY_CHECK_AAD, &check)
        .is_err()
    {
        return Err(Error::WrongMasterKey);
    }
    Ok(ring)
}

/// A text column that holds values sealed with [`Keyring`]. Names come from code,
/// never from input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedColumn {
    pub table: &'static str,
    /// The row's public id, used in the AAD.
    pub id_column: &'static str,
    /// The sealed column.
    pub column: &'static str,
    /// Crypto purpose.
    pub purpose: &'static str,
    /// Narrows the rows, for tables where only some rows hold a sealed value, such as
    /// settings; empty for all rows.
    pub where_clause: String,
}

impl SealedColumn {
    const fn all_rows(
        table: &'static str,
        id_column: &'static str,
        column: &'static str,
        purpose: &'static str,
    ) -> Self {
        Self {
            table,
            id_column,
            column,
            purpose,
            where_clause: String::new(),
        }
    }
}

/// The sealed columns of the gateway schema. Every column that holds a sealed secret
/// is listed here (settings add theirs from their registry), so `rotate-key`
/// re-encrypts it.
fn schema_sealed_columns() -> Vec<SealedColumn> {
    use crypto::{
        PURPOSE_OAUTH_CLIENT, PURPOSE_PROXY_SECRET, PURPOSE_PUSH_KEY, PURPOSE_UPSTREAM_SECRET,
    };
    let mut cols = vec![
        SealedColumn::all_rows(
            "oauth_apps",
            "provider",
            "client_secret_sealed",
            PURPOSE_OAUTH_CLIENT,
        ),
        SealedColumn::all_rows("push_subscriptions", "public_id", "url", PURPOSE_PUSH_KEY),
        SealedColumn::all_rows("push_subscriptions", "public_id", "auth", PURPOSE_PUSH_KEY),
    ];
    cols.extend(settings::sealed_columns());
    cols.extend([
        SealedColumn::all_rows(
            "upstreams",
            "public_id",
            "password_sealed",
            PURPOSE_UPSTREAM_SECRET,
        ),
        SealedColumn::all_rows(
            "upstreams",
            "public_id",
            "smtp_password_sealed",
            PURPOSE_UPSTREAM_SECRET,
        ),
        SealedColumn::all_rows(
            "upstreams",
            "public_id",
            "oauth_token_sealed",
            PURPOSE_UPSTREAM_SECRET,
        ),
        SealedColumn::all_rows(
            "upstreams",
            "public_id",
            "proxy_password_sealed",
            PURPOSE_PROXY_SECRET,
        ),
    ]);
    cols
}

static EXTRA_SEALED_COLUMNS: Mutex<Vec<SealedColumn>> = Mutex::new(Vec::new());

/// Adds a column outside the gateway schema (tests) to the rotation set. Registering
/// the same column twice has no effect.
pub fn register_sealed_column(c: SealedColumn) {
    let mut extra = EXTRA_SEALED_COLUMNS
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if !extra.contains(&c) {
        extra.push(c);
    }
}

/// Every column `rotate_master_key` re-encrypts.
pub fn registered_sealed_columns() -> Vec<SealedColumn> {
    let mut cols = schema_sealed_columns();
    cols.extend(
        EXTRA_SEALED_COLUMNS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned(),
    );
    cols
}

/// Re-encrypts every registered sealed column from `old_master` to `new_master` in one
/// transaction and bumps the key version. Nothing changes if any value fails to open.
/// Returns the number of values re-encrypted.
pub async fn rotate_master_key(
    db: &SqlitePool,
    old_master: &[u8],
    new_master: &[u8],
) -> Result<usize, Error> {
    let old_ring = match load_keyring(db, old_master).await {
        Err(Error::WrongMasterKey) => {
            return Err(Error::Internal(
                "the old master key does not match this data directory".to_owned(),
            ));
        }
        r => r?,
    };
    let mut new_ring = Keyring::new(old_ring.current() + 1, new_master)?;
    new_ring.add_old(old_ring.current(), old_master)?;

    let mut tx = database::begin_immediate(db).await?;
    let mut count = 0;
    for c in registered_sealed_columns() {
        count += rotate_column(&mut tx, &new_ring, &c)
            .await
            .map_err(|e| Error::Internal(format!("{}.{}: {e}", c.table, c.column)))?;
    }
    write_key_meta(&mut *tx, &new_ring).await?;
    tx.commit().await?;
    Ok(count)
}

async fn rotate_column(
    tx: &mut sqlx::SqliteConnection,
    ring: &Keyring,
    c: &SealedColumn,
) -> Result<usize, Error> {
    let filter = if c.where_clause.is_empty() {
        "1 = 1"
    } else {
        c.where_clause.as_str()
    };
    let select = format!(
        r#"SELECT "{id}", "{col}" FROM "{table}" WHERE "{col}" IS NOT NULL AND "{col}" <> '' AND ({filter})"#,
        id = c.id_column,
        col = c.column,
        table = c.table,
    );
    let rows: Vec<(String, String)> = sqlx::query_as(AssertSqlSafe(select))
        .fetch_all(&mut *tx)
        .await?;
    let update = format!(
        r#"UPDATE "{table}" SET "{col}" = ? WHERE "{id}" = ?"#,
        table = c.table,
        col = c.column,
        id = c.id_column,
    );
    let mut n = 0;
    for (id, sealed) in rows {
        if !ring.needs_rotation(&sealed) {
            continue;
        }
        let aad = Aad {
            table: c.table,
            row_id: &id,
            column: c.column,
        };
        let plain = ring
            .open(c.purpose, aad, &sealed)
            .map_err(|e| Error::Internal(format!("row {id}: {e}")))?;
        let resealed = ring.seal(c.purpose, aad, &plain)?;
        sqlx::query(AssertSqlSafe(update.as_str()))
            .bind(resealed)
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        n += 1;
    }
    Ok(n)
}

pub(crate) async fn read_key_meta(db: &SqlitePool) -> Result<(u32, String), Error> {
    let rows: Vec<(String, String)> =
        sqlx::query_as(r#"SELECT "key", "value" FROM meta WHERE "key" IN (?, ?)"#)
            .bind(META_MASTER_KEY_VERSION)
            .bind(META_MASTER_KEY_CHECK)
            .fetch_all(db)
            .await?;
    let mut version = 0;
    let mut check = String::new();
    for (key, value) in rows {
        match key.as_str() {
            META_MASTER_KEY_VERSION => {
                version = value
                    .parse::<u32>()
                    .ok()
                    .filter(|v| *v != 0)
                    .ok_or_else(|| {
                        Error::Internal(format!("corrupt {META_MASTER_KEY_VERSION} {value:?}"))
                    })?;
            }
            META_MASTER_KEY_CHECK => check = value,
            _ => {}
        }
    }
    if !check.is_empty() && version == 0 {
        return Err(Error::Internal(format!(
            "missing {META_MASTER_KEY_VERSION}"
        )));
    }
    Ok((version, check))
}

async fn write_key_meta(db: impl SqliteExecutor<'_>, ring: &Keyring) -> Result<(), Error> {
    let check = ring.seal(
        crypto::PURPOSE_KEY_CHECK,
        KEY_CHECK_AAD,
        KEY_CHECK_PLAINTEXT.as_bytes(),
    )?;
    let now = GoTime::now();
    sqlx::query(
        r#"INSERT INTO meta ("key", "value", updated_at) VALUES (?, ?, ?), (?, ?, ?)
           ON CONFLICT ("key") DO UPDATE SET "value" = excluded."value", updated_at = excluded.updated_at"#,
    )
    .bind(META_MASTER_KEY_VERSION)
    .bind(ring.current().to_string())
    .bind(now)
    .bind(META_MASTER_KEY_CHECK)
    .bind(check)
    .bind(now)
    .execute(db)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key(b: u8) -> [u8; 32] {
        [b; 32]
    }

    async fn open_test_db() -> (tempfile::TempDir, SqlitePool) {
        let dir = tempfile::tempdir().unwrap();
        let db = database::open(dir.path()).await.unwrap();
        (dir, db)
    }

    #[tokio::test]
    async fn load_keyring_first_run_then_same_key() {
        let (_dir, db) = open_test_db().await;
        assert_eq!(load_keyring(&db, &test_key(1)).await.unwrap().current(), 1);
        assert_eq!(load_keyring(&db, &test_key(1)).await.unwrap().current(), 1);
    }

    #[tokio::test]
    async fn load_keyring_rejects_other_key() {
        let (_dir, db) = open_test_db().await;
        load_keyring(&db, &test_key(1)).await.unwrap();
        assert!(matches!(
            load_keyring(&db, &test_key(2)).await,
            Err(Error::WrongMasterKey)
        ));
    }

    #[tokio::test]
    async fn rotate_master_key_test() {
        let (_dir, db) = open_test_db().await;
        sqlx::query("CREATE TABLE test_secrets (public_id text PRIMARY KEY, password text)")
            .execute(&db)
            .await
            .unwrap();
        register_sealed_column(SealedColumn::all_rows(
            "test_secrets",
            "public_id",
            "password",
            crypto::PURPOSE_UPSTREAM_SECRET,
        ));
        let aad = |id| Aad {
            table: "test_secrets",
            row_id: id,
            column: "password",
        };

        let ring = load_keyring(&db, &test_key(1)).await.unwrap();
        for (id, plain) in [("a1", "first"), ("a2", "second")] {
            let s = ring
                .seal(crypto::PURPOSE_UPSTREAM_SECRET, aad(id), plain.as_bytes())
                .unwrap();
            sqlx::query("INSERT INTO test_secrets VALUES (?, ?)")
                .bind(id)
                .bind(s)
                .execute(&db)
                .await
                .unwrap();
        }
        // An empty column is skipped.
        sqlx::query("INSERT INTO test_secrets VALUES ('a3', '')")
            .execute(&db)
            .await
            .unwrap();
        // A setting secret is rotated too.
        let proxy = ring
            .seal(
                crypto::PURPOSE_PROXY_SECRET,
                Aad {
                    table: "settings",
                    row_id: settings::SETTING_PROXY_DEFAULT_PASSWORD,
                    column: "value",
                },
                b"proxy-pass",
            )
            .unwrap();
        sqlx::query(
            "INSERT INTO settings (key, value) VALUES (?, ?), ('site.registration_open', 'true')",
        )
        .bind(settings::SETTING_PROXY_DEFAULT_PASSWORD)
        .bind(proxy)
        .execute(&db)
        .await
        .unwrap();

        assert!(
            rotate_master_key(&db, &test_key(9), &test_key(2))
                .await
                .is_err(),
            "rotation with a wrong old key must fail"
        );
        let n = rotate_master_key(&db, &test_key(1), &test_key(2))
            .await
            .unwrap();
        assert_eq!(n, 3);

        assert!(matches!(
            load_keyring(&db, &test_key(1)).await,
            Err(Error::WrongMasterKey)
        ));
        let ring2 = load_keyring(&db, &test_key(2)).await.unwrap();
        assert_eq!(ring2.current(), 2);
        let sealed: String =
            sqlx::query_scalar("SELECT password FROM test_secrets WHERE public_id = 'a2'")
                .fetch_one(&db)
                .await
                .unwrap();
        let plain = ring2
            .open(crypto::PURPOSE_UPSTREAM_SECRET, aad("a2"), &sealed)
            .unwrap();
        assert_eq!(plain, b"second");
    }
}
