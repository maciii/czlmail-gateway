use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Local, Offset, SecondsFormat, Utc};
use serde::{Serialize, Serializer};
use sqlx::{Connection, SqlitePool};

use super::errors::Error;
use super::masterkey::read_key_meta;
use crate::config::EnvVar;
use crate::database::MAIN_FILE;
use crate::model::{GoTime, User};

/// Records when an admin confirmed the master key is backed up.
pub const META_MASTER_KEY_BACKUP_CONFIRMED: &str = "master_key_backup_confirmed_at";

/// Reported in the system page's `goVersion` field (name kept for the admin API): the
/// minimum Rust version the crate declares (`rust-version` in Cargo.toml).
const RUNTIME_VERSION: &str = concat!("rust", env!("CARGO_PKG_RUST_VERSION"));

/// Counts open EventSource connections of a user; "" counts all users.
pub type StreamsFn = Arc<dyn Fn(&str) -> usize + Send + Sync>;

/// The admin's system status.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemInfo {
    pub version: String,
    pub go_version: String,
    #[serde(serialize_with = "go_time_json")]
    pub started_at: DateTime<Utc>,
    pub base_url: String,
    pub time_zone: String,
    pub database: DatabaseInfo,
    pub master_key: MasterKeyInfo,
    pub online_clients: usize,
    /// The admin pages are installed.
    pub admin_web: bool,
    pub env: Vec<EnvVar>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DatabaseInfo {
    pub ok: bool,
    pub main_bytes: u64,
    pub upstream_bytes: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MasterKeyInfo {
    pub version: u32,
    #[serde(serialize_with = "go_opt_time_json")]
    pub backup_confirmed_at: Option<DateTime<Utc>>,
}

/// Configures [`System::new`].
#[derive(Default)]
pub struct SystemOptions {
    pub data_dir: PathBuf,
    pub base_url: String,
    pub version: String,
    pub env: Vec<EnvVar>,
    /// Counts open EventSource connections; `None` counts none.
    pub streams: Option<StreamsFn>,
    pub admin_web: bool,
}

/// Reports the gateway's own status for admins.
pub struct System {
    db: SqlitePool,
    data_dir: PathBuf,
    base_url: String,
    version: String,
    started_at: DateTime<Utc>,
    env: Vec<EnvVar>,
    streams: StreamsFn,
    admin_web: bool,
}

impl System {
    /// The system status service; the start time is now.
    pub fn new(db: SqlitePool, o: SystemOptions) -> Self {
        Self {
            db,
            data_dir: o.data_dir,
            base_url: o.base_url,
            version: o.version,
            started_at: Utc::now(),
            env: o.env,
            streams: o.streams.unwrap_or_else(|| Arc::new(|_| 0)),
            admin_web: o.admin_web,
        }
    }

    /// Open EventSource connections of a user; "" counts every user's.
    pub(crate) fn streams(&self, user_id: &str) -> usize {
        (self.streams)(user_id)
    }

    /// The gateway's public origin.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The system status. Admins only.
    pub async fn info(&self, actor: &User) -> Result<SystemInfo, Error> {
        if !actor.is_admin() {
            return Err(Error::Forbidden);
        }
        let mut database = DatabaseInfo::default();
        match self.ping().await {
            Ok(()) => database.ok = true,
            Err(_) => database.error = "unavailable".to_owned(),
        }
        let data_dir = self.data_dir.clone();
        let (main_bytes, upstream_bytes) = tokio::task::spawn_blocking(move || {
            (
                file_sizes(&data_dir, MAIN_FILE),
                dir_size(&data_dir.join("upstreams")),
            )
        })
        .await
        .unwrap_or_default();
        database.main_bytes = main_bytes;
        database.upstream_bytes = upstream_bytes;
        let (version, _) = read_key_meta(&self.db).await?;
        Ok(SystemInfo {
            version: self.version.clone(),
            go_version: RUNTIME_VERSION.to_owned(),
            started_at: self.started_at,
            base_url: self.base_url.clone(),
            time_zone: zone_name(Local::now()),
            database,
            master_key: MasterKeyInfo {
                version,
                backup_confirmed_at: self.master_key_backup_confirmed_at().await?,
            },
            online_clients: (self.streams)(""),
            admin_web: self.admin_web,
            env: self.env.clone(),
        })
    }

    async fn ping(&self) -> Result<(), sqlx::Error> {
        self.db.acquire().await?.ping().await
    }

    /// When an admin confirmed the master key backup, or `None`.
    pub async fn master_key_backup_confirmed_at(&self) -> Result<Option<DateTime<Utc>>, Error> {
        let value: Option<String> =
            sqlx::query_scalar(r#"SELECT "value" FROM meta WHERE "key" = ? LIMIT 1"#)
                .bind(META_MASTER_KEY_BACKUP_CONFIRMED)
                .fetch_optional(&self.db)
                .await?;
        // An unreadable value asks again.
        Ok(value.and_then(|v| {
            DateTime::parse_from_rfc3339(&v)
                .ok()
                .map(|t| t.with_timezone(&Utc))
        }))
    }

    /// Records that the master key is backed up. Admins only.
    pub async fn confirm_master_key_backup(&self, actor: &User) -> Result<DateTime<Utc>, Error> {
        if !actor.is_admin() {
            return Err(Error::Forbidden);
        }
        let now = DateTime::from_timestamp(Utc::now().timestamp(), 0).unwrap_or_default();
        sqlx::query(
            r#"INSERT INTO meta ("key", "value", updated_at) VALUES (?, ?, ?)
               ON CONFLICT ("key") DO UPDATE SET "value" = excluded."value", updated_at = excluded.updated_at"#,
        )
        .bind(META_MASTER_KEY_BACKUP_CONFIRMED)
        .bind(now.to_rfc3339_opts(SecondsFormat::Secs, true))
        .bind(GoTime::now())
        .execute(&self.db)
        .await?;
        Ok(now)
    }
}

/// The process time zone (TZ) as "Asia/Shanghai (UTC+08:00)"; without TZ only the
/// offset.
fn zone_name(now: DateTime<Local>) -> String {
    let mut off = now.offset().fix().local_minus_utc();
    let sign = if off < 0 {
        off = -off;
        '-'
    } else {
        '+'
    };
    let utc = format!("UTC{sign}{:02}:{:02}", off / 3600, off % 3600 / 60);
    match std::env::var("TZ") {
        Ok(name) if !name.is_empty() => format!("{} ({utc})", name.trim_start_matches(':')),
        _ => utc,
    }
}

/// The total size of the regular files in `dir` whose names start with `prefix`
/// (the database and its -wal / -shm files).
fn file_sizes(dir: &Path, prefix: &str) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(prefix))
        .filter_map(|e| std::fs::metadata(e.path()).ok())
        .filter(std::fs::Metadata::is_file)
        .map(|m| m.len())
        .sum()
}

/// The total size of the regular files under `dir`.
fn dir_size(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut n = 0;
    for e in entries.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() {
            n += dir_size(&e.path());
        } else if ft.is_file()
            && let Ok(m) = e.metadata()
        {
            n += m.len();
        }
    }
    n
}

/// A UTC time as RFC 3339, fraction without trailing zeros.
pub(crate) fn go_time_string(t: &DateTime<Utc>) -> String {
    let mut out = t.format("%Y-%m-%dT%H:%M:%S").to_string();
    let nanos = t.timestamp_subsec_nanos();
    if nanos != 0 {
        let frac = format!("{nanos:09}");
        out.push('.');
        out.push_str(frac.trim_end_matches('0'));
    }
    out.push('Z');
    out
}

pub(crate) fn go_time_json<S: Serializer>(t: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&go_time_string(t))
}

pub(crate) fn go_opt_time_json<S: Serializer>(
    t: &Option<DateTime<Utc>>,
    s: S,
) -> Result<S::Ok, S::Error> {
    match t {
        Some(t) => go_time_json(t, s),
        None => s.serialize_none(),
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn go_time_format() {
        let t = Utc.with_ymd_and_hms(2026, 12, 15, 10, 11, 12).unwrap();
        assert_eq!(go_time_string(&t), "2026-12-15T10:11:12Z");
        let t = t + chrono::Duration::milliseconds(500);
        assert_eq!(go_time_string(&t), "2026-12-15T10:11:12.5Z");
        let t = t + chrono::Duration::nanoseconds(1);
        assert_eq!(go_time_string(&t), "2026-12-15T10:11:12.500000001Z");
    }

    #[test]
    fn zone_name_has_offset() {
        assert!(zone_name(Local::now()).contains("UTC"));
    }
}
