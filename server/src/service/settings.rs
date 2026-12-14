//! The settings registry. Every key is registered in [`SETTING_DEFS`] with its type and
//! default; code reads settings through [`Settings`], never from the table.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use serde::Serialize;
use serde_json::{Map, Value as Json};
use sqlx::SqlitePool;

use super::errors::Error;
use super::masterkey::SealedColumn;
use crate::database;
use crate::model::{GoTime, Setting, User};
use crate::pkg::crypto::{self, Aad, Keyring};

/// Lets anyone create a user account in the admin.
pub const SETTING_REGISTRATION_OPEN: &str = "site.registration_open";
/// Lets upstream and proxy hosts and JMAP push URLs resolve to private, loopback and
/// link-local addresses. Off, so the gateway cannot be used to probe the network it
/// runs in.
pub const SETTING_ALLOW_PRIVATE_NETWORKS: &str = "security.allow_private_networks";
/// The SOCKS5 proxy of upstreams in proxy mode "follow": socks5://[user@]host:port,
/// empty for direct connections.
pub const SETTING_PROXY_DEFAULT: &str = "proxy.default";
/// That proxy's password (encrypted).
pub const SETTING_PROXY_DEFAULT_PASSWORD: &str = "proxy.default_password";

/// The JSON type a setting holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SettingKind {
    Bool,
    String,
    /// A string sealed with the master key. The admin sees "********" when it is set;
    /// writing "" keeps it, null clears it.
    Secret,
}

/// A setting value: a bool or a string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Value {
    Bool(bool),
    String(String),
}

/// Checks a string setting value; the error says what is wrong.
pub type Validator = fn(&str) -> Result<(), String>;

/// Registers one setting.
pub struct SettingDef {
    pub key: &'static str,
    pub kind: SettingKind,
    pub default: DefaultValue,
    /// Checks a string value (`SettingKind::String`); `None` accepts anything.
    pub validate: Option<Validator>,
    /// The crypto purpose of a `SettingKind::Secret`.
    pub purpose: &'static str,
}

/// A registered default, usable in a `const` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultValue {
    Bool(bool),
    Str(&'static str),
}

impl DefaultValue {
    fn value(self) -> Value {
        match self {
            Self::Bool(b) => Value::Bool(b),
            Self::Str(s) => Value::String(s.to_owned()),
        }
    }
}

pub const SETTING_DEFS: &[SettingDef] = &[
    SettingDef {
        key: SETTING_REGISTRATION_OPEN,
        kind: SettingKind::Bool,
        default: DefaultValue::Bool(false),
        validate: None,
        purpose: "",
    },
    SettingDef {
        key: SETTING_ALLOW_PRIVATE_NETWORKS,
        kind: SettingKind::Bool,
        default: DefaultValue::Bool(false),
        validate: None,
        purpose: "",
    },
    SettingDef {
        key: SETTING_PROXY_DEFAULT,
        kind: SettingKind::String,
        default: DefaultValue::Str(""),
        validate: Some(valid_proxy_setting),
        purpose: "",
    },
    SettingDef {
        key: SETTING_PROXY_DEFAULT_PASSWORD,
        kind: SettingKind::Secret,
        default: DefaultValue::Str(""),
        validate: None,
        purpose: crypto::PURPOSE_PROXY_SECRET,
    },
];

fn valid_proxy_setting(s: &str) -> Result<(), String> {
    if s.is_empty() {
        return Ok(());
    }
    parse_proxy_url(s)
}

/// The checks of `netx::parse_proxy_url` (socks5://[user@]host:port, no password, no
/// path or query), until that package exists in this crate.
fn parse_proxy_url(s: &str) -> Result<(), String> {
    let shape = || "proxy must look like socks5://[user@]host:port".to_owned();
    let u = url::Url::parse(s).map_err(|_| shape())?;
    let host = u.host_str().unwrap_or_default();
    if u.scheme() != "socks5"
        || host.is_empty()
        || !matches!(u.path(), "" | "/")
        || u.query().is_some_and(|q| !q.is_empty())
    {
        return Err(shape());
    }
    if u.password().is_some() {
        return Err("proxy password belongs in its own field".to_owned());
    }
    match u.port() {
        None => Err("proxy must have a port".to_owned()),
        Some(0) => Err("invalid proxy port".to_owned()),
        Some(_) => Ok(()),
    }
}

/// What the admin sees for a secret that is set.
const SECRET_MASK: &str = "********";

/// The sealed columns of secret settings, stored sealed in settings.value.
pub(crate) fn sealed_columns() -> Vec<SealedColumn> {
    SETTING_DEFS
        .iter()
        .filter(|d| d.kind == SettingKind::Secret)
        .map(|d| SealedColumn {
            table: "settings",
            id_column: "key",
            column: "value",
            purpose: d.purpose,
            where_clause: format!(r#""key" = '{}'"#, d.key),
        })
        .collect()
}

fn secret_aad(key: &str) -> Aad<'_> {
    Aad {
        table: "settings",
        row_id: key,
        column: "value",
    }
}

fn find_setting_def(key: &str) -> Option<&'static SettingDef> {
    SETTING_DEFS.iter().find(|d| d.key == key)
}

/// A setting with its current value, for the admin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SettingValue {
    pub key: &'static str,
    pub kind: SettingKind,
    pub value: Value,
    pub default: Value,
}

type Observer = Arc<dyn Fn(&[String]) + Send + Sync>;

/// Caches the settings table in memory; writes refresh the cache at once.
pub struct Settings {
    db: SqlitePool,
    ring: Option<Arc<Keyring>>,
    /// Secrets hold their sealed text.
    values: RwLock<HashMap<String, Value>>,
    observers: Mutex<Vec<Observer>>,
}

impl Settings {
    /// Reads every stored setting. Rows for unknown keys are ignored, and a row that no
    /// longer parses falls back to the default. `ring` seals secret settings; without
    /// it they cannot be written.
    pub async fn load(db: SqlitePool, ring: Option<Arc<Keyring>>) -> Result<Self, Error> {
        let rows: Vec<Setting> = sqlx::query_as("SELECT * FROM settings")
            .fetch_all(&db)
            .await?;
        let mut values = HashMap::new();
        for r in rows {
            let Some(def) = find_setting_def(&r.key) else {
                continue;
            };
            if def.kind == SettingKind::Secret {
                values.insert(r.key, Value::String(r.value));
                continue;
            }
            if let Some(v) = serde_json::from_str::<Json>(&r.value)
                .ok()
                .and_then(|raw| parse_setting(def, &raw).ok())
            {
                values.insert(r.key, v);
            }
        }
        Ok(Self {
            db,
            ring,
            values: RwLock::new(values),
            observers: Mutex::new(Vec::new()),
        })
    }

    /// Registers `f` to run after settings are saved, with the changed keys.
    pub fn on_change(&self, f: impl Fn(&[String]) + Send + Sync + 'static) {
        self.observers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Arc::new(f));
    }

    /// A string setting, or its default.
    pub fn string(&self, key: &str) -> String {
        match self.get(key) {
            Some(Value::String(s)) => s,
            _ => String::new(),
        }
    }

    /// A bool setting, or its default.
    pub fn bool(&self, key: &str) -> bool {
        matches!(self.get(key), Some(Value::Bool(true)))
    }

    /// A secret setting in clear text ("" when unset).
    pub fn secret(&self, key: &str) -> Result<String, Error> {
        let sealed = self.string(key);
        let Some(ring) = self.ring.as_deref().filter(|_| !sealed.is_empty()) else {
            return Ok(String::new());
        };
        let purpose = find_setting_def(key).map_or("", |d| d.purpose);
        let plain = ring.open(purpose, secret_aad(key), &sealed)?;
        Ok(String::from_utf8_lossy(&plain).into_owned())
    }

    fn get(&self, key: &str) -> Option<Value> {
        let stored = self
            .values
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .cloned();
        stored.or_else(|| find_setting_def(key).map(|d| d.default.value()))
    }

    /// Every registered setting.
    pub fn list(&self) -> Vec<SettingValue> {
        SETTING_DEFS
            .iter()
            .map(|d| {
                let mut value = self.get(d.key).unwrap_or_else(|| d.default.value());
                if d.kind == SettingKind::Secret && value != Value::String(String::new()) {
                    value = Value::String(SECRET_MASK.to_owned());
                }
                SettingValue {
                    key: d.key,
                    kind: d.kind,
                    value,
                    default: d.default.value(),
                }
            })
            .collect()
    }

    /// Validates and stores several settings at once; nothing is stored if any fails.
    pub async fn update(
        &self,
        actor: Option<&User>,
        changes: &Map<String, Json>,
    ) -> Result<(), Error> {
        let Some(actor) = actor.filter(|u| u.is_admin()) else {
            return Err(Error::Forbidden);
        };
        let mut parsed: Vec<(String, Value)> = Vec::new();
        let mut rows: Vec<(String, String)> = Vec::new();
        let mut cleared: Vec<String> = Vec::new();
        for (key, raw) in changes {
            let Some(def) = find_setting_def(key) else {
                return Err(Error::UnknownSetting { key: key.clone() });
            };
            let invalid = || Error::InvalidSetting { key: key.clone() };
            if def.kind == SettingKind::Secret {
                match self.seal_secret(def, raw).map_err(|_| invalid())? {
                    SecretUpdate::Keep => {}
                    SecretUpdate::Clear => {
                        cleared.push(key.clone());
                        parsed.push((key.clone(), Value::String(String::new())));
                    }
                    SecretUpdate::Set(sealed) => {
                        parsed.push((key.clone(), Value::String(sealed.clone())));
                        rows.push((key.clone(), sealed));
                    }
                }
                continue;
            }
            let v = parse_setting(def, raw).map_err(|()| invalid())?;
            let enc = match &v {
                Value::Bool(b) => b.to_string(),
                Value::String(s) => serde_json::to_string(s).unwrap_or_default(),
            };
            parsed.push((key.clone(), v));
            rows.push((key.clone(), enc));
        }
        if parsed.is_empty() {
            return Ok(());
        }

        let mut tx = database::begin_immediate(&self.db).await?;
        let now = GoTime::now();
        for (key, value) in &rows {
            sqlx::query(
                r#"INSERT INTO settings ("key", "value", updated_at, updated_by) VALUES (?, ?, ?, ?)
                   ON CONFLICT ("key") DO UPDATE SET "value" = excluded."value",
                   updated_at = excluded.updated_at, updated_by = excluded.updated_by"#,
            )
            .bind(key)
            .bind(value)
            .bind(now)
            .bind(&actor.public_id)
            .execute(&mut *tx)
            .await?;
        }
        for key in &cleared {
            sqlx::query(r#"DELETE FROM settings WHERE "key" = ?"#)
                .bind(key)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;

        let keys: Vec<String> = {
            let mut values = self.values.write().unwrap_or_else(PoisonError::into_inner);
            parsed
                .into_iter()
                .map(|(k, v)| {
                    values.insert(k.clone(), v);
                    k
                })
                .collect()
        };
        let observers = self
            .observers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for f in observers {
            f(&keys);
        }
        Ok(())
    }

    /// Reads a secret update: a string seals it, "" keeps the stored one, null clears it.
    fn seal_secret(&self, def: &SettingDef, raw: &Json) -> Result<SecretUpdate, Error> {
        let plain = match raw {
            Json::Null => return Ok(SecretUpdate::Clear),
            Json::String(s) if s.is_empty() => return Ok(SecretUpdate::Keep),
            Json::String(s) => s,
            _ => {
                return Err(Error::InvalidSetting {
                    key: def.key.to_owned(),
                });
            }
        };
        let Some(ring) = self.ring.as_deref().filter(|_| plain.len() <= 1024) else {
            return Err(Error::InvalidSetting {
                key: def.key.to_owned(),
            });
        };
        Ok(SecretUpdate::Set(ring.seal(
            def.purpose,
            secret_aad(def.key),
            plain.as_bytes(),
        )?))
    }
}

enum SecretUpdate {
    Keep,
    Clear,
    Set(String),
}

fn parse_setting(def: &SettingDef, raw: &Json) -> Result<Value, ()> {
    match def.kind {
        SettingKind::Bool => raw.as_bool().map(Value::Bool).ok_or(()),
        SettingKind::String => {
            // JSON null decodes to "" in Go, as for any string.
            let s = match raw {
                Json::Null => "",
                Json::String(s) => s.trim(),
                _ => return Err(()),
            };
            if s.len() > 1024 {
                return Err(());
            }
            if let Some(validate) = def.validate {
                validate(s).map_err(|_| ())?;
            }
            Ok(Value::String(s.to_owned()))
        }
        SettingKind::Secret => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::model::{ROLE_OWNER, ROLE_USER};

    fn user(role: &str) -> User {
        User {
            id: 1,
            public_id: "0194d5b2-0000-7000-8000-000000000001".into(),
            email: "owner@example.com".into(),
            name: "Owner".into(),
            password_hash: String::new(),
            role: role.into(),
            disabled: false,
            last_login_at: None,
            created_at: None,
            updated_at: None,
        }
    }

    fn changes(json: &str) -> Map<String, Json> {
        serde_json::from_str(json).unwrap()
    }

    async fn setup(ring: Option<Arc<Keyring>>) -> (tempfile::TempDir, SqlitePool, Settings) {
        let dir = tempfile::tempdir().unwrap();
        let db = database::open(dir.path()).await.unwrap();
        let sets = Settings::load(db.clone(), ring).await.unwrap();
        (dir, db, sets)
    }

    // The settings half of TestRegistrationClosedByDefault.
    #[tokio::test]
    async fn registration_closed_by_default() {
        let (_dir, _db, sets) = setup(None).await;
        let owner = user(ROLE_OWNER);
        assert!(!sets.bool(SETTING_REGISTRATION_OPEN));
        assert!(
            !sets.bool(SETTING_ALLOW_PRIVATE_NETWORKS),
            "private networks allowed by default"
        );
        sets.update(Some(&owner), &changes(r#"{"site.registration_open":true}"#))
            .await
            .unwrap();
        assert!(sets.bool(SETTING_REGISTRATION_OPEN));
        let err = sets
            .update(
                Some(&owner),
                &changes(r#"{"site.registration_open":"yes"}"#),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::InvalidSetting { key } if key == SETTING_REGISTRATION_OPEN),
            "bad value: {err}"
        );
        let err = sets
            .update(
                Some(&user(ROLE_USER)),
                &changes(r#"{"site.registration_open":false}"#),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::Forbidden),
            "user changed a setting: {err}"
        );
    }

    #[tokio::test]
    async fn persists_validates_and_notifies() {
        let ring = Arc::new(Keyring::new(1, &[3; 32]).unwrap());
        let (_dir, db, sets) = setup(Some(ring.clone())).await;
        let owner = user(ROLE_OWNER);
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        sets.on_change(move |keys| {
            assert!(!keys.is_empty());
            c.fetch_add(1, Ordering::SeqCst);
        });

        for bad in [
            r#"{"proxy.default":"http://proxy.example.com:1080"}"#,
            r#"{"proxy.default":"socks5://u:p@proxy.example.com:1080"}"#,
            r#"{"proxy.default":"socks5://proxy.example.com"}"#,
            r#"{"proxy.default_password":1}"#,
        ] {
            assert!(
                matches!(
                    sets.update(Some(&owner), &changes(bad)).await,
                    Err(Error::InvalidSetting { .. })
                ),
                "{bad}"
            );
        }
        assert!(matches!(
            sets.update(Some(&owner), &changes(r#"{"nope":1}"#)).await,
            Err(Error::UnknownSetting { key }) if key == "nope"
        ));
        // Nothing is stored when one value fails.
        assert!(
            sets.update(
                Some(&owner),
                &changes(r#"{"site.registration_open":true,"nope":1}"#)
            )
            .await
            .is_err()
        );
        assert!(!sets.bool(SETTING_REGISTRATION_OPEN));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        sets.update(
            Some(&owner),
            &changes(r#"{"proxy.default":"  socks5://user@proxy.example.com:1080 ","proxy.default_password":"pw"}"#),
        )
        .await
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            sets.string(SETTING_PROXY_DEFAULT),
            "socks5://user@proxy.example.com:1080"
        );
        assert_eq!(sets.secret(SETTING_PROXY_DEFAULT_PASSWORD).unwrap(), "pw");
        let listed = sets.list();
        assert_eq!(listed[3].value, Value::String("********".into()));

        // Stored the way Go stores them: JSON values, the secret sealed.
        let stored: Vec<(String, String, Option<String>)> =
            sqlx::query_as(r#"SELECT "key", "value", updated_by FROM settings ORDER BY "key""#)
                .fetch_all(&db)
                .await
                .unwrap();
        assert_eq!(stored[0].1, r#""socks5://user@proxy.example.com:1080""#);
        assert!(stored[1].1.starts_with("v1."));
        assert_eq!(stored[0].2.as_deref(), Some(owner.public_id.as_str()));

        // A reload reads the same values; "" keeps the secret, null clears it.
        let again = Settings::load(db.clone(), Some(ring)).await.unwrap();
        assert_eq!(again.secret(SETTING_PROXY_DEFAULT_PASSWORD).unwrap(), "pw");
        again
            .update(Some(&owner), &changes(r#"{"proxy.default_password":""}"#))
            .await
            .unwrap();
        assert_eq!(again.secret(SETTING_PROXY_DEFAULT_PASSWORD).unwrap(), "pw");
        again
            .update(Some(&owner), &changes(r#"{"proxy.default_password":null}"#))
            .await
            .unwrap();
        assert_eq!(again.secret(SETTING_PROXY_DEFAULT_PASSWORD).unwrap(), "");
        assert_eq!(again.list()[3].value, Value::String(String::new()));
    }

    #[tokio::test]
    async fn bad_stored_values_fall_back_to_defaults() {
        let (_dir, db, _) = setup(None).await;
        sqlx::query(r#"INSERT INTO settings ("key", "value") VALUES ('site.registration_open', '"x"'), ('gone.key', 'true')"#)
            .execute(&db)
            .await
            .unwrap();
        let sets = Settings::load(db, None).await.unwrap();
        assert!(!sets.bool(SETTING_REGISTRATION_OPEN));
    }
}
