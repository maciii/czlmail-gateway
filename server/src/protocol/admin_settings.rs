//! Read the nonsecret legacy setup/settings projection. No secret values,
 //! keys, password records, sessions or identifiers in the JSON result.
use rusqlite::{Connection, OptionalExtension};
use serde_json::{Value, json};

const REGISTER: &str = "site.registration_open";
const PRIVATE: &str = "security.allow_private_networks";
const PROXY: &str = "proxy.default";

fn public_value(db: &Connection, key: &str) -> Result<Option<Value>, rusqlite::Error> {
    // Accept only the named nonsecret fields. Do not fetch the complete table.
    if !matches!(key, REGISTER | PRIVATE | PROXY) {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let raw: Option<String> = db.query_row(
        "SELECT value FROM settings WHERE key=?", [key], |r| r.get(0),
    ).optional()?;
    Ok(raw.and_then(|s| serde_json::from_str(&s).ok()))
}

pub(super) fn setup(db: &Connection) -> Result<Value, rusqlite::Error> {
    let tx = db.unchecked_transaction()?;
    let required = !tx.query_row("SELECT EXISTS(SELECT 1 FROM users)", [], |r| r.get::<_, bool>(0))?;
    let registration = public_value(&tx, REGISTER)?.and_then(|v| v.as_bool()).unwrap_or(false);
    tx.commit()?;
    Ok(json!({"required":required,"registrationOpen":registration}))
}

/// Only the ordinary, nonsecret SOCKS5 metadata accepted by the original goes
/// out. Unsupported or malformed stored values fall back to empty.
fn public_proxy(raw: &str) -> Option<&str> {
    let raw = raw.trim();
    if raw.is_empty() { return Some(raw); }
    if raw.len() > 1024 || raw.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return None;
    }
    let value = raw.strip_prefix("socks5://")?;
    let value = value.strip_suffix('/').unwrap_or(value);
    let host = if let Some((user, host)) = value.split_once('@') {
        if user.contains(':') || user.contains('/') { return None; }
        host
    } else { value };
    if host.contains(['@', '/', '?', '#']) { return None; }
    let authority: http::uri::Authority = host.parse().ok()?;
    if authority.host().is_empty() || authority.port_u16().filter(|p| *p != 0).is_none() {
        return None;
    }
    Some(raw)
}

pub(super) fn settings(db: &Connection) -> Result<Value, rusqlite::Error> {
    let disabled = |key| public_value(db, key).map(|v| v.and_then(|v| v.as_bool()).unwrap_or(false));
    let proxy = public_value(db, PROXY)?
        .and_then(|v| v.as_str().and_then(public_proxy).map(str::to_owned)).unwrap_or_default();
    // Only a correlated existence bit is projected, never encrypted or clear
    // content, so error/logging paths cannot accidentally expose either.
    let proxy_password_set: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM settings WHERE key='proxy.default_password' AND length(value)>0)",
        [], |r| r.get(0),
    )?;
    Ok(json!([
        {"key":REGISTER,"kind":"bool","value":disabled(REGISTER)?,"default":false},
        {"key":PRIVATE,"kind":"bool","value":disabled(PRIVATE)?,"default":false},
        {"key":PROXY,"kind":"string","value":proxy,"default":""},
        {"key":"proxy.default_password","kind":"secret",
          "value":if proxy_password_set {"********"}else{""},"default":""}
    ]))
}
