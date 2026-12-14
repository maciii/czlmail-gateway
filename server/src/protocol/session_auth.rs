//! Resolve an existing Go admin session against an already-owned read-only
//! connection. No login, issuance, renewals, deletion or CSRF writes are mounted.
use super::{AdminSession, AdminSessionPort, registry::canonical};
use chrono::{DateTime, Utc};
use http::{Request, header};
use rusqlite::{Connection, OptionalExtension};
use sha2::{Digest, Sha256};

const IDLE_SECONDS: i64 = 7 * 24 * 60 * 60;
const MAX_COOKIE_BYTES: usize = 8192;

pub trait SessionClock {
    fn now(&self) -> DateTime<Utc>;
}

pub struct SystemSessionClock;
impl SessionClock for SystemSessionClock {
    fn now(&self) -> DateTime<Utc> { std::time::SystemTime::now().into() }
}

pub struct LegacyAdminSessions<C> {
    catalogue: Connection,
    clock: C,
}

impl<C: SessionClock> LegacyAdminSessions<C> {
    /// Caller owns the exact catalogue bound to the application. Passing a
    /// new database, profile discovery or a live production key is not needed.
    pub fn from_owned_catalogue(catalogue: Connection, clock: C) -> Result<Self, rusqlite::Error> {
        catalogue.pragma_update(None, "query_only", true)?;
        catalogue.pragma_update(None, "trusted_schema", false)?;
        Ok(Self { catalogue, clock })
    }
}

fn token(request: &Request<Vec<u8>>) -> Option<&str> {
    let mut length = 0;
    for value in request.headers().get_all(header::COOKIE) {
        length += value.as_bytes().len();
        if length > MAX_COOKIE_BYTES { return None; }
        let Ok(text) = value.to_str() else { continue; };
        for item in text.split(';') {
            let Some((name, value)) = item.trim().split_once('=') else { continue; };
            if name.trim() != "gw_session" { continue; }
            let value = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value);
            if value.len() == 43 && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b,b'_'|b'-')) {
                return Some(value);
            }
            return None;
        }
    }
    None
}

fn utc(raw: &str) -> Option<DateTime<Utc>> {
    let project = canonical(Some(raw))?;
    DateTime::parse_from_rfc3339(&project).ok().map(|t| t.with_timezone(&Utc))
}

impl<C: SessionClock + 'static> AdminSessionPort for LegacyAdminSessions<C> {
    fn resolve(&self, request: &Request<Vec<u8>>) -> AdminSession {
        let Some(token) = token(request) else { return AdminSession::Denied; };
        let hash: String = Sha256::digest(token.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        let claim: rusqlite::Result<Option<(String,String,String)>> = self.catalogue.query_row(
            "SELECT u.public_id,s.expires_at,s.last_seen_at FROM admin_sessions s
             JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND u.disabled=0 LIMIT 1",
             [hash], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
        ).optional();
        let (subject, expiration, last) = match claim {
            Ok(Some(claim)) => claim,
            Ok(None) => return AdminSession::Denied,
            Err(_) => return AdminSession::StoreFailure,
        };
        let (Some(expiration), Some(last)) = (utc(&expiration), utc(&last)) else {
            return AdminSession::StoreFailure;
        };
        let now = self.clock.now();
        if subject.is_empty() || now >= expiration || now.signed_duration_since(last).num_seconds() >= IDLE_SECONDS {
            return AdminSession::Denied;
        }
        AdminSession::VerifiedUser(subject)
    }
}
