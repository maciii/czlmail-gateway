//! Read-only verification over the Go app-password rows. An authenticated
//! transport must impose its own Go-compatible rate and credential policy.
use super::HashBudget;
use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHash, PasswordVerifier},
};
use rusqlite::{Connection, OptionalExtension};

const GO_FORMAT: &str = "$argon2id$v=19$m=19456,t=2,p=1$";

pub struct VerifiedApp {
    user_public_id: String,
    app_password_public_id: String,
}
impl VerifiedApp {
    pub fn user_public_id(&self) -> &str {
        &self.user_public_id
    }
    pub fn app_password_public_id(&self) -> &str {
        &self.app_password_public_id
    }
}

/// This borrowed verifier comes from the same application that loads Session.
/// It has no credential cache and can't write last-used data or open another DB.
pub struct AppPasswords<'app> {
    db: &'app Connection,
    budget: &'app HashBudget,
}
#[derive(Debug, thiserror::Error)]
pub enum AppPasswordError {
    #[error("app password store unavailable")]
    Store,
    #[error("app password verifier unavailable")]
    Budget,
}
impl<'app> AppPasswords<'app> {
    pub(super) fn new(db: &'app Connection, budget: &'app HashBudget) -> Self {
        Self { db, budget }
    }
    pub fn verify(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<VerifiedApp>, AppPasswordError> {
        if username.is_empty()
            || username.len() > 254
            || password.is_empty()
            || password.len() > 256
        {
            return Ok(None);
        }
        let Some(prefix) = app_prefix(password) else {
            return Ok(None);
        };
        let row = self
            .db
            .query_row(
                "SELECT a.public_id,a.hash,u.public_id,u.email,u.disabled
             FROM app_passwords a
             LEFT JOIN users u ON u.id=a.user_id
             WHERE a.prefix=?",
                [prefix],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<bool>>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| AppPasswordError::Store)?;
        let Some((app_password_public_id, hash, owner, email, disabled)) = row else {
            burn(self.budget, password)?;
            return Ok(None);
        };
        // Go burns a dummy check only for an unknown app-password prefix.
        // A known row whose owner is gone is no longer a credential.
        let (Some(user_public_id), Some(email), Some(disabled)) = (owner, email, disabled) else {
            return Ok(None);
        };
        // Normalize using simple lowercase rather than context-sensitive
        // whole-string mapping. Go normalizes after the raw byte length checks.
        let username = normalized_username(username);
        if did_match(self.budget, password, &hash)? && email == username && !disabled {
            return Ok(Some(VerifiedApp {
                user_public_id,
                app_password_public_id,
            }));
        }
        Ok(None)
    }
}

pub(super) fn normalized_username(username: &str) -> String {
    username
        .trim()
        .chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}

fn app_prefix(password: &str) -> Option<&str> {
    let (prefix, secret) = password.strip_prefix("czl_")?.split_once('_')?;
    let b32 = |b: u8| matches!(b,b'a'..=b'z'|b'2'..=b'7');
    (prefix.len() == 8 && secret.len() == 32 && prefix.bytes().chain(secret.bytes()).all(b32))
        .then_some(prefix)
}

pub(super) fn did_match(budget: &HashBudget, password: &str, encoded: &str) -> Result<bool, AppPasswordError> {
    // Admit the original Go writer's canonical format. Do not allow
    // corrupted/foreign records to choose computation cost. Any extension
    // to other writer profiles needs its own compatibility and resource test.
    let Some(rest) = encoded.strip_prefix(GO_FORMAT) else {
        return Ok(false);
    };
    let Some((salt, digest)) = rest.split_once('$') else {
        return Ok(false);
    };
    if salt.len() != 22 || digest.len() != 43 {
        return Ok(false);
    }
    let Ok(hash) = PasswordHash::new(encoded) else {
        return Ok(false);
    };
    let _permit = budget.acquire().map_err(|_| AppPasswordError::Budget)?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &hash)
        .is_ok())
}

fn burn(budget: &HashBudget, password: &str) -> Result<(), AppPasswordError> {
    let _permit = budget.acquire().map_err(|_| AppPasswordError::Budget)?;
    let params = Params::new(19 * 1024, 2, 1, Some(32)).expect("constant supported profile");
    let mut discard = [0u8; 32];
    // Fixed salt for rejected lookups. This result is never compared or usable
    // for authentication; only the bounded cost of a real verification matters.
    let _ = Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(
        password.as_bytes(),
        b"gateway-lookup!!",
        &mut discard,
    );
    Ok(())
}
