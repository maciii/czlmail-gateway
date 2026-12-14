use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::accounts::{Accounts, NewUser, hash_new_user, insert_user, user_count};
use super::accounts_session::create_session;
use super::errors::Error;
use super::publicid::new_token;
use super::ratelimit::{LIMIT_SETUP_IP, LimitKey};
use crate::database;
use crate::model::{ROLE_OWNER, User};

/// How long the first-run link printed to the log stays valid.
pub const SETUP_TOKEN_TTL: Duration = Duration::from_secs(30 * 60);

/// Lives in memory only: a restart prints a new link and voids the old one.
#[derive(Default)]
pub(crate) struct SetupToken {
    hash: [u8; 32],
    expires: Option<DateTime<Utc>>,
    used: bool,
}

fn ttl() -> TimeDelta {
    TimeDelta::from_std(SETUP_TOKEN_TTL).unwrap_or(TimeDelta::MAX)
}

impl Accounts {
    /// A new one-time setup token while no user exists, or "" once the owner has been
    /// created.
    pub async fn issue_setup_token(&self) -> Result<String, Error> {
        let mut setup = self.setup.lock().await;
        if user_count(&self.db).await? > 0 {
            return Ok(String::new());
        }
        let token = new_token(32);
        *setup = SetupToken {
            hash: Sha256::digest(token.as_bytes()).into(),
            expires: Some(self.now() + ttl()),
            used: false,
        };
        Ok(token)
    }

    /// Whether the gateway still has no user.
    pub async fn setup_required(&self) -> Result<bool, Error> {
        Ok(user_count(&self.db).await? == 0)
    }

    /// Creates the owner with the one-time token and signs them in; returns the owner and
    /// the session cookie value.
    pub async fn complete_setup(
        &self,
        token: &str,
        in_: &NewUser,
        ip: &str,
        user_agent: &str,
    ) -> Result<(User, String), Error> {
        let res = self
            .limiter
            .take(&[LimitKey::new(format!("setup:ip:{ip}"), LIMIT_SETUP_IP)])?;
        let mut setup = self.setup.lock().await;

        if user_count(&self.db).await? > 0 {
            return Err(Error::SetupCompleted);
        }
        let sum: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let valid = !setup.used
            && setup.expires.is_some_and(|exp| self.now() < exp)
            && bool::from(sum.ct_eq(&setup.hash));
        if !valid {
            return Err(Error::InvalidSetupToken);
        }

        let hash = hash_new_user(&self.db, in_).await?;
        let mut tx = database::begin_immediate(&self.db).await?;
        let mut owner = insert_user(&mut tx, in_, hash, ROLE_OWNER).await?;
        let session = create_session(&mut tx, &mut owner, ip, user_agent, self.now()).await?;
        tx.commit().await?;

        setup.used = true;
        res.refund();
        tracing::info!(user = %owner.public_id, "gateway owner created");
        Ok((owner, session))
    }
}
