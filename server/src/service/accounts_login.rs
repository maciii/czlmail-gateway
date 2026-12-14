use super::accounts::{Accounts, NewUser, hash_new_user, insert_user, user_by_email};
use super::accounts_session::{AdminPrincipal, create_session, end_sessions};
use super::errors::Error;
use super::password::{check_password, hash_password};
use super::ratelimit::{LIMIT_LOGIN_IP, LIMIT_LOGIN_USER, LIMIT_SIGNUP_IP, LimitKey};
use super::settings::SETTING_REGISTRATION_OPEN;
use crate::database;
use crate::model::{GoTime, ROLE_USER, User};
use crate::pkg::crypto;

impl Accounts {
    /// Checks an admin email + password and opens a session; returns the user and the
    /// session cookie value. App passwords are not accepted here, and the admin
    /// password is not accepted for JMAP Basic.
    pub async fn login(
        &self,
        email: &str,
        password: &str,
        ip: &str,
        user_agent: &str,
    ) -> Result<(User, String), Error> {
        let res = self.limiter.take(&[
            LimitKey::new(format!("login:user:{email}"), LIMIT_LOGIN_USER),
            LimitKey::new(format!("login:ip:{ip}"), LIMIT_LOGIN_IP),
        ])?;
        let mut u = match user_by_email(&self.db, email).await {
            Ok(u) => u,
            Err(Error::UserNotFound) => {
                crypto::burn_password_check(password).await;
                return Err(Error::InvalidCredentials);
            }
            Err(e) => {
                res.refund();
                return Err(e);
            }
        };
        if !check_password(password, &u.password_hash).await {
            return Err(Error::InvalidCredentials);
        }
        res.refund();
        if u.disabled {
            return Err(Error::AccountDisabled);
        }
        let mut conn = self.db.acquire().await?;
        let token = create_session(&mut conn, &mut u, ip, user_agent, self.now()).await?;
        Ok((u, token))
    }

    /// Creates a user account when open registration is on, and signs it in.
    pub async fn register(
        &self,
        in_: &NewUser,
        ip: &str,
        user_agent: &str,
    ) -> Result<(User, String), Error> {
        if !self.settings.bool(SETTING_REGISTRATION_OPEN) {
            return Err(Error::RegistrationClosed);
        }
        // Successes count too: the reservation is kept.
        drop(
            self.limiter
                .take(&[LimitKey::new(format!("signup:ip:{ip}"), LIMIT_SIGNUP_IP)])?,
        );
        let hash = hash_new_user(&self.db, in_).await?;
        let mut tx = database::begin_immediate(&self.db).await?;
        let mut u = insert_user(&mut tx, in_, hash, ROLE_USER).await?;
        let token = create_session(&mut tx, &mut u, ip, user_agent, self.now()).await?;
        tx.commit().await?;
        Ok((u, token))
    }

    /// Replaces the signed-in user's admin password and signs out their other sessions.
    /// App passwords keep working.
    pub async fn change_own_password(
        &self,
        p: &AdminPrincipal,
        current: &str,
        next: &str,
    ) -> Result<(), Error> {
        let res = self.limiter.take(&[LimitKey::new(
            format!("login:user:{}", p.user.email),
            LIMIT_LOGIN_USER,
        )])?;
        if !check_password(current, &p.user.password_hash).await {
            return Err(Error::WrongPassword);
        }
        res.refund();
        let hash = hash_password(next).await?;
        let mut tx = database::begin_immediate(&self.db).await?;
        sqlx::query("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?")
            .bind(hash)
            .bind(GoTime::now())
            .bind(p.user.id)
            .execute(&mut *tx)
            .await?;
        end_sessions(&mut *tx, p.user.id, p.session_id).await?;
        tx.commit().await?;
        Ok(())
    }
}
