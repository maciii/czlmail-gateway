use sqlx::{AssertSqlSafe, SqliteConnection};

use super::account_rows::delete_account_rows;
use super::accounts::{
    Accounts, NewUser, email_taken, hash_new_user, insert_user, user_by_id, user_by_public_id,
};
use super::accounts_session::end_sessions;
use super::errors::Error;
use super::invalidation::UserInvalidation;
use super::password::hash_password;
use crate::database;
use crate::model::{GoTime, ROLE_ADMIN, ROLE_OWNER, ROLE_USER, User};

/// A validated partial update; `None` fields stay unchanged.
#[derive(Debug, Clone, Default)]
pub struct UserPatch {
    pub email: Option<String>,
    pub name: Option<String>,
    /// admin or user.
    pub role: Option<String>,
    pub disabled: Option<bool>,
    pub password: Option<String>,
}

/// One column change of an update.
enum Set {
    Text(&'static str, String),
    Bool(&'static str, bool),
}

impl Accounts {
    /// Every user, oldest first. Admins only.
    pub async fn list_users(&self, actor: &User) -> Result<Vec<User>, Error> {
        if !actor.is_admin() {
            return Err(Error::Forbidden);
        }
        Ok(sqlx::query_as("SELECT * FROM users ORDER BY id")
            .fetch_all(&self.db)
            .await?)
    }

    /// One user. Admins only.
    pub async fn get_user(&self, actor: &User, public_id: &str) -> Result<User, Error> {
        if !actor.is_admin() {
            return Err(Error::Forbidden);
        }
        user_by_public_id(&self.db, public_id).await
    }

    /// Adds a user. Admins create users; only the owner creates admins.
    pub async fn create_user(&self, actor: &User, in_: &NewUser) -> Result<User, Error> {
        can_assign_role(actor, &in_.role)?;
        let hash = hash_new_user(&self.db, in_).await?;
        let mut tx = database::begin_immediate(&self.db).await?;
        let u = insert_user(&mut tx, in_, hash, &in_.role).await?;
        tx.commit().await?;
        Ok(u)
    }

    /// Changes a user. Admins manage users; the owner also manages admins. Nobody
    /// changes their own role or status here, so the owner can never be demoted,
    /// disabled or deleted. Disabling ends the user's sessions and app password logins
    /// at once.
    pub async fn update_user(
        &self,
        actor: &User,
        public_id: &str,
        p: &UserPatch,
    ) -> Result<User, Error> {
        // Hashed before the write transaction, so argon2id does not hold the write lock,
        // and only for an actor allowed to set it: the 19 MiB hash is not for anyone
        // signed in to trigger. The transaction checks again.
        let password_hash = match &p.password {
            Some(pw) => {
                let target = user_by_public_id(&self.db, public_id).await?;
                can_manage(actor, &target)?;
                if actor.id == target.id {
                    // Never stored: the transaction refuses an own password change,
                    // after the checks that come first.
                    Some(String::new())
                } else {
                    Some(hash_password(pw).await?)
                }
            }
            None => None,
        };
        let mut tx = database::begin_immediate(&self.db).await?;
        let (target, events) = update_user_tx(&mut tx, actor, public_id, p, password_hash).await?;
        tx.commit().await?;
        self.inval.user_changed(&target.public_id);
        for ev in &events {
            self.inval.publish(ev);
        }
        Ok(target)
    }

    /// Removes a user with their sessions, app passwords and upstreams.
    pub async fn delete_user(&self, actor: &User, public_id: &str) -> Result<(), Error> {
        let mut tx = database::begin_immediate(&self.db).await?;
        let target = user_by_public_id(&mut *tx, public_id).await?;
        can_manage(actor, &target)?;
        if actor.id == target.id {
            return Err(Error::SelfModify);
        }
        sqlx::query("DELETE FROM app_passwords WHERE user_id = ?")
            .bind(target.id)
            .execute(&mut *tx)
            .await?;
        // Their runners stop and index files go on the "deleted" invalidation.
        let account_ids: Vec<String> =
            sqlx::query_scalar("SELECT public_id FROM upstreams WHERE user_id = ?")
                .bind(target.id)
                .fetch_all(&mut *tx)
                .await?;
        delete_account_rows(&mut tx, &account_ids).await?;
        sqlx::query("DELETE FROM upstreams WHERE user_id = ?")
            .bind(target.id)
            .execute(&mut *tx)
            .await?;
        end_sessions(&mut *tx, target.id, 0).await?;
        sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(target.id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.inval.user_changed(&target.public_id);
        self.inval.publish(&UserInvalidation {
            user_public_id: target.public_id.clone(),
            app_password_id: String::new(),
            reason: "deleted".to_owned(),
        });
        Ok(())
    }
}

async fn update_user_tx(
    tx: &mut SqliteConnection,
    actor: &User,
    public_id: &str,
    p: &UserPatch,
    password_hash: Option<String>,
) -> Result<(User, Vec<UserInvalidation>), Error> {
    let target = user_by_public_id(&mut *tx, public_id).await?;
    can_manage(actor, &target)?;
    let event = |reason: &str| UserInvalidation {
        user_public_id: target.public_id.clone(),
        app_password_id: String::new(),
        reason: reason.to_owned(),
    };
    let is_self = actor.id == target.id;
    let mut sets = Vec::new();
    let mut events = Vec::new();
    if let Some(role) = p.role.as_ref().filter(|r| **r != target.role) {
        if is_self {
            return Err(Error::SelfModify);
        }
        can_assign_role(actor, role)?;
        sets.push(Set::Text("role", role.clone()));
    }
    if let Some(disabled) = p.disabled.filter(|d| *d != target.disabled) {
        if is_self {
            return Err(Error::SelfModify);
        }
        sets.push(Set::Bool("disabled", disabled));
        if disabled {
            events.push(event("disabled"));
            end_sessions(&mut *tx, target.id, 0).await?;
        }
    }
    if let Some(email) = p.email.as_ref().filter(|e| **e != target.email) {
        if email_taken(&mut *tx, email, target.id).await? {
            return Err(Error::EmailTaken);
        }
        sets.push(Set::Text("email", email.clone()));
        events.push(event("email_changed"));
    }
    if let Some(name) = &p.name {
        sets.push(Set::Text("name", name.clone()));
    }
    if let Some(hash) = password_hash {
        if is_self {
            // Own password changes go through change_own_password.
            return Err(Error::SelfModify);
        }
        sets.push(Set::Text("password_hash", hash));
        end_sessions(&mut *tx, target.id, 0).await?;
    }
    if sets.is_empty() {
        return Ok((target, events));
    }
    let columns: Vec<String> = sets
        .iter()
        .map(|s| match s {
            Set::Text(c, _) | Set::Bool(c, _) => format!(r#""{c}" = ?"#),
        })
        .collect();
    // Column names are constants above; values are bound.
    let sql = format!(
        r#"UPDATE users SET {}, "updated_at" = ? WHERE id = ?"#,
        columns.join(", ")
    );
    let mut q = sqlx::query(AssertSqlSafe(sql));
    for s in sets {
        q = match s {
            Set::Text(_, v) => q.bind(v),
            Set::Bool(_, v) => q.bind(v),
        };
    }
    q.bind(GoTime::now())
        .bind(target.id)
        .execute(&mut *tx)
        .await?;
    let fresh = user_by_id(&mut *tx, target.id)
        .await?
        .ok_or(Error::UserNotFound)?;
    Ok((fresh, events))
}

/// The owner manages everyone, admins manage users and themselves.
pub(super) fn can_manage(actor: &User, target: &User) -> Result<(), Error> {
    if actor.role == ROLE_OWNER
        || (actor.role == ROLE_ADMIN && (target.role == ROLE_USER || target.id == actor.id))
    {
        return Ok(());
    }
    Err(Error::Forbidden)
}

fn can_assign_role(actor: &User, role: &str) -> Result<(), Error> {
    if (actor.role == ROLE_OWNER && (role == ROLE_ADMIN || role == ROLE_USER))
        || (actor.role == ROLE_ADMIN && role == ROLE_USER)
    {
        return Ok(());
    }
    Err(Error::Forbidden)
}
