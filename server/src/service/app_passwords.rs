use super::accounts::Accounts;
use super::accounts_session::AdminPrincipal;
use super::errors::Error;
use super::invalidation::UserInvalidation;
use super::password::hash_password;
use super::publicid::new_public_id;
use crate::model::{AppPassword, GoTime};

// App passwords look like czl_<prefix>_<secret>: 8 + 32 lower-case base32 characters
// (40 + 160 random bits). The prefix finds the row; the whole value is hashed.
const APP_PASSWORD_TAG: &str = "czl_";
const APP_PASSWORD_PREFIX_LEN: usize = 8;
const APP_PASSWORD_SECRET_LEN: usize = 32;

const B32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// `chars` random lower-case base32 characters (a multiple of 8).
pub(crate) fn random_b32(chars: usize) -> String {
    let mut b = vec![0u8; chars * 5 / 8];
    // A failing OS random source leaves zeros; it does not fail on supported platforms.
    let _ = getrandom::fill(&mut b);
    b32_encode(&b)
}

/// Base32 with [`B32_ALPHABET`] and no padding.
fn b32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut buf: u64 = 0;
    let mut bits = 0u32;
    for &byte in data {
        buf = (buf << 8) | u64::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(B32_ALPHABET[((buf >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(
            B32_ALPHABET[((buf << (5 - bits)) & 31) as usize],
        ));
    }
    out
}

fn is_b32(s: &str) -> bool {
    s.bytes().all(|c| B32_ALPHABET.contains(&c))
}

/// The prefix of a well-formed app password.
pub(crate) fn parse_app_password(s: &str) -> Option<&str> {
    let rest = s.strip_prefix(APP_PASSWORD_TAG)?;
    let (prefix, secret) = rest.split_once('_')?;
    if prefix.len() != APP_PASSWORD_PREFIX_LEN
        || secret.len() != APP_PASSWORD_SECRET_LEN
        || !is_b32(prefix)
        || !is_b32(secret)
    {
        return None;
    }
    Some(prefix)
}

/// How an app password is shown after creation, e.g. "czl_ab12cd34_".
pub fn display_prefix(prefix: &str) -> String {
    format!("{APP_PASSWORD_TAG}{prefix}_")
}

impl Accounts {
    /// The signed-in user's app passwords, newest first.
    pub async fn list_app_passwords(&self, p: &AdminPrincipal) -> Result<Vec<AppPassword>, Error> {
        Ok(
            sqlx::query_as("SELECT * FROM app_passwords WHERE user_id = ? ORDER BY id DESC")
                .bind(p.user.id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    /// Adds an app password for one device and returns it in full. The full value is
    /// never stored and cannot be shown again.
    pub async fn create_app_password(
        &self,
        p: &AdminPrincipal,
        name: &str,
    ) -> Result<(AppPassword, String), Error> {
        for _ in 0..3 {
            let prefix = random_b32(APP_PASSWORD_PREFIX_LEN);
            let plain = format!(
                "{APP_PASSWORD_TAG}{prefix}_{}",
                random_b32(APP_PASSWORD_SECRET_LEN)
            );
            let hash = hash_password(&plain).await?;
            let mut ap = AppPassword {
                id: 0,
                public_id: new_public_id(),
                user_id: p.user.id,
                name: name.to_owned(),
                prefix,
                hash,
                last_used_at: None,
                last_used_ip: Some(String::new()),
                created_at: Some(GoTime::now()),
            };
            let res = sqlx::query_scalar(
                "INSERT INTO app_passwords (public_id, user_id, name, prefix, hash, last_used_at, last_used_ip, created_at) \
                 VALUES (?, ?, ?, ?, ?, NULL, '', ?) RETURNING id",
            )
            .bind(&ap.public_id)
            .bind(ap.user_id)
            .bind(&ap.name)
            .bind(&ap.prefix)
            .bind(&ap.hash)
            .bind(ap.created_at)
            .fetch_one(&self.db)
            .await;
            match res {
                Ok(id) => {
                    ap.id = id;
                    return Ok((ap, plain));
                }
                // Prefix collision, 1 in 2^40.
                Err(sqlx::Error::Database(e)) if e.is_unique_violation() => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(Error::Internal(
            "could not allocate a unique app password prefix".to_owned(),
        ))
    }

    /// Deletes one of the signed-in user's app passwords. Clients using it fail
    /// authentication on their next request, cached or not.
    pub async fn revoke_app_password(
        &self,
        p: &AdminPrincipal,
        public_id: &str,
    ) -> Result<(), Error> {
        let res = sqlx::query("DELETE FROM app_passwords WHERE public_id = ? AND user_id = ?")
            .bind(public_id)
            .bind(p.user.id)
            .execute(&self.db)
            .await?;
        if res.rows_affected() == 0 {
            return Err(Error::AppPasswordNotFound);
        }
        self.inval.publish(&UserInvalidation {
            user_public_id: p.user.public_id.clone(),
            app_password_id: public_id.to_owned(),
            reason: "app_password_revoked".to_owned(),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b32_matches_go_encoding() {
        // base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(NoPadding)
        assert_eq!(b32_encode(b"hello"), "nbswy3dp");
        assert_eq!(b32_encode(&[0xff; 20]).len(), 32);
        assert_eq!(random_b32(8).len(), 8);
    }

    #[test]
    fn parses_app_passwords() {
        let ok = format!("czl_abcdefgh_{}", "a".repeat(32));
        assert_eq!(parse_app_password(&ok), Some("abcdefgh"));
        assert_eq!(parse_app_password("czl_abcdefgh_short"), None);
        assert_eq!(
            parse_app_password(&format!("czl_abcdefg1_{}", "a".repeat(32))),
            None
        );
        assert_eq!(
            parse_app_password(&format!("xyz_abcdefgh_{}", "a".repeat(32))),
            None
        );
        assert_eq!(display_prefix("abcdefgh"), "czl_abcdefgh_");
    }
}
