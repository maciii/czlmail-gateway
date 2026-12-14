use std::sync::LazyLock;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use subtle::ConstantTimeEq;
use tokio::sync::{OnceCell, Semaphore};

use super::Error;

// Argon2id parameters for new hashes (OWASP minimum: 19 MiB, 2 passes, 1 lane).
// Stored hashes carry their own parameters, so raising these later keeps old hashes valid.
const ARGON_MEMORY: u32 = 19 * 1024; // KiB
const ARGON_TIME: u32 = 2;
const ARGON_THREADS: u8 = 1;
const ARGON_KEY_LEN: usize = 32;
const ARGON_SALT_LEN: usize = 16;
const ARGON_VERSION: u32 = 0x13;

/// Caps concurrent argon2id runs. Each run allocates `ARGON_MEMORY`, so a burst of
/// failed logins cannot make the gateway allocate memory without bound.
static HASH_SLOTS: LazyLock<Semaphore> = LazyLock::new(|| {
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    Semaphore::new(cpus.max(2))
});

/// Returns an argon2id hash in PHC string format:
/// `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`.
pub async fn hash_password(password: &str) -> Result<String, Error> {
    let mut salt = [0u8; ARGON_SALT_LEN];
    getrandom::fill(&mut salt)?;
    let key = derive(
        password.to_owned(),
        salt.to_vec(),
        ARGON_TIME,
        ARGON_MEMORY,
        ARGON_THREADS,
        ARGON_KEY_LEN,
    )
    .await?;
    Ok(format!(
        "$argon2id$v={ARGON_VERSION}$m={ARGON_MEMORY},t={ARGON_TIME},p={ARGON_THREADS}${}${}",
        STANDARD_NO_PAD.encode(salt),
        STANDARD_NO_PAD.encode(key)
    ))
}

struct Encoded {
    memory: u32,
    time: u32,
    threads: u8,
    salt: Vec<u8>,
    want: Vec<u8>,
}

fn parse(encoded: &str) -> Option<Encoded> {
    let parts: Vec<&str> = encoded.split('$').collect();
    if parts.len() != 6 || parts[1] != "argon2id" {
        return None;
    }
    let version: u32 = parts[2].strip_prefix("v=")?.parse().ok()?;
    if version != ARGON_VERSION {
        return None;
    }
    let mut fields = parts[3].split(',');
    let memory: u32 = fields.next()?.strip_prefix("m=")?.parse().ok()?;
    let time: u32 = fields.next()?.strip_prefix("t=")?.parse().ok()?;
    let threads: u8 = fields.next()?.strip_prefix("p=")?.parse().ok()?;
    if memory == 0 || memory > 1 << 20 || time == 0 || time > 16 || threads == 0 {
        return None;
    }
    let salt = STANDARD_NO_PAD.decode(parts[4]).ok()?;
    let want = STANDARD_NO_PAD.decode(parts[5]).ok()?;
    if want.is_empty() || want.len() > 128 {
        return None;
    }
    Some(Encoded {
        memory,
        time,
        threads,
        salt,
        want,
    })
}

/// Reports whether `password` matches a hash written by [`hash_password`].
pub async fn verify_password(password: &str, encoded: &str) -> Result<bool, Error> {
    let e = parse(encoded).ok_or(Error::BadHash)?;
    let got = derive(
        password.to_owned(),
        e.salt,
        e.time,
        e.memory,
        e.threads,
        e.want.len(),
    )
    .await?;
    Ok(bool::from(got.ct_eq(&e.want)))
}

/// Verified against when the account does not exist, so a miss costs as much time as a
/// wrong password and does not reveal which emails are registered.
static DUMMY_HASH: OnceCell<String> = OnceCell::const_new();

/// Spends the time of one password verification.
pub async fn burn_password_check(password: &str) {
    let Ok(hash) = DUMMY_HASH
        .get_or_try_init(|| hash_password("czlmail-gateway dummy password"))
        .await
    else {
        return;
    };
    let _ = verify_password(password, hash).await;
}

async fn derive(
    password: String,
    salt: Vec<u8>,
    time: u32,
    memory: u32,
    threads: u8,
    key_len: usize,
) -> Result<Vec<u8>, Error> {
    // The semaphore is never closed, so the permit is always granted.
    let _slot = HASH_SLOTS.acquire().await.ok();
    tokio::task::spawn_blocking(move || {
        let params = Params::new(memory, time, u32::from(threads), Some(key_len))
            .map_err(Error::Argon2)?;
        let mut out = vec![0u8; key_len];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(password.as_bytes(), &salt, &mut out)
            .map_err(Error::Argon2)?;
        Ok(out)
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;

    // Written by the Go implementation: crypto.HashPassword("correct horse battery staple").
    const GO_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$EqLCwr9VnHo3x1HRtO25Mg$TxuWpy1dgO6wn0yWOrDGd6z25xRaPimBjZ5TXBZsnlE";

    #[tokio::test]
    async fn verifies_go_hash() {
        assert!(
            verify_password("correct horse battery staple", GO_HASH)
                .await
                .unwrap()
        );
        assert!(!verify_password("wrong", GO_HASH).await.unwrap());
    }

    #[tokio::test]
    async fn hash_round_trip_and_format() {
        let h = hash_password("hunter2").await.unwrap();
        assert!(h.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{h}");
        assert!(verify_password("hunter2", &h).await.unwrap());
        assert!(!verify_password("hunter3", &h).await.unwrap());
        assert_ne!(hash_password("hunter2").await.unwrap(), h);
    }

    #[tokio::test]
    async fn rejects_malformed() {
        for bad in [
            "",
            "$argon2i$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaA",
            "$argon2id$v=16$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaA",
            "$argon2id$v=19$m=0,t=2,p=1$c2FsdHNhbHQ$aGFzaA",
            "$argon2id$v=19$m=19456,t=17,p=1$c2FsdHNhbHQ$aGFzaA",
            "$argon2id$v=19$m=19456,t=2,p=0$c2FsdHNhbHQ$aGFzaA",
            "$argon2id$v=19$m=19456,t=2,p=1$!!$aGFzaA",
            "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$",
        ] {
            assert!(
                matches!(verify_password("x", bad).await, Err(Error::BadHash)),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn burn_does_not_panic() {
        burn_password_check("anything").await;
    }
}
