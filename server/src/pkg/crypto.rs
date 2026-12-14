//! Encrypts the secrets the gateway keeps in its database (upstream passwords, OAuth
//! tokens, OAuth client secrets, proxy passwords, push keys) and hashes user passwords.
//!
//! Each purpose gets its own key derived from the master key with HKDF-SHA256, and every
//! ciphertext is bound to the row and column it belongs to through the AEAD additional
//! data, so a ciphertext copied into another row or column fails to open. Ciphertexts
//! carry the master key version, which lets `gateway rotate-key` re-encrypt them under a
//! new key.

mod envelope;
mod password;

pub use envelope::{
    Aad, Keyring, PURPOSE_KEY_CHECK, PURPOSE_OAUTH_CLIENT, PURPOSE_PROXY_SECRET, PURPOSE_PUSH_KEY,
    PURPOSE_UPSTREAM_SECRET,
};
pub use password::{burn_password_check, hash_password, verify_password};

/// Errors of sealing, opening and password hashing.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Any ciphertext that cannot be opened: wrong key, wrong row or column, wrong
    /// purpose, or tampered data. Callers must not tell these apart.
    #[error("crypto: cannot open sealed value")]
    Open,
    #[error("crypto: key version starts at 1")]
    ZeroVersion,
    #[error("crypto: master key must be 32 bytes")]
    KeySize,
    #[error("crypto: invalid old key version {0}")]
    InvalidOldVersion(u32),
    #[error("crypto: unknown key version {0}")]
    UnknownVersion(u32),
    #[error("crypto: purpose is required")]
    PurposeRequired,
    #[error("crypto: encryption failed")]
    Seal,
    #[error("crypto: random source failed: {0}")]
    Random(#[from] getrandom::Error),
    /// A stored hash is not in the format `hash_password` writes.
    #[error("crypto: malformed password hash")]
    BadHash,
    #[error("crypto: argon2: {0}")]
    Argon2(argon2::Error),
    #[error("crypto: password worker failed: {0}")]
    Join(#[from] tokio::task::JoinError),
}
