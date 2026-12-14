//! Web Push message encryption (RFC 8291) with the aes128gcm content coding
//! (RFC 8188). Every message is one record:
//! salt(16) | rs(4) | idlen(1) | server public key(65) | ciphertext.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use p256::{PublicKey, SecretKey};
use sha2::Sha256;

const PUSH_RECORD_SIZE: u32 = 4096;
const PUSH_HEADER_SIZE: usize = 16 + 4 + 1 + 65;

#[derive(Debug, thiserror::Error)]
pub(crate) enum CryptoError {
    #[error("push message does not fit in one record")]
    TooLarge,
    #[error("p256dh: invalid P-256 public key")]
    BadKey,
    #[error("no randomness: {0}")]
    Random(String),
    #[error("encrypt: {0}")]
    Encrypt(String),
}

/// Parses an uncompressed P-256 point, the only form RFC 8291 allows.
pub(crate) fn parse_p256(raw: &[u8]) -> Option<PublicKey> {
    if raw.len() != 65 || raw[0] != 4 {
        return None;
    }
    PublicKey::from_sec1_bytes(raw).ok()
}

/// Encrypts plaintext for the user agent's public key and auth secret.
pub(crate) fn encrypt_push(
    ua_public: &[u8],
    auth_secret: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let priv_key = loop {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|e| CryptoError::Random(e.to_string()))?;
        // A 32-byte string is a valid scalar unless it is zero or beyond the order.
        if let Ok(k) = SecretKey::from_slice(&b) {
            break k;
        }
    };
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| CryptoError::Random(e.to_string()))?;
    encrypt_push_with(&priv_key, &salt, ua_public, auth_secret, plaintext)
}

/// encrypt_push with a given ephemeral key and salt (RFC 8291 Appendix A).
pub(crate) fn encrypt_push_with(
    priv_key: &SecretKey,
    salt: &[u8],
    ua_public: &[u8],
    auth_secret: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if plaintext.len() + 1 + 16 > PUSH_RECORD_SIZE as usize {
        return Err(CryptoError::TooLarge);
    }
    let ua = parse_p256(ua_public).ok_or(CryptoError::BadKey)?;
    let secret = p256::ecdh::diffie_hellman(priv_key.to_nonzero_scalar(), ua.as_affine());
    let as_public = priv_key.public_key().to_sec1_bytes();

    // IKM = HKDF(auth, ECDH secret, "WebPush: info" 0x00 || ua_public || as_public, 32)
    let mut key_info = Vec::with_capacity(14 + 65 + 65);
    key_info.extend_from_slice(b"WebPush: info\x00");
    key_info.extend_from_slice(ua_public);
    key_info.extend_from_slice(&as_public);
    let mut ikm = [0u8; 32];
    Hkdf::<Sha256>::new(Some(auth_secret), secret.raw_secret_bytes())
        .expand(&key_info, &mut ikm)
        .map_err(|e| CryptoError::Encrypt(e.to_string()))?;
    let prk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut cek = [0u8; 16];
    prk.expand(b"Content-Encoding: aes128gcm\x00", &mut cek)
        .map_err(|e| CryptoError::Encrypt(e.to_string()))?;
    let mut nonce = [0u8; 12];
    prk.expand(b"Content-Encoding: nonce\x00", &mut nonce)
        .map_err(|e| CryptoError::Encrypt(e.to_string()))?;
    let gcm = Aes128Gcm::new_from_slice(&cek).map_err(|e| CryptoError::Encrypt(e.to_string()))?;

    // The last record: delimiter 2, no padding.
    let mut record = Vec::with_capacity(plaintext.len() + 1);
    record.extend_from_slice(plaintext);
    record.push(0x02);
    let ct = gcm
        .encrypt(&Nonce::from(nonce), record.as_slice())
        .map_err(|e| CryptoError::Encrypt(e.to_string()))?;

    let mut out = Vec::with_capacity(PUSH_HEADER_SIZE + ct.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(&PUSH_RECORD_SIZE.to_be_bytes());
    out.push(as_public.len() as u8);
    out.extend_from_slice(&as_public);
    out.extend_from_slice(&ct);
    Ok(out)
}
