use std::collections::HashMap;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use sha2::Sha256;

use super::Error;

/// IMAP / SMTP passwords, OAuth tokens.
pub const PURPOSE_UPSTREAM_SECRET: &str = "upstream-secret";
/// Google / Microsoft client secrets.
pub const PURPOSE_OAUTH_CLIENT: &str = "oauth-client";
/// SOCKS5 passwords.
pub const PURPOSE_PROXY_SECRET: &str = "proxy-secret";
/// Proves at startup that the master key is the right one.
pub const PURPOSE_KEY_CHECK: &str = "key-check";
/// Push subscription URLs and auth secrets.
pub const PURPOSE_PUSH_KEY: &str = "push-key";

const KEY_SIZE: usize = 32;
const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;

/// Names where a ciphertext is stored. `row_id` is the row's public identifier, which
/// never changes; the auto-increment key is not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aad<'a> {
    pub table: &'a str,
    pub row_id: &'a str,
    pub column: &'a str,
}

impl Aad<'_> {
    fn bytes(&self) -> Vec<u8> {
        [self.table, self.row_id, self.column]
            .join("\0")
            .into_bytes()
    }
}

/// Holds the current master key and, during a rotation, older ones.
#[derive(Clone)]
pub struct Keyring {
    current: u32,
    roots: HashMap<u32, [u8; KEY_SIZE]>,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print key material.
        f.debug_struct("Keyring")
            .field("current", &self.current)
            .finish_non_exhaustive()
    }
}

fn root_key(master: &[u8]) -> Result<[u8; KEY_SIZE], Error> {
    master.try_into().map_err(|_| Error::KeySize)
}

impl Keyring {
    /// Returns a keyring whose current master key has the given version.
    pub fn new(version: u32, master: &[u8]) -> Result<Self, Error> {
        if version == 0 {
            return Err(Error::ZeroVersion);
        }
        let root = root_key(master)?;
        Ok(Self {
            current: version,
            roots: HashMap::from([(version, root)]),
        })
    }

    /// Registers a previous master key so values sealed under it can still be opened.
    pub fn add_old(&mut self, version: u32, master: &[u8]) -> Result<(), Error> {
        if version == 0 || version == self.current {
            return Err(Error::InvalidOldVersion(version));
        }
        self.roots.insert(version, root_key(master)?);
        Ok(())
    }

    /// The version new values are sealed with.
    pub fn current(&self) -> u32 {
        self.current
    }

    /// Encrypts `plaintext` for `purpose` and binds it to `aad`. The result looks like
    /// `v1.<base64url>` (nonce, ciphertext, tag) and is safe to store in a text column.
    pub fn seal(&self, purpose: &str, aad: Aad<'_>, plaintext: &[u8]) -> Result<String, Error> {
        let aead = self.aead(self.current, purpose)?;
        let mut nonce = [0u8; NONCE_SIZE];
        getrandom::fill(&mut nonce)?;
        let ct = aead
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad.bytes(),
                },
            )
            .map_err(|_| Error::Seal)?;
        let mut out = Vec::with_capacity(NONCE_SIZE + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(format!("v{}.{}", self.current, URL_SAFE_NO_PAD.encode(out)))
    }

    /// Decrypts a value produced by `seal` for the same purpose and aad. Every failure
    /// is [`Error::Open`].
    pub fn open(&self, purpose: &str, aad: Aad<'_>, sealed: &str) -> Result<Vec<u8>, Error> {
        let (version, body) = split(sealed).ok_or(Error::Open)?;
        let aead = self.aead(version, purpose).map_err(|_| Error::Open)?;
        let raw = URL_SAFE_NO_PAD.decode(body).map_err(|_| Error::Open)?;
        if raw.len() < NONCE_SIZE + TAG_SIZE {
            return Err(Error::Open);
        }
        let (nonce, ct) = raw.split_at(NONCE_SIZE);
        let nonce: [u8; NONCE_SIZE] = nonce.try_into().map_err(|_| Error::Open)?;
        aead.decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: ct,
                aad: &aad.bytes(),
            },
        )
        .map_err(|_| Error::Open)
    }

    /// Reports whether `sealed` was produced with an older master key.
    pub fn needs_rotation(&self, sealed: &str) -> bool {
        split(sealed).is_some_and(|(v, _)| v != self.current)
    }

    fn aead(&self, version: u32, purpose: &str) -> Result<Aes256Gcm, Error> {
        let root = self
            .roots
            .get(&version)
            .ok_or(Error::UnknownVersion(version))?;
        if purpose.is_empty() {
            return Err(Error::PurposeRequired);
        }
        let key = derive_key(root, purpose);
        Aes256Gcm::new_from_slice(&key).map_err(|_| Error::KeySize)
    }
}

fn derive_key(root: &[u8; KEY_SIZE], purpose: &str) -> [u8; KEY_SIZE] {
    let mut key = [0u8; KEY_SIZE];
    let info = format!("czlmail-gateway/{purpose}");
    // 32 bytes is far below HKDF-SHA256's 255 * 32 byte limit, so expand cannot fail.
    let _ = Hkdf::<Sha256>::new(None, root).expand(info.as_bytes(), &mut key);
    key
}

/// Splits `v<version>.<body>`; `None` for anything malformed.
fn split(sealed: &str) -> Option<(u32, &str)> {
    let (head, body) = sealed.split_once('.')?;
    let digits = head.strip_prefix('v')?;
    if digits.is_empty() || body.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let v: u32 = digits.parse().ok()?;
    (v != 0).then_some((v, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> [u8; 32] {
        [b; 32]
    }

    const ROW: Aad<'static> = Aad {
        table: "upstreams",
        row_id: "aK3V9QZ7M2XPA",
        column: "imap_password",
    };

    #[test]
    fn seal_open_round_trip() {
        let k = Keyring::new(1, &key(1)).unwrap();
        let sealed = k
            .seal(PURPOSE_UPSTREAM_SECRET, ROW, b"app-password")
            .unwrap();
        assert!(sealed.starts_with("v1.") && !sealed.contains("app-password"));
        let got = k.open(PURPOSE_UPSTREAM_SECRET, ROW, &sealed).unwrap();
        assert_eq!(got, b"app-password");
        let again = k
            .seal(PURPOSE_UPSTREAM_SECRET, ROW, b"app-password")
            .unwrap();
        assert_ne!(again, sealed, "two seals of the same value must differ");
    }

    #[test]
    fn open_rejects_misuse() {
        let k = Keyring::new(1, &key(1)).unwrap();
        let sealed = k.seal(PURPOSE_UPSTREAM_SECRET, ROW, b"secret").unwrap();
        let other = Keyring::new(1, &key(2)).unwrap();
        let mut tampered = sealed.clone().into_bytes();
        let n = tampered.len();
        tampered[n - 2] ^= 1;
        let tampered = String::from_utf8(tampered).unwrap();
        let unknown = format!("v9{}", &sealed[2..]);
        let cases: Vec<(&str, Result<Vec<u8>, Error>)> = vec![
            (
                "other row",
                k.open(
                    PURPOSE_UPSTREAM_SECRET,
                    Aad {
                        row_id: "other",
                        ..ROW
                    },
                    &sealed,
                ),
            ),
            (
                "other column",
                k.open(
                    PURPOSE_UPSTREAM_SECRET,
                    Aad {
                        column: "smtp_password",
                        ..ROW
                    },
                    &sealed,
                ),
            ),
            ("other purpose", k.open(PURPOSE_PROXY_SECRET, ROW, &sealed)),
            (
                "other key",
                other.open(PURPOSE_UPSTREAM_SECRET, ROW, &sealed),
            ),
            ("tampered", k.open(PURPOSE_UPSTREAM_SECRET, ROW, &tampered)),
            (
                "unknown version",
                k.open(PURPOSE_UPSTREAM_SECRET, ROW, &unknown),
            ),
            ("malformed", k.open(PURPOSE_UPSTREAM_SECRET, ROW, "garbage")),
            ("truncated", k.open(PURPOSE_UPSTREAM_SECRET, ROW, "v1.AAAA")),
        ];
        for (name, res) in cases {
            assert!(matches!(res, Err(Error::Open)), "{name}: {res:?}");
        }
    }

    #[test]
    fn rotation() {
        let old_ring = Keyring::new(1, &key(1)).unwrap();
        let sealed = old_ring
            .seal(PURPOSE_OAUTH_CLIENT, ROW, b"client-secret")
            .unwrap();
        let mut ring = Keyring::new(2, &key(2)).unwrap();
        ring.add_old(1, &key(1)).unwrap();
        assert!(ring.needs_rotation(&sealed));
        let plain = ring.open(PURPOSE_OAUTH_CLIENT, ROW, &sealed).unwrap();
        assert_eq!(plain, b"client-secret");
        let resealed = ring.seal(PURPOSE_OAUTH_CLIENT, ROW, &plain).unwrap();
        assert!(!ring.needs_rotation(&resealed) && resealed.starts_with("v2."));
    }

    #[test]
    fn keyring_validation() {
        assert!(Keyring::new(0, &key(1)).is_err());
        assert!(Keyring::new(1, &key(1)[..16]).is_err());
        let mut k = Keyring::new(1, &key(1)).unwrap();
        assert!(k.add_old(1, &key(2)).is_err());
        assert!(k.seal("", ROW, b"").is_err());
    }

    // Vectors written by the Go implementation (pkg/crypto) with these exact inputs.
    #[test]
    fn go_hkdf_vectors() {
        let cases = [
            (
                PURPOSE_UPSTREAM_SECRET,
                "9ddf0cf273745eb75a7c84df23968f6cb6ff012a78db6a067a82597968cb7e33",
            ),
            (
                PURPOSE_OAUTH_CLIENT,
                "0cf4822e483f6476a946766eb25b734fd1bd18551233560cffa70f8ad4fa0759",
            ),
            (
                PURPOSE_PROXY_SECRET,
                "eac55fa594844ffb84f3ea6d6e57767b031b927feb43dd7501be4a9c527d7c07",
            ),
            (
                PURPOSE_KEY_CHECK,
                "dbc721c5cb26c0ec87bdb9b4917b31919bb426617a354d7bedb6e7f7e840cdd6",
            ),
            (
                PURPOSE_PUSH_KEY,
                "d2cd4b52d8d46451d1fdb3ad1b3dc8245e764333f0b51e3c3cfc2d2395533006",
            ),
        ];
        for (purpose, want) in cases {
            assert_eq!(hex::encode(derive_key(&key(1), purpose)), want, "{purpose}");
        }
    }

    #[test]
    fn opens_go_sealed_values() {
        let ring = Keyring::new(1, &key(1)).unwrap();
        let plain = ring
            .open(
                PURPOSE_UPSTREAM_SECRET,
                ROW,
                "v1.ab-3Dq9U-cYRAv78UYmwhCIpYMnTItFpBcX6RN7rmxyh6rvShwmJTA",
            )
            .unwrap();
        assert_eq!(plain, b"app-password");
        let empty = ring
            .open(
                PURPOSE_UPSTREAM_SECRET,
                ROW,
                "v1.DMlCIqitG4JfSoC4zCD1XzH6oob3J7OUAnOkng",
            )
            .unwrap();
        assert!(empty.is_empty());

        let ring7 = Keyring::new(7, &key(2)).unwrap();
        let aad = Aad {
            table: "oauth_apps",
            row_id: "google",
            column: "client_secret_sealed",
        };
        let plain = ring7
            .open(
                PURPOSE_OAUTH_CLIENT,
                aad,
                "v7.Cx6Uq_rmik-ZdAuglnwiTnjUcEIe8bO3FBBE5j5J9PWkZ9Z8_n3K-kUYndc",
            )
            .unwrap();
        assert_eq!(plain, "client-secret ü".as_bytes());
    }
}
