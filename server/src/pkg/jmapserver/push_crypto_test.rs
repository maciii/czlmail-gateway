#![allow(clippy::unwrap_used, clippy::expect_used)]

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use p256::{PublicKey, SecretKey};
use sha2::Sha256;

use super::push_crypto::{encrypt_push, encrypt_push_with};

/// A push key pair as the czlmail iOS app holds it.
#[derive(Clone)]
pub(super) struct DeviceKeys {
    pub(super) priv_key: SecretKey,
    pub(super) auth: Vec<u8>,
}

fn random_secret() -> SecretKey {
    loop {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).unwrap();
        if let Ok(k) = SecretKey::from_slice(&b) {
            return k;
        }
    }
}

impl DeviceKeys {
    pub(super) fn new() -> Self {
        let mut auth = vec![0u8; 16];
        getrandom::fill(&mut auth).unwrap();
        DeviceKeys {
            priv_key: random_secret(),
            auth,
        }
    }

    pub(super) fn public(&self) -> Vec<u8> {
        self.priv_key.public_key().to_sec1_bytes().to_vec()
    }

    pub(super) fn p256dh(&self) -> String {
        b64(&self.public())
    }

    pub(super) fn auth_b64(&self) -> String {
        b64(&self.auth)
    }
}

pub(super) fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

fn unb64(s: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(s).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// czlmail-mobile's WebPush.decrypt (CzlKit/Sources/CzlPush/WebPush.swift) step
/// by step: header salt(16) | rs(4) | idlen(1) | keyid | ciphertext, IKM from
/// HKDF(auth, ECDH, "WebPush: info" 0x00 || device key || server key), one
/// record whose plaintext ends with 0x02 and optional 0x00 padding.
pub(super) fn decrypt_like_ios(message: &[u8], keys: &DeviceKeys) -> Result<Vec<u8>, String> {
    if message.len() <= 21 {
        return Err("malformed".into());
    }
    let salt = &message[0..16];
    let idlen = usize::from(message[20]);
    if message.len() <= 21 + idlen + 16 {
        return Err("malformed".into());
    }
    let server_key_raw = &message[21..21 + idlen];
    let ciphertext = &message[21 + idlen..];
    let server_key = PublicKey::from_sec1_bytes(server_key_raw).map_err(|e| e.to_string())?;
    let shared =
        p256::ecdh::diffie_hellman(keys.priv_key.to_nonzero_scalar(), server_key.as_affine());
    let mut key_info = b"WebPush: info\x00".to_vec();
    key_info.extend_from_slice(&keys.public());
    key_info.extend_from_slice(server_key_raw);
    let mut ikm = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&keys.auth), shared.raw_secret_bytes())
        .expand(&key_info, &mut ikm)
        .unwrap();
    let prk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut cek = [0u8; 16];
    prk.expand(b"Content-Encoding: aes128gcm\x00", &mut cek)
        .unwrap();
    let mut nonce = [0u8; 12];
    prk.expand(b"Content-Encoding: nonce\x00", &mut nonce)
        .unwrap();
    let gcm = Aes128Gcm::new_from_slice(&cek).unwrap();
    let mut plain = gcm
        .decrypt(&Nonce::from(nonce), ciphertext)
        .map_err(|e| e.to_string())?;
    while plain.last() == Some(&0) {
        plain.pop();
    }
    if plain.pop() != Some(2) {
        return Err("malformed".into());
    }
    Ok(plain)
}

// RFC 8291 Appendix A.
const RFC_PLAINTEXT: &str = "When I grow up, I want to be a watermelon";
const RFC_AS_PRIVATE: &str = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw";
const RFC_UA_PRIVATE: &str = "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94";
const RFC_UA_PUBLIC: &str =
    "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4";
const RFC_AUTH: &str = "BTBZMqHH6r4Tts7J_aSIgg";
const RFC_SALT: &str = "DGv6ra1nlYgDCS1FRnbzlw";
const RFC_MESSAGE: &str = "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN";

#[test]
fn test_push_encryption_rfc8291_vector() {
    let as_key = SecretKey::from_slice(&unb64(RFC_AS_PRIVATE)).unwrap();
    let ua = SecretKey::from_slice(&unb64(RFC_UA_PRIVATE)).unwrap();
    assert_eq!(b64(&ua.public_key().to_sec1_bytes()), RFC_UA_PUBLIC);
    // The RFC example uses a record size of 4096, the same as the gateway.
    let got = encrypt_push_with(
        &as_key,
        &unb64(RFC_SALT),
        &unb64(RFC_UA_PUBLIC),
        &unb64(RFC_AUTH),
        RFC_PLAINTEXT.as_bytes(),
    )
    .unwrap();
    assert_eq!(b64(&got), RFC_MESSAGE);
    let plain = decrypt_like_ios(
        &unb64(RFC_MESSAGE),
        &DeviceKeys {
            priv_key: ua,
            auth: unb64(RFC_AUTH),
        },
    )
    .unwrap();
    assert_eq!(plain, RFC_PLAINTEXT.as_bytes());
}

/// The same inputs give the same bytes as the Go implementation (generated
/// with Go's encryptPushWith).
#[test]
fn test_push_encryption_matches_go() {
    let as_key = SecretKey::from_slice(&unhex(
        "0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0",
    ))
    .unwrap();
    let ua = SecretKey::from_slice(&unhex(
        "a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0",
    ))
    .unwrap();
    let ua_public = ua.public_key().to_sec1_bytes().to_vec();
    assert_eq!(
        ua_public,
        unhex(
            "04ad137f7ef829eef8a8571bf4d307664ea8e024e05bda4e26da8f7ae884456058a88e48c9a1d9386471f13f2559758edc4bc1e11394eb415d63e2d33e4d38519d"
        )
    );
    let plain = br#"{"@type":"EmailPush","accountId":"a1","emails":[{"id":"e1","subject":"Hi <you> & me"}],"state":"s1"}"#;
    let got = encrypt_push_with(
        &as_key,
        &unhex("00112233445566778899aabbccddeeff"),
        &ua_public,
        &unhex("ffeeddccbbaa99887766554433221100"),
        plain,
    )
    .unwrap();
    assert_eq!(
        got,
        unhex(
            "00112233445566778899aabbccddeeff0000100041047a715694bea0ce12cb1bc3ceb7122ec1d5242244a00f75b6a7bb2e73e55b04ae606229fb3d9f7fdeb1006c655a2ac94327e00deaae3272b6adf977d230557597303aca8bb21e8946fc8d29b0343df2522ba0b361c12a474d5e508322f5addbc92dec57d747d364a0f637930edc6a6ac999fae4dd04fdcc6e854b1e81a9ea63f1309d7d3940abee4bb3bcc644663930b6f54a8084830aa833cfd5b9d44927f073b28c5434ac8e640dd0de2dd8348484c6e10994d42c"
        )
    );
}

#[test]
fn test_push_encryption_round_trip() {
    let keys = DeviceKeys::new();
    let msg = vec![b'x'; 2600];
    let enc = encrypt_push(&keys.public(), &keys.auth, &msg).unwrap();
    assert_eq!(enc.len() - msg.len(), 103, "overhead");
    let plain = decrypt_like_ios(&enc, &keys).unwrap();
    assert_eq!(plain, msg);
    // Another sign-in's auth must not open it (czlmail tells sign-ins apart this way).
    let mut other = keys.clone();
    other.auth = vec![0u8; 16];
    assert!(
        decrypt_like_ios(&enc, &other).is_err(),
        "opened with the wrong auth"
    );
    assert!(
        encrypt_push(&keys.public(), &keys.auth, &[0u8; 4096]).is_err(),
        "a message over one record was accepted"
    );
    // Compressed points are not P-256 push keys.
    use p256::elliptic_curve::sec1::ToSec1Point;
    let compressed = keys.priv_key.public_key().to_sec1_point(true);
    assert!(encrypt_push(compressed.as_bytes(), &keys.auth, b"x").is_err());
}
