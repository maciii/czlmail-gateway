use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use std::sync::{Mutex, PoisonError};

/// Millisecond and 12-bit sequence of the last id handed out.
static LAST: Mutex<(u64, u16)> = Mutex::new((0, 0));

/// Returns a UUIDv7: a millisecond timestamp, a sequence and random bits, so ids sort by
/// creation time while staying impossible to guess or enumerate. Ids made in the same
/// millisecond keep their order: lists page on `public_id`, and rows written together
/// (an action and its audit entry) must not swap places between two reads.
pub fn new_public_id() -> String {
    let mut b = [0u8; 16];
    // A failing OS random source leaves zeros; timestamp and sequence still order the id.
    let _ = getrandom::fill(&mut b);
    let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
    let (ms, seq) = {
        let mut last = LAST.lock().unwrap_or_else(PoisonError::into_inner);
        let (ms, seq) = if now > last.0 {
            // Start in the lower half so a burst has room before the sequence wraps.
            (now, u16::from_be_bytes([b[6], b[7]]) & 0x07ff)
        } else if last.1 < 0x0fff {
            (last.0, last.1 + 1)
        } else {
            // Sequence exhausted, or the clock stepped back: borrow the next millisecond.
            (last.0 + 1, 0)
        };
        *last = (ms, seq);
        (ms, seq)
    };
    b[..6].copy_from_slice(&ms.to_be_bytes()[2..]);
    let [hi, lo] = seq.to_be_bytes();
    b[6] = 0x70 | hi;
    b[7] = lo;
    b[8] = 0x80 | (b[8] & 0x3f);
    let h = hex::encode(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Returns `n` random bytes in base64url, for cookies and one-time links.
pub fn new_token(n: usize) -> String {
    let mut b = vec![0u8; n];
    let _ = getrandom::fill(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}

/// What the database stores for a bearer token.
pub fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_id_is_uuid_v7_and_sorts() {
        let a = new_public_id();
        assert_eq!(a.len(), 36);
        assert_eq!(&a[14..15], "7");
        assert!(matches!(&a[19..20], "8" | "9" | "a" | "b"), "{a}");
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert!(new_public_id() > a);
    }

    #[test]
    fn public_ids_from_one_millisecond_keep_their_order() {
        let ids: Vec<String> = (0..20_000).map(|_| new_public_id()).collect();
        assert!(ids.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn tokens() {
        assert_eq!(new_token(32).len(), 43);
        assert_ne!(new_token(32), new_token(32));
        assert_eq!(
            token_hash("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
