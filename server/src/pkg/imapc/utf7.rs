//! Modified UTF-7 (RFC 3501 §5.1.3) for mailbox names.

use base64::Engine;
use base64::alphabet::Alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

const B64: GeneralPurpose = GeneralPurpose::new(
    &match Alphabet::new("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,") {
        Ok(a) => a,
        Err(_) => panic!("modified base64 alphabet"),
    },
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

/// Encodes a UTF-8 mailbox name for the wire.
pub fn encode_mailbox(s: &str) -> String {
    let mut out = String::new();
    let mut pending: Vec<u16> = Vec::new();
    let flush = |out: &mut String, pending: &mut Vec<u16>| {
        if pending.is_empty() {
            return;
        }
        let bytes: Vec<u8> = pending.iter().flat_map(|u| u.to_be_bytes()).collect();
        out.push('&');
        out.push_str(&B64.encode(bytes));
        out.push('-');
        pending.clear();
    };
    for c in s.chars() {
        if (' '..='~').contains(&c) {
            flush(&mut out, &mut pending);
            if c == '&' {
                out.push_str("&-");
            } else {
                out.push(c);
            }
            continue;
        }
        let mut buf = [0u16; 2];
        pending.extend_from_slice(c.encode_utf16(&mut buf));
    }
    flush(&mut out, &mut pending);
    out
}

/// Decodes a wire mailbox name; malformed input is returned unchanged.
pub fn decode_mailbox(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    decode(s).unwrap_or_else(|| s.to_owned())
}

fn decode(s: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        let (plain, tail) = rest.split_at(amp);
        out.push_str(plain);
        let tail = tail.get(1..)?;
        let (chunk, after) = tail.split_once('-')?;
        rest = after;
        if chunk.is_empty() {
            out.push('&');
            continue;
        }
        let b = B64.decode(chunk).ok()?;
        if b.len() % 2 != 0 {
            return None;
        }
        let units: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u16::from_be_bytes(*p))
            .collect();
        for c in char::decode_utf16(units) {
            let c = c.ok()?;
            if c == char::REPLACEMENT_CHARACTER {
                return None;
            }
            out.push(c);
        }
    }
    out.push_str(rest);
    Some(out)
}
