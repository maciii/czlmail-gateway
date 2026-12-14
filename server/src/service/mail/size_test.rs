#![allow(clippy::unwrap_used)]

use super::body::build_body;
use super::gomime::encode_base64;
use super::mime_raw::parse_raw_message;

/// Encodes n bytes the way mail clients do: 76 characters per line.
fn base64_lines(n: usize) -> String {
    let enc = encode_base64(&vec![0u8; n]);
    let mut b = String::new();
    let mut rest = enc.as_str();
    while rest.len() > 76 {
        b.push_str(&rest[..76]);
        b.push_str("\r\n");
        rest = &rest[76..];
    }
    b.push_str(rest);
    b.push_str("\r\n");
    b
}

// The sizes of gateway#2: base64 padding makes the BODYSTRUCTURE estimate up
// to 2 bytes large; a locally parsed message gets the exact decoded size.
#[test]
fn part_size() {
    for n in [82usize, 204800, 34202, 0, 3] {
        let raw = format!(
            "From: a@example.test\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
             --b\r\nContent-Type: text/plain\r\n\r\nhi\r\n\
             --b\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n{}--b--\r\n",
            base64_lines(n)
        );
        let rm = parse_raw_message(raw.as_bytes());
        let bl = build_body(Some(rm.root.clone()));
        let pt = bl
            .by_id("2")
            .unwrap_or_else(|| panic!("{n} bytes: no part 2"));
        assert_eq!(pt.size(Some(&rm)), n as i64, "{n} bytes: exact size");
        let est = pt.size(None);
        assert!(
            est >= n as i64 && est <= n as i64 + 2,
            "{n} bytes: estimate {est}"
        );
    }
}
