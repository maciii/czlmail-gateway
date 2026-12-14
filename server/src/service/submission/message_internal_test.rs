#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{Local, TimeZone, Utc};

use super::identities::{matches, normalize_address};
use super::message::{Header, message_id, outgoing, parse_header};
use super::submit::envelope_of;

#[test]
fn outgoing_strips_bcc_and_adds_ids() {
    let raw = "From: a@x.test\r\nTo: b@y.test\r\nBcc: Hidden\r\n <c@z.test>,\r\n\td@z.test\r\nSubject: hi\r\n\r\nBcc: stays in the body\r\n";
    let h = parse_header(raw.as_bytes()).unwrap();
    assert!(
        h.bcc.len() == 2 && h.bcc[1] == "d@z.test" && !h.has_date && h.message_id.is_empty(),
        "header {h:?}"
    );
    let id = message_id(&h, "x.test");
    let now = Utc.with_ymd_and_hms(2026, 11, 26, 0, 0, 0).unwrap();
    let out = outgoing(raw.as_bytes(), &h, &id, &now, true);
    let kept = String::from_utf8(outgoing(raw.as_bytes(), &h, &id, &Local::now(), false)).unwrap();
    assert!(
        kept.contains("d@z.test"),
        "Bcc dropped from the Sent copy:\n{kept}"
    );
    let s = String::from_utf8(out).unwrap();
    assert!(
        !s.contains("c@z.test") && !s.contains("d@z.test") && !s.contains("Hidden"),
        "Bcc left:\n{s}"
    );
    assert!(
        s.ends_with("\r\n\r\nBcc: stays in the body\r\n") && s.contains("Subject: hi\r\n"),
        "body or other headers changed:\n{s}"
    );
    assert!(
        id.ends_with("@x.test") && s.starts_with(&format!("Message-ID: <{id}>\r\nDate: ")),
        "Message-ID {id:?} / Date missing:\n{s}"
    );
    assert!(
        s.contains("Date: Thu, 26 Nov 2026 00:00:00 +0000\r\n"),
        "Date:\n{s}"
    );
}

#[test]
fn envelope_from_header() {
    let h = parse_header(
        b"From: a@x.test\r\nSender: s@x.test\r\nTo: B <b@y.test>, c@y.test\r\nCc: B@y.test\r\nBcc: d@z.test\r\n\r\n",
    )
    .unwrap();
    let env = envelope_of(None, &h).unwrap();
    let got: Vec<&str> = env
        .rcpt_to
        .iter()
        .flatten()
        .map(|r| r.email.as_str())
        .collect();
    assert!(
        env.mail_from.email == "s@x.test" && got.join(",") == "b@y.test,c@y.test,d@z.test",
        "envelope {env:?}"
    );
    let only_from = Header {
        from: h.from.clone(),
        ..Header::default()
    };
    let e = envelope_of(None, &only_from).unwrap_err();
    assert_eq!(e.type_(), "noRecipients", "no recipients: {e:?}");
}

#[test]
fn identity_matching() {
    for (identity, addr, ok) in [
        ("me@x.test", "ME@x.test", true),
        ("me@x.test", "you@x.test", false),
        ("*@x.test", "anyone@X.test", true),
        ("*@x.test", "anyone@sub.x.test", false),
    ] {
        assert_eq!(
            matches(identity, addr),
            ok,
            "matches({identity:?}, {addr:?})"
        );
    }
    for bad in ["", "x", "@x.test", "a@", "a b@x.test", "*@"] {
        assert!(
            normalize_address(bad).is_err(),
            "normalize_address({bad:?}) accepted"
        );
    }
}

// Go's net/mail and textproto rules the header parser keeps.
#[test]
fn header_parsing_rules() {
    // Groups, comments, quoted local parts and obsolete empty list entries.
    let h = parse_header(
        b"From: \"A, B\" <a@x.test> (comment)\r\nTo: friends: c@y.test, D <d@y.test>;, , e@y.test\r\n\
          Cc: \"quoted local\"@y.test\r\nMessage-Id:  <id@x.test> \r\nDate: now\r\n\r\n",
    )
    .unwrap();
    assert_eq!(h.from, ["a@x.test"]);
    assert_eq!(h.to, ["c@y.test", "d@y.test", "e@y.test"]);
    assert_eq!(h.cc, ["quoted local@y.test"]);
    assert_eq!(h.message_id, "id@x.test");
    assert!(h.has_date);
    // No blank line at the end: accepted when there is a field.
    assert_eq!(parse_header(b"From: a@x.test").unwrap().from, ["a@x.test"]);
    for bad in [
        &b""[..],
        b" From: a@x.test\r\n\r\n",
        b"From a@x.test\r\n\r\n",
        b"Fr om: a@x.test\r\n\r\n",
        b"From: a@x.test\x01\r\n\r\n",
        b"To: a@@x.test\r\n\r\n",
        b"To: a@x.test b@x.test\r\n\r\n",
        b"To: <a@x.test\r\n\r\n",
        b"To: a..b@x.test\r\n\r\n",
    ] {
        assert!(
            parse_header(bad).is_err(),
            "accepted {:?}",
            String::from_utf8_lossy(bad)
        );
    }
}
