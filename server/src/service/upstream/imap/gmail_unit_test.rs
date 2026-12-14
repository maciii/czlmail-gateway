#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;

use chrono::DateTime;

use super::gmail_api::identity_id;
use super::gmail_labels::{
    GM_DRAFT, GM_INBOX, canonical_label, gm_labels, hidden_label, label_arg,
};
use super::gmail_search::gmail_raw_query;
use super::gmail_send::gm_hex;
use crate::pkg::imapc::{self, Arg, Kind, Value};
use crate::service::upstream::SearchFilter;

#[test]
fn test_gmail_raw_query() {
    let after = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
    let cases = [
        (SearchFilter::default(), ""),
        (
            SearchFilter {
                text: "quarterly  report".into(),
                ..SearchFilter::default()
            },
            "quarterly report",
        ),
        (
            SearchFilter {
                from: "Ann Lee".into(),
                subject: "re: plan".into(),
                ..SearchFilter::default()
            },
            r#"from:"Ann Lee" subject:"re: plan""#,
        ),
        (
            SearchFilter {
                to: "a@b.test".into(),
                cc: "c@d.test".into(),
                bcc: "e@f.test".into(),
                ..SearchFilter::default()
            },
            "to:a@b.test cc:c@d.test bcc:e@f.test",
        ),
        // Syntax in values cannot change the query.
        (
            SearchFilter {
                subject: r#"x") OR (in:trash"#.into(),
                ..SearchFilter::default()
            },
            r#"subject:"x OR in:trash""#,
        ),
        (
            SearchFilter {
                after: Some(after),
                min_size: 100,
                max_size: 2000,
                has_attachment: Some(true),
                ..SearchFilter::default()
            },
            "after:1699999999 larger:99 smaller:2000 has:attachment",
        ),
    ];
    for (f, want) in cases {
        assert_eq!(gmail_raw_query(&f), want, "gmail_raw_query({f:?})");
    }
}

fn value(kind: Kind, s: &str) -> Value {
    Value {
        kind,
        bytes: s.as_bytes().to_vec(),
        ..Value::default()
    }
}

#[test]
fn test_gmail_label_parsing() {
    let labels = Value {
        kind: Kind::List,
        list: vec![
            value(Kind::String, "\\Inbox"),
            value(Kind::String, "Work Projects"),
            value(Kind::Atom, "\\Important"),
            value(Kind::String, "&ZeVnLIqe-"), // modified UTF-7: 日本語
        ],
        ..Value::default()
    };
    let m = imapc::Message {
        flags: vec!["\\Draft".into()],
        extra: HashMap::from([("X-GM-LABELS".to_owned(), labels)]),
        ..imapc::Message::default()
    };
    let got = gm_labels(&m).expect("labels");
    assert_eq!(
        got,
        [
            "\\Inbox",
            "Work Projects",
            "\\Important",
            "日本語",
            "\\Draft"
        ]
    );
    assert!(
        canonical_label("\\Drafts") == GM_DRAFT && canonical_label("\\INBOX") == GM_INBOX,
        "system labels not canonical"
    );
    assert!(
        hidden_label("\\Important") && hidden_label("\\Starred") && !hidden_label("Work"),
        "hidden labels"
    );
    assert!(
        matches!(label_arg("Work Projects"), Arg::Mailbox(ref s) if s == "Work Projects"),
        "user label arg must be quoted"
    );
    assert!(
        matches!(label_arg("\\Inbox"), Arg::Atom(_)),
        "system label arg must be an atom"
    );
}

#[test]
fn test_gm_hex_and_identity_id() {
    assert_eq!(gm_hex("gm:255"), "ff");
    assert_eq!(gm_hex("oid:255"), "");
    assert_eq!(gm_hex("255"), "");
    let a = identity_id(" Alias@Example.test ");
    // The value Go's base32.StdEncoding gives, so ids survive the port.
    assert_eq!(a, "i4hs35svb3mxrnia6h3d7");
}
