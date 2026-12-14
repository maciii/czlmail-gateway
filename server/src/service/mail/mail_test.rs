#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use chrono::Utc;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::blob::{blob_id_message, blob_id_part, parse_blob_id};
use super::body::{BodyLists, build_body};
use super::email_create::CreateEmail;
use super::email_set::{PatchState, apply_email_patch};
use super::headers::{EmailAddress, HeaderProp, header_fields, parse_header_prop, valid_folded};
use super::message::{decode_charset, decode_transfer, transfer_reader};
use super::mime_raw::parse_raw_message;
use super::snippet::highlight;
use super::testutil::FakeUpstreams;
use super::{Cache, NewMail, Options, Service};
use crate::service::mailindex::{self, IndexEmail, IndexMailbox, Store, TYPE_EMAIL};

const RELATED_MESSAGE: &str = "From: a@example.test\r\nSubject: =?utf-8?q?Gr=C3=BC=C3=9Fe?=\r\nX-Folded: one\r\n two\r\n\
Content-Type: multipart/mixed; boundary=m\r\n\r\n\
--m\r\nContent-Type: multipart/alternative; boundary=a\r\n\r\n\
--a\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nGr=FC=DFe\r\n\
--a\r\nContent-Type: multipart/related; boundary=r\r\n\r\n\
--r\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<img src=\"cid:logo\">\r\n\
--r\r\nContent-Type: image/png\r\nContent-ID: <logo>\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n\
--r--\r\n--a--\r\n\
--m\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename*=utf-8''r%C3%A9sum%C3%A9.pdf\r\n\r\nPDF\r\n\
--m--\r\n";

fn ids(bl: &BodyLists, parts: &[usize]) -> Vec<String> {
    parts
        .iter()
        .map(|&i| {
            let p = bl.part(i);
            format!("{}={}", p.part_id, p.media_type())
        })
        .collect()
}

async fn read_all(r: impl tokio::io::AsyncRead + Unpin) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut r = r;
    r.read_to_end(&mut out).await?;
    Ok(out)
}

#[tokio::test]
async fn parse_structure() {
    let rm = parse_raw_message(RELATED_MESSAGE.as_bytes());
    let bl = build_body(Some(rm.root.clone()));
    assert_eq!(ids(&bl, &bl.text_body).join(","), "1.1=text/plain");
    assert_eq!(ids(&bl, &bl.html_body).join(","), "1.2.1=text/html");
    assert_eq!(
        ids(&bl, &bl.attachments).join(","),
        "1.2.2=image/png,2=application/pdf"
    );
    assert_eq!(bl.by_id("2").unwrap().name(), "résumé.pdf", "RFC 2231 name");
    let (dec, problem) = decode_transfer(&rm.sections["1.1"], "quoted-printable");
    let (text, p2) = decode_charset(&dec, "iso-8859-1");
    assert!(
        !problem && !p2 && text == "Grüße",
        "text {text:?} {problem} {p2}"
    );
    assert_eq!(decode_transfer(&rm.sections["1.2.2"], "base64").0, b"hello");
    let r = transfer_reader(&b"aGVs\r\nbG8=\r\n"[..], "base64")
        .ok()
        .unwrap();
    assert_eq!(read_all(r).await.unwrap(), b"hello", "streamed base64");

    let fields = header_fields(&rm.sections["HEADER"]);
    let hp = |name: &str, form: &str| HeaderProp {
        name: name.to_string(),
        form: form.to_string(),
        all: false,
    };
    assert_eq!(hp("subject", "Text").value(&fields), json!("Grüße"));
    assert_eq!(hp("x-folded", "Raw").value(&fields), json!(" one\r\n two"));
    let p = parse_header_prop("header:List-Unsubscribe:asURLs:all").unwrap();
    assert!(p.form == "URLs" && p.all, "parse header prop {p:?}");
    assert!(
        parse_header_prop("header:X:all:asText").is_none(),
        "form after :all accepted"
    );
}

#[test]
fn single_part_alternative_fallback() {
    // Only HTML in an alternative: textBody falls back to it (RFC 8621 §4.1.4).
    let raw = "Content-Type: multipart/alternative; boundary=x\r\n\r\n--x\r\nContent-Type: text/html\r\n\r\n<p>hi</p>\r\n--x--\r\n";
    let bl = build_body(Some(parse_raw_message(raw.as_bytes()).root));
    assert_eq!(ids(&bl, &bl.text_body).join(","), "1=text/html");
    assert_eq!(ids(&bl, &bl.html_body).join(","), "1=text/html");
    let single = build_body(Some(parse_raw_message(b"Subject: x\r\n\r\nbody\r\n").root));
    let p = single.part(single.tree);
    assert!(p.part_id == "1" && p.root && p.header_section() == "HEADER");
    assert_eq!(ids(&single, &single.text_body)[0], "1=text/plain");
}

#[test]
fn apply_email_patch_cases() {
    let cur = PatchState {
        keywords: ["$seen", "work"].iter().map(|s| (*s).to_string()).collect(),
        mailboxes: vec!["inbox".to_string()],
        multi: false,
    };
    let resolve =
        |id: &str| -> Option<String> { ["inbox", "trash"].contains(&id).then(|| id.to_string()) };
    let patch = |s: &str| -> serde_json::Map<String, Value> { serde_json::from_str(s).unwrap() };
    let p = apply_email_patch(
        &cur,
        &patch(
            r#"{"keywords/$seen": null, "keywords/$Flagged": true, "mailboxIds": {"trash": true}}"#,
        ),
        &resolve,
    )
    .unwrap();
    assert!(
        p.mailbox_id == "trash"
            && !p.keywords.contains("$seen")
            && p.keywords.contains("$flagged")
            && p.keywords.contains("work"),
        "patch {p:?}"
    );
    let se =
        apply_email_patch(&cur, &patch(r#"{"mailboxIds/trash": true}"#), &resolve).unwrap_err();
    assert_eq!(se.type_, "tooManyMailboxes", "two mailboxes");
    let se =
        apply_email_patch(&cur, &patch(r#"{"mailboxIds/inbox": null}"#), &resolve).unwrap_err();
    assert_eq!(se.type_, "invalidProperties", "no mailbox");
    assert!(
        apply_email_patch(&cur, &patch(r#"{"keywords/bad word": true}"#), &resolve).is_err(),
        "invalid keyword accepted"
    );
    assert!(
        apply_email_patch(
            &cur,
            &patch(r#"{"mailboxIds/nowhere": true, "mailboxIds/inbox": null}"#),
            &resolve
        )
        .is_err(),
        "unknown mailbox accepted"
    );
}

#[test]
fn blob_ids() {
    for (id, email, section) in [
        (blob_id_message("eabc"), "eabc", ""),
        (blob_id_part("eabc", "1.2"), "eabc", "1.2"),
    ] {
        assert_eq!(parse_blob_id(&id), Some((email, section)), "{id}");
    }
    for bad in ["", "m", "pe", "pe.", "me.1", "xabc"] {
        assert!(parse_blob_id(bad).is_none(), "{bad:?} accepted");
    }
}

#[test]
fn highlight_terms() {
    assert_eq!(
        highlight("Quarterly <report>", &["report".to_string()]),
        json!("Quarterly &lt;<mark>report</mark>&gt;")
    );
    assert_eq!(
        highlight("nothing here", &["report".to_string()]),
        Value::Null
    );
}

#[tokio::test]
async fn cache() {
    let dir = tempfile::tempdir().unwrap();
    let c = Cache::new(dir.path().to_path_buf(), 100).await.unwrap();
    let fetches = AtomicUsize::new(0);
    let read = async |key: &str, data: &str| -> String {
        let fetches = &fetches;
        let f = c
            .open(key, |mut w| async move {
                fetches.fetch_add(1, Ordering::SeqCst);
                let r = w.write_all(data.as_bytes()).await;
                (
                    w,
                    r.map_err(|e| crate::service::upstream::classify("fill", e)),
                )
            })
            .await
            .unwrap();
        String::from_utf8(read_all(f).await.unwrap()).unwrap()
    };
    assert_eq!(read("a/1", "0123456789").await, "0123456789");
    assert_eq!(read("a/1", "other").await, "0123456789");
    assert_eq!(fetches.load(Ordering::SeqCst), 1, "hit");
    // Entries above a quarter of the cache are served but not kept.
    let big = "x".repeat(40);
    assert_eq!(read("a/big", &big).await, big);
    assert_eq!(read("a/big", &big).await, big);
    assert_eq!(fetches.load(Ordering::SeqCst), 3, "big entry");
    for i in 0..12 {
        read(&format!("a/k{i}"), "0123456789").await;
    }
    assert!(c.size() <= 100, "cache holds {} bytes", c.size());
    // A restart keeps what fits.
    let c2 = Cache::new(dir.path().to_path_buf(), 100).await.unwrap();
    assert!(c2.size() > 0 && c2.size() <= 100, "reopen: {}", c2.size());
    c2.drop_account("a").await;
    assert!(
        c2.size() == 0 && c2.len() == 0,
        "drop account left {}",
        c2.size()
    );
}

#[tokio::test]
async fn cache_shares_one_fetch() {
    let dir = tempfile::tempdir().unwrap();
    let c = Cache::new(dir.path().to_path_buf(), 1000).await.unwrap();
    let fetches = AtomicUsize::new(0);
    // A watch, not Notify::notify_waiters: the fetch may only start waiting
    // after the release (the fill first creates its directory and file on
    // the blocking pool), and notify_waiters keeps no permit for it.
    let (open_gate, gate) = tokio::sync::watch::channel(false);
    let fetch = async || {
        let f = c
            .open("a/shared", |mut w| async {
                fetches.fetch_add(1, Ordering::SeqCst);
                let mut gate = gate.clone();
                gate.wait_for(|open| *open).await.unwrap();
                let r = w.write_all(b"shared").await;
                (
                    w,
                    r.map_err(|e| crate::service::upstream::classify("fill", e)),
                )
            })
            .await
            .unwrap();
        read_all(f).await.unwrap()
    };
    let release = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        open_gate.send_replace(true);
    };
    let (a, b, ()) = tokio::join!(fetch(), fetch(), release);
    assert_eq!(a, b"shared");
    assert_eq!(b, b"shared");
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
}

/// Fills key with data once the gate opens, counting fetches.
async fn gated_open(
    c: Arc<Cache>,
    key: String,
    data: &'static [u8],
    fetches: Arc<AtomicUsize>,
    gate: tokio::sync::watch::Receiver<bool>,
) -> Vec<u8> {
    let f = c
        .open(&key, |mut w| async move {
            fetches.fetch_add(1, Ordering::SeqCst);
            let mut gate = gate;
            let _ = gate.wait_for(|open| *open).await;
            let r = w.write_all(data).await;
            (
                w,
                r.map_err(|e| crate::service::upstream::classify("fill", e)),
            )
        })
        .await
        .unwrap();
    read_all(f).await.unwrap()
}

// The shared-fetch state machine under real parallelism: many callers of one
// key, a fetching caller dropped while others wait, and distinct keys filling
// and evicting at once. Every iteration must finish well within its deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cache_shared_fetch_stress() {
    let dir = tempfile::tempdir().unwrap();
    for (max, iterations) in [(1 << 20, 200), (100, 100)] {
        let c = Arc::new(
            Cache::new(dir.path().join(format!("c{max}")), max)
                .await
                .unwrap(),
        );
        for i in 0..iterations {
            let round = async {
                // Many callers of one key share one fetch.
                let fetches = Arc::new(AtomicUsize::new(0));
                let (open, gate) = tokio::sync::watch::channel(false);
                let key = format!("a/shared{i}");
                let mut tasks = Vec::new();
                for _ in 0..8 {
                    tasks.push(tokio::spawn(gated_open(
                        Arc::clone(&c),
                        key.clone(),
                        b"0123456789",
                        Arc::clone(&fetches),
                        gate.clone(),
                    )));
                }
                tokio::task::yield_now().await;
                open.send_replace(true);
                for t in tasks {
                    assert_eq!(t.await.unwrap(), b"0123456789");
                }
                if max > 1000 {
                    assert_eq!(fetches.load(Ordering::SeqCst), 1, "round {i}");
                }

                // The fetching caller goes away: a waiter fetches again.
                let fetches = Arc::new(AtomicUsize::new(0));
                let (_never, stuck) = tokio::sync::watch::channel(false);
                let key = format!("b/dropped{i}");
                let first = tokio::spawn(gated_open(
                    Arc::clone(&c),
                    key.clone(),
                    b"first",
                    Arc::clone(&fetches),
                    stuck,
                ));
                while fetches.load(Ordering::SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
                let (open, gate) = tokio::sync::watch::channel(true);
                let second = tokio::spawn(gated_open(
                    Arc::clone(&c),
                    key.clone(),
                    b"second",
                    Arc::clone(&fetches),
                    gate,
                ));
                tokio::task::yield_now().await;
                first.abort();
                assert_eq!(second.await.unwrap(), b"second");
                assert_eq!(fetches.load(Ordering::SeqCst), 2, "round {i}");
                drop(open);

                // Distinct keys at once.
                let (open, gate) = tokio::sync::watch::channel(true);
                let fetches = Arc::new(AtomicUsize::new(0));
                let tasks: Vec<_> = (0..16)
                    .map(|k| {
                        tokio::spawn(gated_open(
                            Arc::clone(&c),
                            format!("c/k{i}-{k}"),
                            b"abcdefghij",
                            Arc::clone(&fetches),
                            gate.clone(),
                        ))
                    })
                    .collect();
                for t in tasks {
                    assert_eq!(t.await.unwrap(), b"abcdefghij");
                }
                assert_eq!(fetches.load(Ordering::SeqCst), 16);
                drop(open);
            };
            tokio::time::timeout(Duration::from_secs(10), round)
                .await
                .unwrap_or_else(|_| panic!("max {max}: round {i} hung"));
        }
        assert!(c.size() <= max, "cache holds {}", c.size());
    }
}

#[tokio::test]
async fn delivered_reaches_on_new_mail() {
    let dir = tempfile::tempdir().unwrap();
    let idx = Arc::new(Store::open(dir.path(), "acct1").await.unwrap());
    let mut inbox = IndexMailbox {
        name: "INBOX".into(),
        role: "inbox".into(),
        attrs: "[]".into(),
        ..Default::default()
    };
    let mut sent = IndexMailbox {
        name: "Sent".into(),
        role: "sent".into(),
        attrs: "[]".into(),
        ..Default::default()
    };
    idx.write(async |tx| {
        tx.create_mailbox(&mut inbox).await?;
        tx.create_mailbox(&mut sent).await?;
        tx.set_ready();
        Ok::<(), mailindex::Error>(())
    })
    .await
    .unwrap();
    let (tx_mail, mut got) = tokio::sync::mpsc::unbounded_channel::<Vec<NewMail>>();
    let s = Service::new(Options {
        upstreams: Arc::new(FakeUpstreams::default()),
        uploads: None,
        cache: None,
        on_new_mail: Some(Arc::new(move |user: &str, mails: Vec<NewMail>| {
            if user == "u1" {
                let _ = tx_mail.send(mails);
            }
        })),
    })
    .await
    .unwrap();
    {
        let (s, idx2) = (Arc::clone(&s), Arc::clone(&idx));
        idx.on_delivered(move |ids| s.delivered("u1", "acct1", Arc::clone(&idx2), ids));
    }
    let mk = |subject: &str| IndexEmail {
        subject: subject.into(),
        received_at: Utc::now(),
        size: 10,
        keywords: r#"{"$flagged":true}"#.into(),
        from: r#"[{"name":"Bob","email":"bob@example.test"}]"#.into(),
        ..IndexEmail::default()
    };
    let mut inbox_mail = mk("Hello");
    idx.write(async |tx| {
        tx.create_email(&mut inbox_mail, &[], &inbox.id, 1, 0)
            .await?;
        tx.delivered(&inbox_mail.id);
        let mut own = mk("My own copy");
        tx.create_email(&mut own, &[], &sent.id, 1, 0).await?;
        tx.delivered(&own.id);
        // Created by a gateway write: not delivered.
        tx.create_email(&mut mk("Appended"), &[], &inbox.id, 2, 0)
            .await
    })
    .await
    .unwrap();
    let mails = tokio::time::timeout(Duration::from_secs(5), got.recv())
        .await
        .expect("no new mail reported")
        .unwrap();
    assert_eq!(mails.len(), 1, "mails {mails:?}");
    let m = &mails[0];
    let st = idx.state(TYPE_EMAIL).unwrap();
    assert!(
        m.account_id == "acct1"
            && m.subject == "Hello"
            && m.from[0].email == "bob@example.test"
            && m.state == st
            && m.email["id"] == json!(inbox_mail.id)
            && m.email.contains_key("preview")
            && m.keywords.len() == 1
            && m.mailbox_ids[0] == inbox.id,
        "mail {m:?}"
    );
    s.close().await;
}

#[test]
fn header_injection_rejected() {
    let bad = "x>\r\nBcc: a@b".to_string();
    let se = CreateEmail {
        message_id: vec![bad],
        ..CreateEmail::default()
    }
    .check_header_values()
    .unwrap_err();
    assert_eq!(se.properties[0], "messageId");
    assert!(
        CreateEmail {
            to: vec![EmailAddress {
                name: Some("Eve\r\nBcc: a@b".to_string()),
                email: "e@x".to_string()
            }],
            ..CreateEmail::default()
        }
        .check_header_values()
        .is_err(),
        "address name with CRLF accepted"
    );
    assert!(
        CreateEmail {
            message_id: vec!["ok@example.test".to_string()],
            ..CreateEmail::default()
        }
        .check_header_values()
        .is_ok(),
        "valid message id refused"
    );
    assert!(
        parse_header_prop("header:X\r\nBcc").is_none(),
        "header name with CRLF accepted"
    );
    assert!(
        valid_folded(" one\r\n two") && !valid_folded(" one\r\nBcc: x") && !valid_folded("a\nb")
    );
}

#[tokio::test]
async fn lenient_base64() {
    let src = "aGVs bG8g\r\nd29y!bGQ\r\n"; // stray blank and '!', no padding
    let stream = read_all(transfer_reader(src.as_bytes(), "base64").ok().unwrap()).await;
    let (whole, problem) = decode_transfer(src.as_bytes(), "base64");
    assert_eq!(stream.unwrap(), b"hello world");
    assert_eq!(whole, b"hello world");
    assert!(problem);
}
