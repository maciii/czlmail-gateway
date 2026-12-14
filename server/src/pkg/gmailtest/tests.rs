use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::pkg::imapc::{self, FetchOptions, Response, STORE_ADD, SelectOptions, TlsMode, UidSet};
use crate::pkg::imaptest::{self, Raw, sample, sample_from};
use crate::pkg::{netx, oauthtest};

const APP_PASSWORD: &str = "app-password";

async fn new_server(mut opts: Options) -> (Server, Raw) {
    if opts.password.is_empty() {
        opts.password = APP_PASSWORD.to_owned();
    }
    let s = Server::new(opts).await;
    let mut raw = imaptest::dial_raw(s.addr()).await;
    raw.must_ok(&format!("LOGIN {} {APP_PASSWORD}", s.account()))
        .await;
    (s, raw)
}

/// The number after `key ` in line.
fn number_after(line: &str, key: &str) -> Option<u64> {
    let rest = &line[line.find(key)? + key.len()..];
    let digits: String = rest
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// Trap 1: a UID only means something in its own folder.
#[tokio::test]
async fn trap_uids_are_per_folder() {
    let (s, mut c) = new_server(Options::default()).await;
    let (inbox_msg, inbox_uid) = s.must_add(INBOX, &sample("in the inbox"), &[]);
    if inbox_uid != 1 || s.uid(ALL_MAIL, &inbox_msg) != 1 {
        panic!(
            "fixture: INBOX uid {inbox_uid}, All Mail uid {}",
            s.uid(ALL_MAIL, &inbox_msg)
        );
    }

    let draft = sample("my draft");
    let rep = c
        .cmd_literal(r#"APPEND "[Gmail]/Drafts" (\Draft \Seen)"#, &draft, "")
        .await;
    assert!(rep.ok(), "APPEND: {}", rep.status);
    let draft_uid = rep
        .status
        .split("APPENDUID ")
        .nth(1)
        .and_then(|r| r.split([' ', ']']).nth(1))
        .and_then(|u| u.parse::<u32>().ok())
        .unwrap_or_else(|| panic!("APPEND: {}", rep.status));
    assert_eq!(
        draft_uid, 1,
        "APPENDUID uid (Drafts numbers its own messages)"
    );
    // The trap: UID 1 in All Mail is the INBOX message, not the draft.
    assert_eq!(
        s.at(ALL_MAIL, 1),
        Some(inbox_msg),
        "All Mail UID 1 should be the inbox message"
    );

    // The right way: X-GM-MSGID from the folder APPEND went to, then search All Mail.
    c.must_ok(r#"SELECT "[Gmail]/Drafts""#).await;
    let rep = c
        .must_ok(&format!("UID FETCH {draft_uid} (X-GM-MSGID)"))
        .await;
    let gm_id = number_after(rep.find("X-GM-MSGID"), "X-GM-MSGID").unwrap();
    c.must_ok(r#"SELECT "[Gmail]/All Mail""#).await;
    let rep = c.must_ok(&format!("UID SEARCH X-GM-MSGID {gm_id}")).await;
    assert_eq!(rep.find("SEARCH"), "SEARCH 2", "All Mail search");
}

/// Trap 2: labels with spaces must be quoted.
#[tokio::test]
async fn trap_labels_with_spaces() {
    let (s, mut c) = new_server(Options::default()).await;
    let (msg, uid) = s.must_add(INBOX, &sample("labels"), &[]);
    c.must_ok("SELECT INBOX").await;

    c.must_ok(&format!(
        r#"UID STORE {uid} +X-GM-LABELS.SILENT ("Work Projects")"#
    ))
    .await;
    let got = s.labels_of(&msg);
    assert!(
        got.iter().any(|l| l == "Work Projects"),
        "quoted label: {got:?}"
    );
    let rep = c.must_ok(&format!("UID FETCH {uid} (X-GM-LABELS)")).await;
    let line = rep.find("X-GM-LABELS");
    assert!(
        line.contains(r#""Work Projects""#) && line.contains(r#""\\Inbox""#),
        "FETCH X-GM-LABELS: {line}"
    );
    let rep = c.must_ok(r#"LIST "" "*""#).await;
    assert!(
        !rep.find(r#""Work Projects""#).is_empty(),
        "label folder not listed"
    );

    c.must_ok(&format!("UID STORE {uid} +X-GM-LABELS.SILENT (Side Job)"))
        .await;
    let got = s.labels_of(&msg);
    assert!(
        got.iter().any(|l| l == "Side")
            && got.iter().any(|l| l == "Job")
            && !got.iter().any(|l| l == "Side Job"),
        "unquoted label should split into two: {got:?}"
    );
}

/// Trap 3: the \Draft flag and the \Drafts folder are the same thing.
#[tokio::test]
async fn trap_draft_flag_is_drafts_folder() {
    let (s, mut c) = new_server(Options::default()).await;
    let (msg, uid) = s.must_add(INBOX, &sample("becomes a draft"), &[]);
    c.must_ok("SELECT INBOX").await;

    c.must_ok(&format!(r"UID STORE {uid} +FLAGS.SILENT (\Draft)"))
        .await;
    assert_ne!(
        s.uid(DRAFTS, &msg),
        0,
        r"\Draft flag did not put the message in [Gmail]/Drafts"
    );
    assert!(
        s.labels_of(&msg).iter().any(|l| l == LABEL_DRAFT),
        r"X-GM-LABELS {:?} lacks \Draft",
        s.labels_of(&msg)
    );
    let rep = c.must_ok(r#"LIST "" "*""#).await;
    let l = rep.find("[Gmail]/Drafts");
    assert!(l.contains(r"\Drafts"), "Drafts LIST line {l:?}");

    // Removing the label removes the flag.
    c.must_ok(&format!(
        r#"UID STORE {uid} -X-GM-LABELS.SILENT ("\\Draft")"#
    ))
    .await;
    assert!(
        !s.flags_of(&msg).iter().any(|f| f == r"\Draft") && s.uid(DRAFTS, &msg) == 0,
        r"after -X-GM-LABELS \Draft: flags {:?}, Drafts uid {}",
        s.flags_of(&msg),
        s.uid(DRAFTS, &msg)
    );
}

#[tokio::test]
async fn xoauth2() {
    let provider = Arc::new(oauthtest::Server::start().await);
    let s = Server::new(Options {
        account: "me@gmail.test".to_owned(),
        tokens: Some(provider.clone()),
        ..Options::default()
    })
    .await;
    let good = provider.issue_access_token("me@gmail.test");
    let sasl =
        |tok: &str| STANDARD.encode(format!("user=me@gmail.test\x01auth=Bearer {tok}\x01\x01"));

    let mut c = imaptest::dial_raw(s.addr()).await;
    assert!(c.greeting.contains("OK"), "greeting {:?}", c.greeting);
    let rep = c
        .cmd(&format!("AUTHENTICATE XOAUTH2 {}", sasl(&good)))
        .await;
    assert!(rep.ok(), "valid token: {}", rep.status);

    let mut bad = imaptest::dial_raw(s.addr()).await;
    bad.send(&format!("a1 AUTHENTICATE XOAUTH2 {}", sasl("expired")))
        .await;
    let line = bad.read_response().await.unwrap();
    assert!(
        line.starts_with("+ "),
        "expected error challenge, got {line:?}"
    );
    let detail = STANDARD.decode(line.trim_start_matches("+ ")).unwrap();
    assert!(
        String::from_utf8_lossy(&detail).contains(r#""status":"400""#),
        "challenge {}",
        String::from_utf8_lossy(&detail)
    );
    bad.send("").await;
    let line = bad.read_response().await.unwrap();
    assert!(
        line.starts_with("a1 NO [AUTHENTICATIONFAILED]"),
        "final reply {line:?}"
    );
}

async fn dial_imapc(s: &Server, opts: imapc::Options) -> imapc::Client {
    let dialer = netx::Dialer::new(netx::Options {
        allow_private: true,
        ..netx::Options::default()
    });
    imapc::dial(
        &dialer,
        s.addr(),
        imapc::Options {
            tls: TlsMode::None,
            timeout: Duration::from_secs(10),
            ..opts
        },
    )
    .await
    .unwrap()
}

/// The fake works with a stock IMAP client, CONDSTORE and IDLE included.
#[tokio::test]
async fn imapclient_compatibility() {
    let s = Server::new(Options {
        password: APP_PASSWORD.to_owned(),
        ..Options::default()
    })
    .await;
    let mut c = dial_imapc(&s, imapc::Options::default()).await;
    c.login(s.account(), APP_PASSWORD).await.unwrap();
    for cap in [
        "X-GM-EXT-1",
        "CONDSTORE",
        "IDLE",
        "UIDPLUS",
        "MOVE",
        "SPECIAL-USE",
    ] {
        assert!(c.has(cap), "missing capability {cap}");
    }

    let boxes = c.list(false).await.unwrap();
    let special = |attr: &str| {
        boxes
            .iter()
            .find(|b| b.has_attr(attr))
            .map(|b| b.name.clone())
            .unwrap_or_default()
    };
    assert_eq!(special(r"\All"), ALL_MAIL);
    assert_eq!(special(r"\Drafts"), DRAFTS);
    assert_eq!(special(r"\Noselect"), "[Gmail]");

    let sel = c
        .select(
            INBOX,
            SelectOptions {
                cond_store: true,
                ..SelectOptions::default()
            },
        )
        .await
        .unwrap();
    let start = sel.highest_mod_seq;

    let raw = sample("via imapclient");
    let added = c
        .append(INBOX, &[] as &[&str], None, &raw)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(added.uid, 1, "append: {added:?}");

    let one = UidSet::from(vec![added.uid]);
    c.store(&one, STORE_ADD, &[r"\Flagged"], None)
        .await
        .unwrap();
    let mut changed = Vec::new();
    c.fetch(
        &added.uid.to_string(),
        &["FLAGS", "MODSEQ"],
        FetchOptions {
            uid: true,
            changed_since: start,
            ..FetchOptions::default()
        },
        Some(&mut |m| changed.push(m)),
        None,
    )
    .await
    .unwrap();
    assert!(
        changed.len() == 1 && changed[0].flags.iter().any(|f| f == r"\Flagged"),
        "CHANGEDSINCE fetch: {changed:?}"
    );
    let inbox_msg = s.at(INBOX, added.uid).unwrap();
    assert_ne!(
        s.uid(STARRED, &inbox_msg),
        0,
        r"\Flagged message not in [Gmail]/Starred"
    );

    let mut body = Vec::new();
    c.fetch(
        &added.uid.to_string(),
        &["ENVELOPE", "BODY.PEEK[]"],
        FetchOptions {
            uid: true,
            ..FetchOptions::default()
        },
        Some(&mut |m| body.push(m)),
        None,
    )
    .await
    .unwrap();
    assert_eq!(body.len(), 1, "envelope fetch: {body:?}");
    assert_eq!(
        body[0].envelope.as_ref().map(|e| e.subject.as_str()),
        Some("via imapclient")
    );
    assert_eq!(body[0].sections.get(""), Some(&raw), "BODY[]");

    let moved = c.move_uids(&one, TRASH).await.unwrap().unwrap();
    assert_eq!(
        moved.uid_validity,
        s.uid_validity(TRASH),
        "COPYUID validity"
    );

    // IDLE sees a message the "web UI" adds.
    let exists = Arc::new(Mutex::new(Vec::<u32>::new()));
    let seen = exists.clone();
    let mut c2 = dial_imapc(
        &s,
        imapc::Options {
            unsolicited: Some(Arc::new(move |r: &Response| {
                if r.typ == "EXISTS" {
                    seen.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(r.num);
                }
            })),
            ..imapc::Options::default()
        },
    )
    .await;
    c2.login(s.account(), APP_PASSWORD).await.unwrap();
    c2.select(INBOX, SelectOptions::default()).await.unwrap();
    exists.lock().unwrap().clear();
    let stop = CancellationToken::new();
    let mut wake = |r: &Response| r.typ == "EXISTS";
    let (res, ()) = tokio::join!(
        c2.idle(&stop, Duration::from_secs(5), Some(&mut wake)),
        async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            s.must_add(INBOX, &sample("pushed"), &[]);
        }
    );
    res.unwrap();
    assert_eq!(*exists.lock().unwrap(), vec![1], "EXISTS during IDLE");
}

#[tokio::test]
async fn search_and_threads() {
    let (s, mut c) = new_server(Options::default()).await;
    let first = sample_from("alice@example.test", s.account(), "Quarterly report");
    let (m1, _) = s.must_add(INBOX, &first, &[]);
    let text = String::from_utf8_lossy(&first).into_owned();
    let msg_id = text
        .split("Message-ID: ")
        .nth(1)
        .and_then(|r| r.split("\r\n").next())
        .unwrap()
        .to_owned();
    let reply = format!(
        "From: {}\r\nTo: alice@example.test\r\nSubject: Re: Quarterly report\r\nIn-Reply-To: {msg_id}\r\nReferences: {msg_id}\r\n\r\nThanks\r\n",
        s.account()
    );
    let (m2, _) = s.must_add(SENT_MAIL, reply.as_bytes(), &[]);
    assert_eq!(m1.gm_thr_id, m2.gm_thr_id, "reply not threaded");
    s.must_add(
        INBOX,
        &sample_from("bob@example.test", s.account(), "Lunch?"),
        &[],
    );
    s.set_labels(&m1, &["Work Projects"], &[]);

    c.must_ok(r#"SELECT "[Gmail]/All Mail""#).await;
    let cases = [
        (r#"UID SEARCH X-GM-RAW "from:alice""#.to_owned(), "SEARCH 1"),
        (
            r#"UID SEARCH X-GM-RAW "label:work-projects""#.to_owned(),
            "SEARCH 1",
        ),
        (r#"UID SEARCH X-GM-RAW "in:sent""#.to_owned(), "SEARCH 2"),
        (
            r#"UID SEARCH X-GM-RAW "lunch -from:alice""#.to_owned(),
            "SEARCH 3",
        ),
        (
            format!("UID SEARCH X-GM-THRID {}", m1.gm_thr_id),
            "SEARCH 1 2",
        ),
        (
            r#"UID SEARCH X-GM-LABELS "\\Inbox""#.to_owned(),
            "SEARCH 1 3",
        ),
        (
            "UID SEARCH OR SUBJECT lunch FROM alice".to_owned(),
            "SEARCH 1 3",
        ),
        (
            r#"UID SEARCH UNSEEN NOT X-GM-RAW "subject:quarterly""#.to_owned(),
            "SEARCH 3",
        ),
    ];
    for (cmd, want) in cases {
        let rep = c.must_ok(&cmd).await;
        assert_eq!(rep.find("SEARCH"), want, "{cmd}");
    }
}

#[tokio::test]
async fn uid_validity_and_label_folders() {
    let (s, mut c) = new_server(Options::default()).await;
    c.must_ok(r#"CREATE "Old Label""#).await;
    let before = s.uid_validity("Old Label");
    c.must_ok(r#"DELETE "Old Label""#).await;
    c.must_ok(r#"CREATE "Old Label""#).await;
    assert_ne!(
        s.uid_validity("Old Label"),
        before,
        "recreated label kept UIDVALIDITY"
    );
    s.reset_uid_validity(INBOX).unwrap();
    assert!(
        !c.cmd(r#"DELETE "[Gmail]/All Mail""#).await.ok(),
        "system folder deleted"
    );
    assert!(
        !c.cmd("SELECT [Gmail]").await.ok(),
        r"selected \Noselect [Gmail]"
    );
}

#[tokio::test]
async fn expunge_semantics() {
    let (s, mut c) = new_server(Options::default()).await;
    let (m, uid) = s.must_add(INBOX, &sample("archive me"), &[]);
    c.must_ok("SELECT INBOX").await;
    c.must_ok(&format!(r"UID STORE {uid} +FLAGS.SILENT (\Deleted)"))
        .await;
    c.must_ok("EXPUNGE").await;
    assert!(
        s.uid(INBOX, &m) == 0 && s.uid(ALL_MAIL, &m) != 0,
        "expunge from INBOX should archive: inbox {}, all mail {}",
        s.uid(INBOX, &m),
        s.uid(ALL_MAIL, &m)
    );
    c.must_ok(r#"SELECT "[Gmail]/All Mail""#).await;
    c.must_ok(&format!(
        r"UID STORE {} +FLAGS.SILENT (\Deleted)",
        s.uid(ALL_MAIL, &m)
    ))
    .await;
    c.must_ok("EXPUNGE").await;
    assert_ne!(
        s.uid(TRASH, &m),
        0,
        "expunge from All Mail should move to Trash"
    );
    c.must_ok(r#"SELECT "[Gmail]/Trash""#).await;
    c.must_ok(&format!(
        r"UID STORE {} +FLAGS.SILENT (\Deleted)",
        s.uid(TRASH, &m)
    ))
    .await;
    c.must_ok(&format!("UID EXPUNGE {}", s.uid(TRASH, &m)))
        .await;
    assert!(
        s.by_gm_msg_id(m.gm_msg_id).is_none(),
        "expunge from Trash should delete"
    );
}

#[tokio::test]
async fn object_id_and_intercept() {
    let (s, mut c) = new_server(Options {
        object_id: true,
        ..Options::default()
    })
    .await;
    let (m, uid) = s.must_add(INBOX, &sample("ids"), &[]);
    let rep = c.must_ok("CAPABILITY").await;
    assert!(
        rep.find("CAPABILITY").contains("OBJECTID"),
        "OBJECTID not advertised"
    );
    let rep = c.must_ok("SELECT INBOX").await;
    assert!(
        !rep.find("MAILBOXID").is_empty(),
        "SELECT without MAILBOXID"
    );
    let want = format!("EMAILID (M{:x}) THREADID (T{:x})", m.gm_msg_id, m.gm_thr_id);
    let rep = c
        .must_ok(&format!("UID FETCH {uid} (EMAILID THREADID)"))
        .await;
    let l = rep.find("EMAILID");
    assert!(l.contains(&want), "FETCH {l:?}, want {want:?}");

    s.set_intercept(Some(Arc::new(|cmd: &str| {
        if cmd.starts_with("UID FETCH") {
            "NO [UNAVAILABLE] Temporary System Error".to_owned()
        } else {
            String::new()
        }
    })));
    let rep = c.cmd("UID FETCH 1 (FLAGS)").await;
    assert_eq!(
        rep.status, "NO [UNAVAILABLE] Temporary System Error",
        "intercepted reply"
    );
}
