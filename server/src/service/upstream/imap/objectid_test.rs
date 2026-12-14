#![allow(clippy::unwrap_used, clippy::expect_used)]

//! The fake Gmail server with OBJECTID is the only test server offering
//! OBJECTID, and the only CONDSTORE-without-QRESYNC tier. The plain IMAP
//! engine sees Gmail's labels as independent folders here; the Gmail dialect
//! maps them properly (gmail_test.rs).

use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use super::dovecot_test::config;
use super::gmail_test::Index;
use super::{Options, new_with_options};
use crate::pkg::gmailtest;
use crate::pkg::imaptest::sample;
use crate::service::mailindex::TYPE_EMAIL;
use crate::service::upstream::{Hint, SyncRequest, Upstream as _};

#[tokio::test]
async fn test_object_id_and_cond_store() {
    let g = gmailtest::Server::new(gmailtest::Options {
        account: "me@gmail.test".into(),
        password: "app-pass".into(),
        object_id: true,
        ..gmailtest::Options::default()
    })
    .await;
    g.create_label("Work");
    let (m1, _) = g.must_add(gmailtest::INBOX, &sample("one"), &[]);
    let (m2, _) = g.must_add(gmailtest::INBOX, &sample("two"), &[]);

    let cfg = config(g.addr(), "me@gmail.test", "app-pass", None);
    let h = Index::open(&cfg.account_id).await;
    let up = new_with_options(cfg, h.idx.clone(), Options::default());

    let caps = up.probe().await.unwrap();
    assert!(
        caps.object_id && caps.cond_store && !caps.qresync && !caps.xguid,
        "caps {caps:?}"
    );
    let full = SyncRequest {
        full: true,
        ..SyncRequest::default()
    };
    let inbox = SyncRequest {
        mailboxes: vec![gmailtest::INBOX.into()],
        ..SyncRequest::default()
    };
    sync(&up, full).await;
    let id1 = h
        .email_in(gmailtest::INBOX, g.uid(gmailtest::INBOX, &m1))
        .await;
    let e1 = h.email(&id1).await;
    assert!(
        e1.upstream_id.starts_with("oid:") && !e1.upstream_thread_id.is_empty(),
        "object ids {:?} {:?}",
        e1.upstream_id,
        e1.upstream_thread_id
    );
    let work = h.mailbox("Work").await;
    assert!(!work.upstream_id.is_empty(), "no MAILBOXID");

    // CONDSTORE: a flag change arrives through CHANGEDSINCE.
    let st = h.state(TYPE_EMAIL);
    g.set_flags(&m1, &["\\Seen"], &[]);
    sync(&up, inbox.clone()).await;
    assert!(h.email(&id1).await.seen, "seen not synced");
    let ch = h.changes(TYPE_EMAIL, &st).await;
    assert!(ch.updated.contains(&id1), "flag changes {ch:?}");

    // UIDVALIDITY reset with the same messages: EMAILID re-pairs them,
    // clients see nothing but the one message deleted at the same time
    // (whose orphan makes the round sweep the other folders before
    // destroying it).
    let st = h.state(TYPE_EMAIL);
    let id2 = h
        .email_in(gmailtest::INBOX, g.uid(gmailtest::INBOX, &m2))
        .await;
    g.delete(&m2);
    g.reset_uid_validity(gmailtest::INBOX).unwrap();
    sync(&up, inbox.clone()).await;
    let got = h
        .email_in(gmailtest::INBOX, g.uid(gmailtest::INBOX, &m1))
        .await;
    assert_eq!(got, id1, "id after UIDVALIDITY reset");
    // (m2's All Mail copy is destroyed too, and m1's All Mail copy may
    // update: the sweep reads it.)
    let ch = h.changes(TYPE_EMAIL, &st).await;
    assert!(
        ch.destroyed.contains(&id2)
            && ch.created.is_empty()
            && !ch.updated.contains(&id1)
            && !ch.destroyed.contains(&id1),
        "reset changes {ch:?}"
    );

    // Moved to another folder elsewhere: same id by EMAILID.
    let st = h.state(TYPE_EMAIL);
    g.set_labels(&m1, &["Work"], &[gmailtest::LABEL_INBOX]);
    sync(&up, inbox).await;
    let got = h.email_in("Work", g.uid("Work", &m1)).await;
    assert_eq!(got, id1, "moved id");
    // (The All Mail copy may show up as updated too: the sweep also brought
    // its \Seen in.)
    let ch = h.changes(TYPE_EMAIL, &st).await;
    assert!(
        ch.updated.contains(&id1) && ch.created.is_empty() && ch.destroyed.is_empty(),
        "move changes {ch:?}"
    );

    // IDLE push from the fake server.
    let stop = CancellationToken::new();
    let (tx, mut hints) = tokio::sync::mpsc::unbounded_channel::<Hint>();
    let watcher = {
        let up = Arc::clone(&up);
        let stop = stop.clone();
        tokio::spawn(async move {
            let hint = move |h: Hint| {
                let _ = tx.send(h);
            };
            up.watch(&stop, &hint).await
        })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    g.must_add(gmailtest::INBOX, &sample("three"), &[]);
    let hn = tokio::time::timeout(Duration::from_secs(5), hints.recv())
        .await
        .expect("no IDLE push")
        .unwrap();
    assert_eq!(hn.mailbox, gmailtest::INBOX, "hint {hn:?}");
    stop.cancel();
    let _ = watcher.await;
    up.close_all();
}

async fn sync(up: &super::Upstream, req: SyncRequest) {
    let (_, res) = up.sync(req).await;
    res.unwrap();
}
