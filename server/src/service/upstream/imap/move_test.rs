#![allow(clippy::unwrap_used, clippy::expect_used)]

//! External moves against Dovecot, driven by the syncs the watcher would ask
//! for, and the watcher after a quiet spell.

use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use super::dovecot_test::config;
use super::gmail_test::Index;
use super::{Options, Upstream, new_with_options};
use crate::pkg::imaptest;
use crate::service::mailindex::TYPE_EMAIL;
use crate::service::upstream::{Hint, SyncRequest, Upstream as _};

async fn sync(u: &Upstream, req: SyncRequest) {
    let (_, res) = u.sync(req).await;
    res.unwrap();
}

fn hinted(name: &str) -> SyncRequest {
    SyncRequest {
        mailboxes: vec![name.into()],
        ..SyncRequest::default()
    }
}

fn full() -> SyncRequest {
    SyncRequest {
        full: true,
        ..SyncRequest::default()
    }
}

/// (id, role) of the email with `subject` that is not orphaned.
async fn id_of(h: &Index, subject: &str) -> (String, String) {
    sqlx::query_as::<_, (String, String)>(
        "SELECT e.id, b.role FROM emails e JOIN memberships m ON m.email_id = e.id \
         JOIN mailboxes b ON b.id = m.mailbox_id WHERE e.subject = ? AND e.orphaned_from = '' \
         LIMIT 1",
    )
    .bind(subject)
    .fetch_optional(h.idx.db())
    .await
    .unwrap()
    .unwrap_or_default()
}

// Another client moves INBOX → Trash while flagging and delivering, over and
// over: every move must keep the Email id. GATEWAY_TEST_MOVE_ROUNDS sets the
// repetitions (default 20).
#[tokio::test]
async fn test_external_move_keeps_id_stress() {
    let Some(srv) = imaptest::dovecot() else {
        return;
    };
    let rounds = std::env::var("GATEWAY_TEST_MOVE_ROUNDS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(20);
    let user = srv.new_user();
    let mut bx = user.dial().await;
    let keep = bx.append_sample("INBOX", "flag me", &[]).await;
    let cfg = config(&srv.addr, &user.name, &user.password, None);
    let h = Index::open(&cfg.account_id).await;
    let u = new_with_options(cfg, h.idx.clone(), Options::default());
    sync(&u, full()).await;
    for i in 0..rounds {
        let subj = format!("move {i}");
        let uid = bx.append_sample("INBOX", &subj, &[]).await;
        sync(&u, hinted("INBOX")).await;
        let (id, _) = id_of(&h, &subj).await;
        assert!(!id.is_empty(), "round {i}: {subj:?} not indexed");
        if i % 2 == 0 {
            bx.add_flags("INBOX", keep, &["\\Seen"]).await;
        } else {
            bx.remove_flags("INBOX", keep, &["\\Seen"]).await;
        }
        bx.move_to("INBOX", uid, "Trash").await;
        bx.append_sample("INBOX", &format!("fresh {i}"), &[]).await;
        sync(&u, hinted("INBOX")).await;
        let (got, role) = id_of(&h, &subj).await;
        assert_eq!(role, "trash", "round {i}: move not seen");
        assert_eq!(got, id, "round {i}: moved email has another id");
    }
    u.close_all();
}

// A server's MOVE is a copy and an expunge; another session can see the copy
// in Trash while the message is still in INBOX. That round indexes the copy
// as a new email; when INBOX loses the message in a later round, the
// original id must take the copy's place (and the copy's id go), not be
// destroyed.
#[tokio::test]
async fn test_move_seen_as_copy_then_expunge() {
    let Some(srv) = imaptest::dovecot() else {
        return;
    };
    let user = srv.new_user();
    let mut bx = user.dial().await;
    let uid = bx.append_sample("INBOX", "split move", &[]).await;
    let cfg = config(&srv.addr, &user.name, &user.password, None);
    let h = Index::open(&cfg.account_id).await;
    let u = new_with_options(cfg, h.idx.clone(), Options::default());
    sync(&u, full()).await;
    let (orig, _) = id_of(&h, "split move").await;
    let s0 = h.state(TYPE_EMAIL);

    bx.copy("INBOX", uid, "Trash").await;
    sync(&u, hinted("Trash")).await;
    let count = || async {
        sqlx::query_scalar::<_, String>(
            "SELECT id FROM emails WHERE subject = ? AND orphaned_from = ''",
        )
        .bind("split move")
        .fetch_all(h.idx.db())
        .await
        .unwrap()
    };
    assert_eq!(
        count().await.len(),
        2,
        "after the copy (a copy is a new email)"
    );
    bx.expunge("INBOX", uid).await;
    sync(&u, hinted("INBOX")).await;
    assert_eq!(
        count().await,
        std::slice::from_ref(&orig),
        "after the expunge"
    );
    let places: Vec<String> = sqlx::query_scalar(
        "SELECT b.role FROM memberships m JOIN mailboxes b ON b.id = m.mailbox_id \
         WHERE m.email_id = ?",
    )
    .bind(&orig)
    .fetch_all(h.idx.db())
    .await
    .unwrap();
    assert_eq!(places, ["trash"], "memberships");
    let ch = h.changes(TYPE_EMAIL, &s0).await;
    assert!(
        ch.created.is_empty() && ch.destroyed.is_empty() && ch.updated == [orig.clone()],
        "changes {ch:?}, want only {orig} updated"
    );
    u.close_all();
}

// The watcher still reports changes after a long quiet spell. Opt-in
// (GATEWAY_TEST_LONG=1): it waits six minutes.
#[tokio::test]
async fn test_watch_after_quiet_spell() {
    if std::env::var("GATEWAY_TEST_LONG")
        .unwrap_or_default()
        .is_empty()
    {
        return;
    }
    let Some(srv) = imaptest::dovecot() else {
        return;
    };
    let user = srv.new_user();
    let mut bx = user.dial().await;
    let cfg = config(&srv.addr, &user.name, &user.password, None);
    let h = Index::open(&cfg.account_id).await;
    let u = new_with_options(cfg, h.idx.clone(), Options::default());
    sync(&u, full()).await;
    let stop = CancellationToken::new();
    let (tx, mut hints) = tokio::sync::mpsc::unbounded_channel::<Hint>();
    let watcher = {
        let u = Arc::clone(&u);
        let stop = stop.clone();
        tokio::spawn(async move {
            let hint = move |h: Hint| {
                let _ = tx.send(h);
            };
            u.watch(&stop, &hint).await
        })
    };
    tokio::time::sleep(Duration::from_secs(6 * 60)).await;
    while hints.try_recv().is_ok() {}
    bx.append_sample("INBOX", "after the quiet", &[]).await;
    tokio::time::timeout(Duration::from_secs(20), hints.recv())
        .await
        .expect("a new message after six quiet minutes was not reported within 20 s")
        .unwrap();
    stop.cancel();
    let _ = watcher.await;
    u.close_all();
}
