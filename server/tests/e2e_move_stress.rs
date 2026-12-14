//! Port of pkg/gatewaytest/move_stress_test.go: external moves keep the Email id.
//! Needs docker-compose.test.yml.

use std::time::{Duration, Instant};

use czlmail_gateway::pkg::gatewaytest;
use czlmail_gateway::pkg::imaptest;
use czlmail_gateway::service::mailindex::TYPE_EMAIL;
use czlmail_gateway::service::upstream::SyncRequest;
use sqlx::SqlitePool;

/// The id and mailbox role of the live email with subject, waiting up to `wait`
/// for it to appear.
async fn id_of(db: &SqlitePool, subject: &str, wait: Duration) -> (String, String) {
    let deadline = Instant::now() + wait;
    loop {
        let row: Option<(String, String)> = sqlx::query_as(
            "SELECT e.id, b.role FROM emails e JOIN memberships m ON m.email_id = e.id \
             JOIN mailboxes b ON b.id = m.mailbox_id \
             WHERE e.subject = ? AND e.orphaned_from = '' LIMIT 1",
        )
        .bind(subject)
        .fetch_optional(db)
        .await
        .unwrap();
        if row.is_some() || Instant::now() > deadline {
            return row.unwrap_or_default();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// Another client moves INBOX → Trash while flagging and delivering, over and over
// (as mail_dovecot does once): every move must keep the Email id.
// GATEWAY_TEST_MOVE_ROUNDS sets the repetitions (default 20).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn external_move_keeps_id_stress() {
    let rounds = std::env::var("GATEWAY_TEST_MOVE_ROUNDS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(20);
    let Some(srv) = imaptest::dovecot() else {
        return;
    };
    let mbox = srv.new_user();
    let mut box_ = mbox.dial().await;
    let keep = box_.append_sample("INBOX", "flag me", &[]).await;
    let gw = gatewaytest::start().await;
    let cred = gw.new_user().await;
    let acct = gw.add_imap_upstream(&cred, &mbox).await;
    let h = gw.app.manager.lookup(&acct).0.unwrap();
    let db = h.upstream.index().db().clone();
    for i in 0..rounds {
        let subj = format!("move {i}");
        let uid = box_.append_sample("INBOX", &subj, &[]).await;
        let (id, _) = id_of(&db, &subj, Duration::from_secs(20)).await;
        assert!(!id.is_empty(), "round {i}: {subj:?} not indexed");
        if i % 2 == 0 {
            box_.add_flags("INBOX", keep, &[r"\Seen"]).await;
        } else {
            box_.remove_flags("INBOX", keep, &[r"\Seen"]).await;
        }
        box_.move_to("INBOX", uid, "Trash").await;
        box_.append_sample("INBOX", &format!("fresh {i}"), &[])
            .await;
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let (got, role) = id_of(&db, &subj, Duration::ZERO).await;
            if role == "trash" {
                if got != id {
                    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM emails WHERE id = ?")
                        .bind(&id)
                        .fetch_one(&db)
                        .await
                        .unwrap();
                    panic!("round {i}: moved email has id {got}, was {id} (old row left: {n})");
                }
                break;
            }
            assert!(
                Instant::now() < deadline,
                "round {i}: move not seen (now {got} in {role:?})"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    drop(h);
    gw.close().await;
}

// A server's MOVE is a copy and an expunge; another session can see the copy in
// Trash while the message is still in INBOX. That round indexes the copy as a new
// email; when INBOX loses the message in a later round, the original id must take
// the copy's place (and the copy's id go), not be destroyed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn move_seen_as_copy_then_expunge() {
    let Some(srv) = imaptest::dovecot() else {
        return;
    };
    let mbox = srv.new_user();
    let mut box_ = mbox.dial().await;
    let uid = box_.append_sample("INBOX", "split move", &[]).await;
    let gw = gatewaytest::start().await;
    let cred = gw.new_user().await;
    let acct = gw.add_imap_upstream(&cred, &mbox).await;
    let h = gw.app.manager.lookup(&acct).0.unwrap();
    let up = &h.upstream;
    let db = up.index().db().clone();
    let (orig,): (String,) =
        sqlx::query_as("SELECT id FROM emails WHERE subject = ? ORDER BY id LIMIT 1")
            .bind("split move")
            .fetch_one(&db)
            .await
            .unwrap();
    let s0 = up.index().state(TYPE_EMAIL).unwrap();

    box_.copy("INBOX", uid, "Trash").await;
    up.sync(SyncRequest {
        mailboxes: vec!["Trash".into()],
        ..Default::default()
    })
    .await
    .1
    .unwrap();
    let (n,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM emails WHERE subject = ? AND orphaned_from = ''")
            .bind("split move")
            .fetch_one(&db)
            .await
            .unwrap();
    assert!(
        n == 2,
        "after the copy: {n} emails, want 2 (a copy is a new email)"
    );
    box_.expunge("INBOX", uid).await;
    up.sync(SyncRequest {
        mailboxes: vec!["INBOX".into()],
        ..Default::default()
    })
    .await
    .1
    .unwrap();
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT id FROM emails WHERE subject = ? AND orphaned_from = ''")
            .bind("split move")
            .fetch_all(&db)
            .await
            .unwrap();
    assert!(
        rows.len() == 1 && rows[0].0 == orig,
        "after the expunge: {} emails ({rows:?}), want only the original {orig}",
        rows.len()
    );
    let (trash,): (String,) =
        sqlx::query_as("SELECT id FROM mailboxes WHERE role = 'trash' ORDER BY id LIMIT 1")
            .fetch_one(&db)
            .await
            .unwrap();
    let ms: Vec<(String,)> =
        sqlx::query_as("SELECT mailbox_id FROM memberships WHERE email_id = ?")
            .bind(&orig)
            .fetch_all(&db)
            .await
            .unwrap();
    assert!(
        ms.len() == 1 && ms[0].0 == trash,
        "memberships {ms:?}, want Trash"
    );
    let ch = up.index().changes(TYPE_EMAIL, &s0, 100).await.unwrap();
    assert!(
        ch.created.is_empty() && ch.destroyed.is_empty() && ch.updated == [orig.clone()],
        "changes {ch:?}, want only {orig} updated"
    );
    drop(h);
    gw.close().await;
}
