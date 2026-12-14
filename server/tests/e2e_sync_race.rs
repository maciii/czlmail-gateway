//! End to end: a sync round racing an external move. No Docker needed (gmailtest as a
//! plain IMAP server).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use czlmail_gateway::pkg::gatewaytest::{self, split_addr};
use czlmail_gateway::pkg::{gmailtest, imaptest};
use czlmail_gateway::service::upstream::SyncRequest;
use serde_json::json;

// Another client moves a message INBOX → Trash after the round's LIST-STATUS but
// before it selects INBOX: Trash still looks unchanged in the snapshot. The move
// must keep the email id (Trash is checked again with a fresh STATUS), not destroy
// it and create a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn external_move_after_list_status() {
    let srv = gmailtest::Server::new(gmailtest::Options {
        account: "plain@imap.test".into(),
        password: "pw".into(),
        ..Default::default()
    })
    .await;
    let (msg, _) = srv.must_add(gmailtest::INBOX, &imaptest::sample("moving"), &[]);
    let (other, _) = srv.must_add(gmailtest::INBOX, &imaptest::sample("staying"), &[]);
    let gw = gatewaytest::start().await;
    let cred = gw.new_user().await;
    gw.allow_private_networks().await;
    let (host, port) = split_addr(srv.addr());
    let acct = gw
        .create_upstream(
            &cred,
            json!({
                "name": "plain", "email": "plain@imap.test",
                "imap": {"host": host, "port": port, "tls": "plain", "username": "plain@imap.test", "password": "pw"},
                "proxy": {"mode": "none"},
            }),
        )
        .await;
    gw.wait_upstream(&cred, &acct, "ok", Duration::from_secs(30))
        .await;
    let h = gw.app.manager.lookup(&acct).0.unwrap();
    let db = h.upstream.index().db().clone();
    // On this fake, All Mail is a folder too: a plain IMAP view sees two copies.
    let before: Vec<(String,)> = sqlx::query_as("SELECT id FROM emails WHERE subject = ?")
        .bind("moving")
        .fetch_all(&db)
        .await
        .unwrap();
    assert!(!before.is_empty(), "not indexed");

    // A flag change makes INBOX worth selecting in the next round.
    srv.set_flags(&other, &[r"\Seen"], &[]);
    let armed = Arc::new(AtomicBool::new(true));
    let (a, s) = (Arc::clone(&armed), srv.clone());
    srv.set_intercept(Some(Arc::new(move |cmd: &str| {
        let up = cmd.to_ascii_uppercase();
        if (up.starts_with("SELECT ") || up.starts_with("EXAMINE "))
            && up.contains("INBOX")
            && a.compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            s.set_labels(&msg, &[gmailtest::LABEL_TRASH], &[]);
        }
        String::new()
    })));
    h.upstream
        .sync(SyncRequest {
            full: true,
            ..Default::default()
        })
        .await
        .1
        .unwrap();
    // The intercept holds a clone of the server; drop it so the server can stop.
    srv.set_intercept(None);
    assert!(
        !armed.load(Ordering::SeqCst),
        "the round never selected INBOX"
    );
    let (trash,): (String,) =
        sqlx::query_as("SELECT id FROM mailboxes WHERE role = 'trash' ORDER BY id LIMIT 1")
            .fetch_one(&db)
            .await
            .unwrap();
    let after: Vec<(String,)> = sqlx::query_as(
        "SELECT e.id FROM emails e JOIN memberships m ON m.email_id = e.id \
         WHERE e.subject = ? AND m.mailbox_id = ?",
    )
    .bind("moving")
    .bind(&trash)
    .fetch_all(&db)
    .await
    .unwrap();
    assert!(
        after.len() == 1 && before.contains(&after[0]),
        "in Trash after the move: {after:?}, want one of the old ids {before:?}"
    );
    drop(h);
    gw.close().await;
}
