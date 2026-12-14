//! End to end: the watcher after a long quiet spell. Opt-in (GATEWAY_TEST_LONG=1): it
//! waits six minutes. Needs docker-compose.test.yml.

use std::time::{Duration, Instant};

use czlmail_gateway::pkg::gatewaytest;
use czlmail_gateway::pkg::imaptest;

// The watcher still reports changes after a long quiet spell.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn watch_after_quiet_spell() {
    if std::env::var("GATEWAY_TEST_LONG")
        .unwrap_or_default()
        .is_empty()
    {
        eprintln!("GATEWAY_TEST_LONG not set");
        return;
    }
    let Some(srv) = imaptest::dovecot() else {
        return;
    };
    let mbox = srv.new_user();
    let mut box_ = mbox.dial().await;
    let gw = gatewaytest::start().await;
    let cred = gw.new_user().await;
    let acct = gw.add_imap_upstream(&cred, &mbox).await;
    let h = gw.app.manager.lookup(&acct).0.unwrap();
    let db = h.upstream.index().db().clone();
    tokio::time::sleep(Duration::from_secs(6 * 60)).await;
    box_.append_sample("INBOX", "after the quiet", &[]).await;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM emails WHERE subject = ?")
            .bind("after the quiet")
            .fetch_one(&db)
            .await
            .unwrap();
        if n == 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "a new message after six quiet minutes was not seen within 20 s"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop(h);
    gw.close().await;
}
