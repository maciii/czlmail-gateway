#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use super::dovecot_test::config;
use super::{Options, new_with_options};
use crate::service::mailindex::Store;

/// Stopping the watcher while it dials a server that accepts but never greets
/// returns at once, not after the dial's timeouts.
#[tokio::test]
async fn watch_stops_during_dial() {
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let hold = tokio::spawn(async move {
        let mut conns = Vec::new();
        while let Ok((c, _)) = ln.accept().await {
            conns.push(c); // silent: no greeting
        }
    });
    let cfg = config(&addr, "user", "pass", None);
    let dir = tempfile::tempdir().unwrap();
    let idx = std::sync::Arc::new(Store::open(dir.path(), &cfg.account_id).await.unwrap());
    let up = new_with_options(cfg, idx, Options::default());

    let stop = CancellationToken::new();
    let s = stop.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        s.cancel();
    });
    let start = Instant::now();
    let res = tokio::time::timeout(Duration::from_secs(3), up.watch_changes(&stop, &|_| {}))
        .await
        .expect("watcher ignored stop while dialing");
    assert!(res.is_ok(), "{res:?}");
    assert!(start.elapsed() < Duration::from_secs(2));
    hold.abort();
}
