use std::time::{Duration, Instant};

use super::*;

const FULL: [&str; 9] = [
    "IMAP4rev1",
    "CONDSTORE",
    "QRESYNC",
    "NOTIFY",
    "IDLE",
    "MOVE",
    "UIDPLUS",
    "SPECIAL-USE",
    "LIST-STATUS",
];

async fn capabilities(u: &User) -> Vec<String> {
    let mut raw = dial_raw(&u.server.addr).await;
    raw.must_ok(&format!("LOGIN {} {}", u.name, u.password))
        .await;
    let rep = raw.must_ok("CAPABILITY").await;
    let line = rep.find("CAPABILITY ");
    line.trim_start_matches("CAPABILITY ")
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

#[tokio::test]
async fn dovecot_capability_tiers() {
    let (Some(full), Some(basic)) = (dovecot(), dovecot_basic()) else {
        return;
    };
    let caps = capabilities(&full.new_user()).await;
    assert!(
        FULL.iter().all(|w| caps.iter().any(|c| c == w)),
        "full tier capabilities {caps:?}, want all of {FULL:?}"
    );
    let caps = capabilities(&basic.new_user()).await;
    for w in [
        "IMAP4rev1",
        "IDLE",
        "MOVE",
        "UIDPLUS",
        "SPECIAL-USE",
        "LIST-STATUS",
    ] {
        assert!(
            caps.iter().any(|c| c == w),
            "basic tier capabilities {caps:?} miss {w}"
        );
    }
    for c in ["CONDSTORE", "QRESYNC", "NOTIFY"] {
        assert!(!caps.iter().any(|x| x == c), "basic tier advertises {c}");
    }
}

#[tokio::test]
async fn dovecot_mailbox_helpers() {
    let Some(server) = dovecot() else {
        return;
    };
    let mut m = server.new_user().dial().await;

    assert_eq!(m.status("INBOX").await.messages, 0);

    let uid = m.append_sample("INBOX", "hello", &[]).await;
    m.add_flags("INBOX", uid, &[r"\Seen", r"\Flagged"]).await;
    m.remove_flags("INBOX", uid, &[r"\Flagged"]).await;
    let flags = m.flags("INBOX", uid).await;
    assert!(
        flags.iter().any(|f| f == r"\Seen") && !flags.iter().any(|f| f == r"\Flagged"),
        "flags after store: {flags:?}"
    );

    let moved = m.move_to("INBOX", uid, "Archive").await;
    assert_eq!(m.uids("Archive").await, vec![moved]);
    assert_eq!(m.uids("INBOX").await, Vec::<u32>::new());

    m.create("Projects/2026").await;
    m.append_sample("Projects/2026", "in a folder", &[]).await;
    let (before, after) = m.recreate("Projects/2026").await;
    eprintln!("UIDVALIDITY {before} -> {after}");
    assert_eq!(m.uids("Projects/2026").await, Vec::<u32>::new());

    let keep = m.append_sample("INBOX", "keep", &[]).await;
    let gone = m.append_sample("INBOX", "gone", &[]).await;
    m.expunge("INBOX", gone).await;
    assert_eq!(m.uids("INBOX").await, vec![keep]);
    m.logout().await;
}

#[tokio::test]
async fn dovecot_idle_push() {
    let Some(server) = dovecot() else {
        return;
    };
    let u = server.new_user();
    let mut m = u.dial().await;

    let mut watcher = dial_raw(&u.server.addr).await;
    watcher
        .must_ok(&format!("LOGIN {} {}", u.name, u.password))
        .await;
    watcher.must_ok("SELECT INBOX").await;
    watcher.send("idle IDLE").await;
    let line = watcher.read_response().await;
    assert!(
        line.as_ref().is_ok_and(|l| l.starts_with('+')),
        "IDLE continuation: {line:?}"
    );

    m.append_sample("INBOX", "pushed", &[]).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match watcher.read_response_within(left).await {
            Ok(line) if line == "* 1 EXISTS" => break,
            Ok(_) => {}
            Err(e) => panic!("no EXISTS during IDLE: {e}"),
        }
    }
    watcher.send("DONE").await;
}
