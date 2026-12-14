//! Ported from Go service/mailindex/mailindex_test.go.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{Duration, TimeZone, Utc};
use czlmail_gateway::service::mailindex::{
    Error, IndexEmail, IndexMailbox, Keywords, States, Store, TYPE_EMAIL, TYPE_MAILBOX,
    TYPE_THREAD, Tx, flags_to_keywords,
};
use tempfile::TempDir;

async fn open() -> (TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let s = Store::open(dir.path(), "acc1").await.unwrap();
    (dir, s)
}

async fn write(s: &Store, f: impl AsyncFnOnce(&mut Tx) -> Result<(), Error>) -> Option<States> {
    s.write(f).await.unwrap()
}

fn email(msg_id: &str) -> IndexEmail {
    IndexEmail {
        message_id: msg_id.into(),
        size: 100,
        received_at: Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap(),
        keywords: "{}".into(),
        ..Default::default()
    }
}

fn mailbox(name: &str) -> IndexMailbox {
    IndexMailbox {
        name: name.into(),
        ..Default::default()
    }
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

async fn get_email(s: &Store, id: &str) -> IndexEmail {
    let row = sqlx::query("SELECT keywords, seen FROM emails WHERE id = ?")
        .bind(id)
        .fetch_one(s.db())
        .await
        .unwrap();
    use sqlx::Row;
    IndexEmail {
        keywords: row.get(0),
        seen: row.get(1),
        ..Default::default()
    }
}

#[tokio::test]
async fn states_and_changes() {
    let (_d, s) = open().await;
    assert!(matches!(s.state(TYPE_EMAIL), Err(Error::NotReady)));
    let mut inbox = IndexMailbox {
        role: "inbox".into(),
        ..mailbox("INBOX")
    };
    let mut first = email("a@x");
    // The first import is not logged.
    let st = write(&s, async |tx| {
        tx.create_mailbox(&mut inbox).await?;
        tx.create_email(&mut first, &[], &inbox.id, 1, 0).await
    })
    .await;
    assert!(st.is_none(), "states before ready: {st:?}");
    let st = write(&s, async |tx| {
        tx.set_ready();
        Ok(())
    })
    .await
    .unwrap();
    let generation = s.meta().generation;
    let start = st[TYPE_EMAIL].clone();
    assert_eq!(start, format!("{generation}-0"));

    // A reply joins the thread; a parent arriving later joins it too.
    let (mut reply, mut parent) = (email("b@x"), email("p@x"));
    write(&s, async |tx| {
        tx.create_email(&mut reply, &strs(&["a@x"]), &inbox.id, 2, 0)
            .await?;
        let mut orphan_child = email("c@x");
        tx.create_email(&mut orphan_child, &strs(&["p@x"]), &inbox.id, 3, 0)
            .await?;
        tx.create_email(&mut parent, &[], &inbox.id, 4, 0).await?;
        assert_eq!(parent.thread_id, orphan_child.thread_id, "parent thread");
        Ok(())
    })
    .await;
    assert_eq!(reply.thread_id, first.thread_id);

    let ch = s.changes(TYPE_EMAIL, &start, 0).await.unwrap();
    assert!(ch.created.len() == 3 && ch.updated.is_empty(), "{ch:?}");
    let mid = ch.new_state;

    // Seen flag: Email updated and Mailbox counts-only.
    write(&s, async |tx| {
        tx.set_keywords(&inbox.id, 1, &flags_to_keywords(&["\\Seen", "Work"]), 5)
            .await
    })
    .await;
    let ch = s.changes(TYPE_EMAIL, &mid, 0).await.unwrap();
    assert_eq!(ch.updated, vec![first.id.clone()], "updated {ch:?}");
    let mc = s.changes(TYPE_MAILBOX, &start, 0).await.unwrap();
    assert!(
        mc.updated == vec![inbox.id.clone()] && mc.counts_only,
        "mailbox changes {mc:?}"
    );
    let got = get_email(&s, &first.id).await;
    assert!(
        got.keywords == r#"{"$seen":true,"work":true}"# && got.seen,
        "keywords {}",
        got.keywords
    );
    // Stale modseq is ignored.
    write(&s, async |tx| {
        tx.set_keywords(&inbox.id, 1, &Keywords::default(), 4).await
    })
    .await;
    assert!(get_email(&s, &first.id).await.seen, "stale flags applied");

    // Paging.
    let ch = s.changes(TYPE_EMAIL, &start, 2).await.unwrap();
    assert!(ch.has_more_changes && ch.created.len() == 2, "page {ch:?}");
    let ch2 = s.changes(TYPE_EMAIL, &ch.new_state, 0).await.unwrap();
    assert!(
        ch2.created.len() + ch2.updated.len() == 2 && !ch2.has_more_changes,
        "page 2 {ch2:?}"
    );

    assert!(matches!(
        s.changes(TYPE_EMAIL, "1-0", 0).await,
        Err(Error::CannotCalculateChanges)
    ));
    assert!(matches!(
        s.changes(TYPE_EMAIL, "garbage", 0).await,
        Err(Error::CannotCalculateChanges)
    ));
}

// Gmail: flags arrive through the hidden All Mail folder while the email is in
// INBOX by label. Reading it must change INBOX's counts, or clients keep a stale
// unread count (All Mail's own change is filtered out of Mailbox/changes).
#[tokio::test]
async fn seen_through_hidden_folder_counts_labels() {
    let (_d, s) = open().await;
    let mut all = IndexMailbox {
        hidden: true,
        ..mailbox("[Gmail]/All Mail")
    };
    let mut inbox = IndexMailbox {
        role: "inbox".into(),
        virtual_: true,
        ..mailbox("INBOX")
    };
    let mut other = IndexMailbox {
        virtual_: true,
        ..mailbox("Work")
    };
    let (mut a, mut b) = (email("a@x"), email("b@x"));
    write(&s, async |tx| {
        for m in [&mut all, &mut inbox, &mut other] {
            tx.create_mailbox(m).await?;
        }
        tx.create_email(&mut a, &[], &all.id, 1, 0).await?;
        tx.create_email(&mut b, &strs(&["a@x"]), &all.id, 2, 0)
            .await?;
        tx.set_virtual(&a.id, 1, std::slice::from_ref(&inbox.id))
            .await?;
        tx.set_virtual(&b.id, 2, std::slice::from_ref(&other.id))
            .await?;
        tx.set_ready();
        Ok(())
    })
    .await;
    let start = s.state(TYPE_MAILBOX).unwrap();
    write(&s, async |tx| {
        tx.set_keywords(&all.id, 1, &flags_to_keywords(&["\\Seen"]), 5)
            .await
    })
    .await;
    let mc = s.changes(TYPE_MAILBOX, &start, 0).await.unwrap();
    // other: same thread, unreadThreads
    let mut want = vec![all.id.clone(), inbox.id.clone(), other.id.clone()];
    want.sort();
    let mut got = mc.updated.clone();
    got.sort();
    assert!(
        got == want && mc.counts_only,
        "mailbox changes {mc:?}, want {want:?}"
    );
    // A flag that is not $seen / $draft leaves the counts alone.
    let mid = s.state(TYPE_MAILBOX).unwrap();
    write(&s, async |tx| {
        tx.set_keywords(&all.id, 1, &flags_to_keywords(&["\\Seen", "\\Flagged"]), 6)
            .await
    })
    .await;
    assert_eq!(
        s.state(TYPE_MAILBOX).unwrap(),
        mid,
        "flagged changed mailbox state"
    );
}

#[tokio::test]
async fn orphans_and_moves() {
    let (_d, s) = open().await;
    let mut inbox = mailbox("INBOX");
    let mut archive = mailbox("Archive");
    let (mut e1, mut e2) = (email("1@x"), email("2@x"));
    write(&s, async |tx| {
        tx.set_ready();
        tx.create_mailbox(&mut inbox).await?;
        tx.create_mailbox(&mut archive).await?;
        tx.create_email(&mut e1, &[], &inbox.id, 1, 0).await?;
        tx.create_email(&mut e2, &[], &inbox.id, 2, 0).await
    })
    .await;
    let before = s.state(TYPE_EMAIL).unwrap();
    let threads_before = s.state(TYPE_THREAD).unwrap();
    // Both vanish from INBOX; e1 shows up in Archive, e2 is gone.
    write(&s, async |tx| tx.detach(&inbox.id, &[1, 2]).await).await;
    write(&s, async |tx| {
        let orphans = tx.orphans().await?;
        assert_eq!(orphans.len(), 2, "orphans {orphans:?}");
        for o in &orphans {
            if o.id == e1.id {
                return tx.attach(o, &archive.id, 7, 0).await;
            }
        }
        Ok(())
    })
    .await;
    write(&s, async |tx| {
        let n = tx.destroy_orphans().await?;
        assert_eq!(n, 1, "destroyed");
        Ok(())
    })
    .await;
    let ch = s.changes(TYPE_EMAIL, &before, 0).await.unwrap();
    assert!(
        ch.updated == vec![e1.id.clone()] && ch.destroyed == vec![e2.id.clone()],
        "{ch:?}"
    );
    let tc = s.changes(TYPE_THREAD, &threads_before, 0).await.unwrap();
    assert_eq!(tc.destroyed, vec![e2.thread_id.clone()], "threads {tc:?}");

    // UIDVALIDITY reset: re-attach in the same mailbox is invisible.
    let mid = s.state(TYPE_EMAIL).unwrap();
    write(&s, async |tx| tx.detach_all(&archive.id).await).await;
    write(&s, async |tx| {
        let orphans = tx.orphans().await?;
        tx.attach(&orphans[0], &archive.id, 1, 0).await
    })
    .await;
    assert_eq!(s.state(TYPE_EMAIL).unwrap(), mid, "state moved");
}

#[tokio::test]
async fn trim() {
    let (_d, s) = open().await;
    let mut inbox = mailbox("INBOX");
    write(&s, async |tx| {
        tx.set_ready();
        tx.create_mailbox(&mut inbox).await
    })
    .await;
    let start = s.state(TYPE_EMAIL).unwrap();
    for i in 0..5u32 {
        write(&s, async |tx| {
            tx.create_email(&mut email(&format!("{i}@x")), &[], &inbox.id, i + 1, 0)
                .await
        })
        .await;
    }
    let n = s.trim(Duration::days(30), 3).await.unwrap();
    assert!(n > 0, "trim {n}");
    assert!(matches!(
        s.changes(TYPE_EMAIL, &start, 0).await,
        Err(Error::CannotCalculateChanges)
    ));
    let cur = s.state(TYPE_EMAIL).unwrap();
    s.changes(TYPE_EMAIL, &cur, 0).await.expect("current state");
    let mb = s.state(TYPE_MAILBOX).unwrap();
    s.changes(TYPE_MAILBOX, &mb, 0)
        .await
        .expect("current mailbox state after trim");
}

// The sync engine runs writes on spawned tasks.
#[tokio::test]
async fn write_runs_on_spawned_task() {
    let (_d, s) = open().await;
    let s = std::sync::Arc::new(s);
    let s2 = s.clone();
    let st = tokio::spawn(async move {
        s2.write(async |tx| {
            tx.set_ready();
            tx.create_mailbox(&mut mailbox("INBOX")).await
        })
        .await
    })
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(st.len(), 3);
    // Readers see one snapshot across queries while a writer commits.
    let mut r = s.begin_read().await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM mailboxes")
        .fetch_one(&mut *r)
        .await
        .unwrap();
    write(&s, async |tx| tx.create_mailbox(&mut mailbox("Work")).await).await;
    let m: i64 = sqlx::query_scalar("SELECT count(*) FROM mailboxes")
        .fetch_one(&mut *r)
        .await
        .unwrap();
    assert_eq!((n, m), (1, 1));
    drop(r);
    let now: i64 = sqlx::query_scalar("SELECT count(*) FROM mailboxes")
        .fetch_one(s.db())
        .await
        .unwrap();
    assert_eq!(now, 2);
}
