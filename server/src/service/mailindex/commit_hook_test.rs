use std::sync::{Arc, Mutex};

use super::{Error, IndexMailbox, States, Store, TYPE_EMAIL, TYPE_MAILBOX};

#[tokio::test]
async fn on_commit_reports_changed_states() {
    let dir = tempfile::tempdir().unwrap();
    let s = Store::open(dir.path(), "acct").await.unwrap();
    let got: Arc<Mutex<Vec<States>>> = Arc::default();
    let sink = got.clone();
    s.on_commit(move |st| sink.lock().unwrap().push(st));
    // Before the first import finished there is no state to report.
    s.write(async |tx| {
        let mut m = IndexMailbox {
            name: "INBOX".into(),
            attrs: "[]".into(),
            ..Default::default()
        };
        tx.create_mailbox(&mut m).await
    })
    .await
    .unwrap();
    assert!(
        got.lock().unwrap().is_empty(),
        "reported before ready: {:?}",
        got.lock().unwrap()
    );
    s.write(async |tx| {
        tx.set_ready();
        Ok::<(), Error>(())
    })
    .await
    .unwrap();
    {
        let g = got.lock().unwrap();
        assert!(g.len() == 1 && g[0].len() == 3, "ready: {g:?}");
    }
    // A commit that changes nothing reports nothing; one that does reports its types.
    s.write(async |_| Ok::<(), Error>(())).await.unwrap();
    let states = s
        .write(async |tx| {
            let mut m = IndexMailbox {
                name: "Work".into(),
                attrs: "[]".into(),
                ..Default::default()
            };
            tx.create_mailbox(&mut m).await
        })
        .await
        .unwrap()
        .unwrap();
    {
        let g = got.lock().unwrap();
        assert!(
            g.len() == 2
                && g[1].get(TYPE_MAILBOX) == states.get(TYPE_MAILBOX)
                && !g[1].contains_key(TYPE_EMAIL),
            "after create: {g:?}, returned {states:?}"
        );
    }
    s.close().await;
}
