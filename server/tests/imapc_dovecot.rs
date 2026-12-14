//! imapc against the Dovecot servers of docker-compose.test.yml. Skipped unless
//! GATEWAY_TEST_IMAP_ADDR (and GATEWAY_TEST_IMAP_BASIC_ADDR) are set.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use czlmail_gateway::pkg::imapc::{
    self, Arg, Client, FetchOptions, Message, QResync, Response, STORE_ADD, SelectOptions, TlsMode,
    UidSet,
};
use czlmail_gateway::pkg::imaptest::{self, User};
use czlmail_gateway::pkg::netx;
use tokio_util::sync::CancellationToken;

type TestResult = Result<(), Box<dyn std::error::Error>>;

async fn connect(u: &User, opts: imapc::Options) -> Result<Client, imapc::Error> {
    let dialer = netx::new(netx::Options {
        allow_private: true,
        ..netx::Options::default()
    });
    let mut c = imapc::dial(
        &dialer,
        &u.server.addr,
        imapc::Options {
            tls: TlsMode::None,
            timeout: Duration::from_secs(10),
            ..opts
        },
    )
    .await?;
    c.login(&u.name, &u.password).await?;
    Ok(c)
}

#[tokio::test]
async fn login_failure_is_authenticationfailed() -> TestResult {
    let Some(server) = imaptest::dovecot() else {
        return Ok(());
    };
    let u = server.user(imaptest::ALICE, "wrong");
    let err = connect(&u, imapc::Options::default())
        .await
        .err()
        .ok_or("login passed")?;
    let se = err.status().ok_or("not a status error")?;
    assert_eq!(
        (se.status.as_str(), se.code.as_str()),
        ("NO", "AUTHENTICATIONFAILED")
    );
    let mut c = connect(
        &server.user(imaptest::ALICE, imaptest::ALICE_PASSWORD),
        imapc::Options::default(),
    )
    .await?;
    c.logout().await;
    Ok(())
}

#[tokio::test]
async fn qresync_round_trip() -> TestResult {
    let Some(server) = imaptest::dovecot() else {
        return Ok(());
    };
    let u = server.new_user();
    let mut c = connect(&u, imapc::Options::default()).await?;
    for cap in [
        "QRESYNC",
        "CONDSTORE",
        "NOTIFY",
        "LIST-STATUS",
        "SPECIAL-USE",
    ] {
        assert!(c.has(cap), "missing {cap}");
    }
    c.enable(&["QRESYNC"]).await?;
    assert!(c.enabled("QRESYNC"));

    let raw = imaptest::sample("Grüße über IMAP");
    let a = c
        .append("INBOX", &[r"\Seen"], None, &raw)
        .await?
        .ok_or("no APPENDUID")?;
    let b = c
        .append("INBOX", &["$Label1"], None, &imaptest::sample("second"))
        .await?
        .ok_or("no APPENDUID")?;
    let mb = c.select("INBOX", SelectOptions::default()).await?;
    assert_eq!((mb.exists, mb.uid_validity), (2, a.uid_validity));
    assert!(mb.highest_mod_seq > 0);

    // Message data, bodystructure, X-GUID and a streamed body.
    let mut msgs = Vec::new();
    c.fetch(
        "1:*",
        &[
            "UID",
            "FLAGS",
            "INTERNALDATE",
            "RFC822.SIZE",
            "ENVELOPE",
            "BODYSTRUCTURE",
            "MODSEQ",
            "X-GUID",
            "BODY.PEEK[HEADER.FIELDS (SUBJECT)]",
        ],
        FetchOptions {
            uid: true,
            ..FetchOptions::default()
        },
        Some(&mut |m: Message| msgs.push(m)),
        None,
    )
    .await?;
    let [first, second] = msgs.as_slice() else {
        return Err(format!("{msgs:?}").into());
    };
    assert_eq!((first.uid, second.uid), (a.uid, b.uid));
    assert!(first.flags.iter().any(|f| f == r"\Seen"));
    assert_eq!(first.size, raw.len() as u64);
    assert!(first.internal_date.is_some() && first.mod_seq > 0);
    assert!(!first.x_guid.is_empty() && first.x_guid != second.x_guid);
    let env = first.envelope.as_ref().ok_or("no envelope")?;
    assert_eq!(
        env.from.first().map(|a| a.email()).as_deref(),
        Some("sender@example.test")
    );
    let body = first.body.as_ref().ok_or("no body")?;
    assert_eq!(
        (body.media_type().as_str(), body.path.as_str()),
        ("text/plain", "1")
    );
    let subject = first
        .sections
        .get("HEADER.FIELDS (SUBJECT)")
        .ok_or("no header section")?;
    assert!(String::from_utf8_lossy(subject).starts_with("Subject: "));
    let mut whole = Vec::new();
    assert!(c.fetch_body(a.uid, "", &mut whole).await?);
    assert_eq!(whole, raw);
    let mut text = Vec::new();
    assert!(c.fetch_body(a.uid, "TEXT", &mut text).await?);
    assert!(String::from_utf8_lossy(&text).starts_with("Body of "));
    assert!(!c.fetch_body(999, "", &mut Vec::new()).await?);

    // CONDSTORE: STORE reports the new MODSEQ; CHANGEDSINCE sees it.
    let since = mb.highest_mod_seq;
    let mut changed = Vec::new();
    c.store(
        &UidSet(vec![b.uid]),
        STORE_ADD,
        &[r"\Flagged"],
        Some(&mut |m: Message| changed.push((m.uid, m.mod_seq))),
    )
    .await?;
    assert!(
        matches!(changed.as_slice(), [(uid, ms)] if *uid == b.uid && *ms > since),
        "{changed:?}"
    );

    // Expunge one, then a QRESYNC SELECT from the old state reports it as VANISHED.
    c.store(&UidSet(vec![a.uid]), STORE_ADD, &[r"\Deleted"], None)
        .await?;
    c.uid_expunge(&UidSet(vec![a.uid])).await?;
    c.unselect().await?;
    let mb2 = c
        .select(
            "INBOX",
            SelectOptions {
                qresync: Some(QResync {
                    uid_validity: mb.uid_validity,
                    mod_seq: since,
                }),
                ..SelectOptions::default()
            },
        )
        .await?;
    assert_eq!(mb2.vanished.0, vec![a.uid]);
    assert_eq!(
        mb2.changed.iter().map(|m| m.uid).collect::<Vec<_>>(),
        vec![b.uid]
    );
    let mut vanished = Vec::new();
    c.fetch(
        "1:*",
        &["UID", "FLAGS"],
        FetchOptions {
            uid: true,
            changed_since: since,
            vanished: true,
        },
        None,
        Some(&mut |set: UidSet| vanished.extend(set.0)),
    )
    .await?;
    assert_eq!(vanished, vec![a.uid]);

    let found = c
        .search_uids(&[Arg::atom("SUBJECT"), Arg::from("second")])
        .await?;
    assert_eq!(found.0, vec![b.uid]);
    c.logout().await;
    Ok(())
}

#[tokio::test]
async fn mailboxes_list_status_move() -> TestResult {
    let Some(server) = imaptest::dovecot() else {
        return Ok(());
    };
    let u = server.new_user();
    let mut c = connect(&u, imapc::Options::default()).await?;
    c.create("Entwürfe/已发送").await?;
    c.subscribe("Entwürfe/已发送").await?;
    let uid = c
        .append(
            "Entwürfe/已发送",
            &[] as &[&str],
            None,
            &imaptest::sample("x"),
        )
        .await?
        .ok_or("no APPENDUID")?
        .uid;

    let list = c.list(true).await?;
    let entry = list
        .iter()
        .find(|e| e.name == "Entwürfe/已发送")
        .ok_or("folder not listed")?;
    assert_eq!(entry.delimiter, "/");
    assert_eq!(entry.status.as_ref().map(|s| s.messages), Some(1));
    let sent = list.iter().find(|e| e.name == "Sent").ok_or("no Sent")?;
    assert!(sent.has_attr(r"\Sent"));

    let st = c.status("Entwürfe/已发送").await?;
    assert!(st.has_mod_seq && st.messages == 1 && st.uid_next == uid + 1);

    c.select("Entwürfe/已发送", SelectOptions::default())
        .await?;
    let cu = c
        .move_uids(&UidSet(vec![uid]), "Archive")
        .await?
        .ok_or("no COPYUID")?;
    assert_eq!(cu.source.0, vec![uid]);
    assert_eq!(c.selected().map(|m| m.exists), Some(0));
    c.unselect().await?;
    c.rename("Entwürfe/已发送", "Entwürfe/Gesendet").await?;
    c.delete("Entwürfe/Gesendet").await?;
    let names: Vec<String> = c.list(false).await?.into_iter().map(|e| e.name).collect();
    assert!(
        !names.iter().any(|n| n.starts_with("Entwürfe/")),
        "{names:?}"
    );
    c.logout().await;
    Ok(())
}

/// IDLE wakes on another session's APPEND; NOTIFY delivers STATUS for
/// mailboxes that are not selected.
#[tokio::test]
async fn idle_and_notify_push() -> TestResult {
    let Some(server) = imaptest::dovecot() else {
        return Ok(());
    };
    let u = server.new_user();
    let events = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&events);
    let mut watcher = connect(
        &u,
        imapc::Options {
            unsolicited: Some(Arc::new(move |r: &Response| {
                seen.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(r.typ.clone());
            })),
            ..imapc::Options::default()
        },
    )
    .await?;
    watcher.select("INBOX", SelectOptions::default()).await?;
    let mut writer = u.dial().await;

    let stop = CancellationToken::new();
    let mut on_exists = |r: &Response| r.typ == "EXISTS";
    let idle = watcher.idle(&stop, Duration::from_secs(10), Some(&mut on_exists));
    let append = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        writer.append_sample("INBOX", "pushed", &[]).await
    };
    let (res, _) = tokio::join!(idle, append);
    res?;
    assert_eq!(watcher.selected().map(|m| m.exists), Some(1));
    assert!(
        events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|t| t == "EXISTS")
    );

    // NOTIFY: a change in Archive arrives as STATUS while idling.
    watcher.unselect().await?;
    watcher.notify_personal().await?;
    let mut status_of = None;
    let mut on_status = |r: &Response| {
        // Dovecot may also report other mailboxes; wait for Archive.
        match imapc::parse_status(r) {
            Some((name, st)) if r.typ == "STATUS" && name == "Archive" => {
                status_of = Some((name, st.messages));
                true
            }
            _ => false,
        }
    };
    let wait = watcher.wait(&stop, Duration::from_secs(10), Some(&mut on_status));
    let append = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        writer.append_sample("Archive", "notified", &[]).await
    };
    let (res, _) = tokio::join!(wait, append);
    res?;
    assert_eq!(status_of, Some(("Archive".to_owned(), 1)));

    // A stop ends IDLE cleanly and the connection stays usable.
    let stopper = stop.clone();
    let timer = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        stopper.cancel();
    });
    let res = watcher.idle(&stop, Duration::from_secs(10), None).await;
    timer.await?;
    assert!(matches!(res, Err(imapc::Error::Cancelled)), "{res:?}");
    watcher.noop().await?;
    watcher.logout().await;
    writer.logout().await;
    Ok(())
}

/// The fallback tier advertises no CONDSTORE / QRESYNC / NOTIFY; the client
/// does not ask for them.
#[tokio::test]
async fn basic_tier() -> TestResult {
    let Some(server) = imaptest::dovecot_basic() else {
        return Ok(());
    };
    let u = server.new_user();
    let mut c = connect(&u, imapc::Options::default()).await?;
    assert!(!c.has("CONDSTORE") && !c.has("QRESYNC") && c.has("IDLE"));
    c.enable(&["QRESYNC"]).await?;
    assert!(!c.enabled("QRESYNC"));
    let items: Vec<Arg> = c.status_items();
    assert!(!items.contains(&Arg::atom("HIGHESTMODSEQ")));
    let st = c.status("INBOX").await?;
    assert!(!st.has_mod_seq);
    let stop = CancellationToken::new();
    c.wait(&stop, Duration::from_millis(200), None).await?;
    c.logout().await;
    Ok(())
}
