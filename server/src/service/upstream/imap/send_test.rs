#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use super::dovecot_test::config;
use super::{Options, SmtpTimeouts, Upstream, new_with_options};
use crate::pkg::imapc::TLS_NONE;
use crate::pkg::smtptest;
use crate::service::mailindex::Store;
use crate::service::upstream::{
    CODE_PROBE_AUTH, Endpoint, ErrorKind, Outgoing, STAGE_CONNECT, STAGE_DATA, STAGE_RCPT,
    SendError, Sender, is_kind, probe,
};

async fn upstream_for(host: &str, port: u16) -> (Arc<Upstream>, tempfile::TempDir) {
    upstream_with(host, port, Options::default()).await
}

async fn upstream_with(host: &str, port: u16, opts: Options) -> (Arc<Upstream>, tempfile::TempDir) {
    let mut cfg = config("127.0.0.1:1", "user", "pass", None);
    cfg.email = "user@example.test".into();
    cfg.smtp = Endpoint {
        host: host.into(),
        port,
        tls: TLS_NONE.into(),
        ..Endpoint::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let idx = Arc::new(Store::open(dir.path(), &cfg.account_id).await.unwrap());
    (new_with_options(cfg, idx, opts), dir)
}

fn msg(to: &[&str]) -> Outgoing {
    Outgoing {
        email_id: "e1".into(),
        mail_from: "user@example.test".into(),
        rcpt_to: to.iter().map(|s| (*s).to_owned()).collect(),
        raw: b"From: user@example.test\r\nSubject: t\r\n\r\n.dot line\r\nbare\nend".to_vec(),
        message_id: "m1@example.test".into(),
    }
}

#[tokio::test]
async fn smtp_delivers_and_stuffs_dots() {
    let fake = smtptest::new_fake().await;
    let (host, port) = fake.host_port();
    let (up, _d) = upstream_for(&host, port).await;
    let res = up
        .send(&msg(&["a@example.test", "b@example.test"]))
        .await
        .unwrap();
    assert_eq!(res.recipients.len(), 2);
    let got = fake.messages();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].to, ["a@example.test", "b@example.test"]);
    assert_eq!(
        String::from_utf8_lossy(&got[0].data),
        "From: user@example.test\r\nSubject: t\r\n\r\n.dot line\r\nbare\r\nend\r\n"
    );
}

#[tokio::test]
async fn smtp_refused_recipient_cancels_message() {
    let fake = smtptest::new_fake().await;
    fake.set_reply(|verb, arg| {
        if verb == "RCPT" && arg == "bad@example.test" {
            "550 5.1.1 unknown user".into()
        } else {
            String::new()
        }
    });
    let (host, port) = fake.host_port();
    let (up, _d) = upstream_for(&host, port).await;
    let err: SendError = up
        .send(&msg(&["ok@example.test", "bad@example.test"]))
        .await
        .unwrap_err();
    assert_eq!((err.stage, err.code), (STAGE_RCPT, 550));
    assert!(err.rejected.contains_key("bad@example.test") && err.rejected.len() == 1);
    assert!(
        fake.messages().is_empty(),
        "message sent despite a refused recipient"
    );
}

#[tokio::test]
async fn smtp_temporary_and_size_errors() {
    let fake = smtptest::new_fake().await;
    fake.set_reply(|verb, _| match verb {
        "RCPT" => "451 4.7.1 try later".into(),
        _ => String::new(),
    });
    let (host, port) = fake.host_port();
    let (up, _d) = upstream_for(&host, port).await;
    let err = up.send(&msg(&["a@example.test"])).await.unwrap_err();
    assert!(
        err.temporary() && err.stage == STAGE_RCPT && err.rejected.is_empty(),
        "{err}"
    );

    fake.set_reply(|verb, _| match verb {
        "DATA" => "552 5.3.4 message too big".into(),
        _ => String::new(),
    });
    let err = up.send(&msg(&["a@example.test"])).await.unwrap_err();
    assert_eq!((err.stage, err.code), (STAGE_DATA, 552));
}

#[tokio::test]
async fn smtp_auth_refused() {
    let fake = smtptest::new_fake().await;
    fake.set_reply(|verb, _| match verb {
        "AUTH" => "535 5.7.8 bad credentials".into(),
        _ => String::new(),
    });
    let (host, port) = fake.host_port();
    let (up, _d) = upstream_for(&host, port).await;
    let err = up.send(&msg(&["a@example.test"])).await.unwrap_err();
    assert_eq!((err.stage, err.code), (STAGE_CONNECT, 535));
    assert!(
        is_kind(err.err.as_deref().unwrap(), ErrorKind::Auth),
        "{err}"
    );

    // The connection test reports it, with the mechanisms offered.
    let rep = probe(up.config().clone()).await.unwrap();
    let smtp = rep.smtp.unwrap();
    assert!(!smtp.ok && smtp.code == CODE_PROBE_AUTH, "{smtp:?}");
    assert_eq!(smtp.auth, ["PLAIN", "LOGIN"]);
}

#[tokio::test]
async fn smtp_login_and_relay() {
    // LOGIN only.
    let fake = smtptest::new_fake().await;
    fake.set_reply(|verb, _| match verb {
        "EHLO" => "250-fake.test\r\n250 AUTH LOGIN".into(),
        _ => String::new(),
    });
    let (host, port) = fake.host_port();
    let (up, _d) = upstream_for(&host, port).await;
    up.send(&msg(&["a@example.test"])).await.unwrap();
    assert_eq!(fake.messages().len(), 1);

    // No AUTH offered: relay without signing in.
    let relay = smtptest::new_fake().await;
    relay.set_reply(|verb, _| match verb {
        "EHLO" => "250 relay.test".into(),
        "AUTH" => "503 5.5.1 no auth here".into(),
        _ => String::new(),
    });
    let (host, port) = relay.host_port();
    let (up, _d) = upstream_for(&host, port).await;
    up.send(&msg(&["a@example.test"])).await.unwrap();
    assert_eq!(relay.messages().len(), 1);
}

#[tokio::test]
async fn smtp_mailpit_envelope() {
    let Some(mp) = smtptest::mailpit() else {
        return;
    };
    let (host, port) = mp.smtp_host_port();
    let (up, _d) = upstream_for(&host, port).await;
    let to = smtptest::unique_address("to");
    let bcc = smtptest::unique_address("bcc");
    let raw = format!(
        "From: user@example.test\r\nTo: {to}\r\nSubject: envelope\r\nMessage-ID: <env@example.test>\r\n\r\nhello\r\n"
    );
    let out = Outgoing {
        mail_from: "user@example.test".into(),
        rcpt_to: vec![to.clone(), bcc.clone()],
        raw: raw.into_bytes(),
        ..Outgoing::default()
    };
    up.send(&out).await.unwrap();
    let got = mp
        .wait_for(&format!("to:{to}"), 1, Duration::from_secs(5))
        .await;
    let bccs: Vec<String> = got[0]
        .bcc
        .clone()
        .unwrap_or_default()
        .into_iter()
        .map(|a| a.address)
        .collect();
    assert!(
        bccs.contains(&bcc),
        "envelope-only recipient missing: {:?}",
        got[0]
    );
}

fn short_timeouts(sign_in_ms: u64, io_ms: u64) -> Options {
    Options {
        smtp_timeouts: SmtpTimeouts {
            sign_in: Duration::from_millis(sign_in_ms),
            io: Duration::from_millis(io_ms),
            quit: Duration::from_millis(200),
        },
        ..Options::default()
    }
}

/// A delivered message stays delivered when the server never answers QUIT.
#[tokio::test]
async fn smtp_unanswered_quit_still_delivers() {
    let fake = smtptest::new_fake().await;
    fake.set_reply_async(Arc::new(|verb, _| {
        Box::pin(async move {
            if verb == "QUIT" {
                std::future::pending::<()>().await;
            }
            String::new()
        })
    }));
    let (host, port) = fake.host_port();
    let (up, _d) = upstream_with(&host, port, short_timeouts(5_000, 5_000)).await;
    let res = tokio::time::timeout(Duration::from_secs(3), up.send(&msg(&["a@example.test"])))
        .await
        .expect("send waits for QUIT");
    assert!(res.is_ok(), "delivered message reported as failed: {res:?}");
    assert_eq!(fake.messages().len(), 1);
}

/// Only signing in has an overall deadline: an upload that keeps moving may take
/// longer.
#[tokio::test]
async fn smtp_slow_upload_is_not_cut() {
    let fake = smtptest::new_fake().await;
    fake.set_data_delay(Duration::from_millis(40));
    let (host, port) = fake.host_port();
    let (up, _d) = upstream_with(&host, port, short_timeouts(300, 3_000)).await;
    let mut m = msg(&["a@example.test"]);
    m.raw = b"From: user@example.test\r\nSubject: t\r\n\r\n".to_vec();
    for i in 0..20 {
        m.raw.extend_from_slice(format!("line {i}\r\n").as_bytes());
    }
    let start = std::time::Instant::now();
    up.send(&m).await.unwrap();
    assert!(
        start.elapsed() > Duration::from_millis(300),
        "the upload was not slower than the sign-in deadline"
    );
    assert_eq!(fake.messages().len(), 1);
}

/// A server that stops answering after the data reports the DATA stage.
#[tokio::test]
async fn smtp_data_timeout_reports_data_stage() {
    let fake = smtptest::new_fake().await;
    fake.set_reply_async(Arc::new(|verb, _| {
        Box::pin(async move {
            if verb == "DATA" {
                std::future::pending::<()>().await;
            }
            String::new()
        })
    }));
    let (host, port) = fake.host_port();
    let (up, _d) = upstream_with(&host, port, short_timeouts(5_000, 300)).await;
    let err = up.send(&msg(&["a@example.test"])).await.unwrap_err();
    assert_eq!(err.stage, STAGE_DATA, "{err:?}");
}

async fn silent_listener() -> (String, tokio::task::JoinHandle<()>) {
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let hold = tokio::spawn(async move {
        let mut conns = Vec::new();
        while let Ok((c, _)) = ln.accept().await {
            conns.push(c);
        }
    });
    (addr, hold)
}

/// One deadline covers the IMAP and SMTP tests together.
#[tokio::test]
async fn probe_shares_one_deadline() {
    let (imap_addr, h1) = silent_listener().await;
    let (smtp_addr, h2) = silent_listener().await;
    let mut cfg = config(&imap_addr, "user", "pass", None);
    let (host, port) = smtp_addr.rsplit_once(':').unwrap();
    cfg.smtp = Endpoint {
        host: host.into(),
        port: port.parse().unwrap(),
        tls: TLS_NONE.into(),
        ..Endpoint::default()
    };
    let start = std::time::Instant::now();
    let rep = super::probe::probe_within(&cfg, Duration::from_millis(800)).await;
    let took = start.elapsed();
    assert!(!rep.imap.ok && !rep.smtp.unwrap().ok);
    assert!(took < Duration::from_millis(1400), "took {took:?}");
    h1.abort();
    h2.abort();
}

/// QUIT after a successful SMTP sign-in stays within the deadline and does not
/// change the result.
#[tokio::test]
async fn probe_quit_within_deadline() {
    let fake = smtptest::new_fake().await;
    fake.set_reply_async(Arc::new(|verb, _| {
        Box::pin(async move {
            if verb == "QUIT" {
                std::future::pending::<()>().await;
            }
            String::new()
        })
    }));
    let (host, port) = fake.host_port();
    // An IMAP server that hangs up at once, so the SMTP test has the time.
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let imap_addr = ln.local_addr().unwrap().to_string();
    let closer = tokio::spawn(async move {
        while let Ok((c, _)) = ln.accept().await {
            drop(c);
        }
    });
    let mut cfg = config(&imap_addr, "user", "pass", None);
    cfg.smtp = Endpoint {
        host,
        port,
        tls: TLS_NONE.into(),
        ..Endpoint::default()
    };
    let rep = tokio::time::timeout(
        Duration::from_secs(3),
        super::probe::probe_within(&cfg, Duration::from_millis(800)),
    )
    .await
    .expect("QUIT outlasted the probe deadline");
    let smtp = rep.smtp.unwrap();
    assert!(smtp.ok, "{smtp:?}");
    closer.abort();
}
