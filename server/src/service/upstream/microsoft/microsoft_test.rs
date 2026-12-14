#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::fake_test::{exchange_imap, exchange_smtp};
use super::*;
use crate::pkg::{imapc, netx};
use crate::service::upstream::{self as up, CODE_PROBE_AUTH, Endpoint, KIND_MICROSOFT, is_kind};

const MAILBOX: &str = "adele@contoso.test";

fn endpoint(addr: &str) -> Endpoint {
    let (host, port) = netx::split_host_port(addr).unwrap();
    Endpoint {
        host,
        port: port.parse().unwrap(),
        tls: imapc::TLS_NONE.into(),
        ..Endpoint::default()
    }
}

fn token_fn(tok: &str) -> up::AccessTokenFn {
    let tok = tok.to_owned();
    Arc::new(move || {
        let tok = tok.clone();
        Box::pin(async move { Ok(tok) })
    })
}

fn dialer() -> Arc<dyn netx::Dial> {
    Arc::new(netx::new(netx::Options {
        allow_private: true,
        timeout: Duration::from_secs(5),
        ..netx::Options::default()
    }))
}

/// Points both servers at local stand-ins; an empty SMTP endpoint would be
/// filled with the real smtp.office365.com.
fn probe_config(imap_addr: &str, smtp_addr: &str, token: &str) -> Config {
    let mut cfg = Config::new(dialer());
    cfg.account_id = "msft1".into();
    cfg.kind = KIND_MICROSOFT.into();
    cfg.email = MAILBOX.into();
    cfg.imap = endpoint(imap_addr);
    cfg.smtp = endpoint(smtp_addr);
    cfg.access_token = Some(token_fn(token));
    cfg
}

#[test]
fn test_with_defaults() {
    let mut cfg = Config::new(dialer());
    cfg.email = MAILBOX.into();
    cfg.imap.password = "leftover".into();
    cfg.smtp.password = "leftover".into();
    let cfg = with_defaults(cfg);
    let want = Endpoint {
        host: "outlook.office365.com".into(),
        port: 993,
        tls: imapc::TLS_IMPLICIT.into(),
        username: MAILBOX.into(),
        password: String::new(),
    };
    assert_eq!(cfg.imap, want);
    let want = Endpoint {
        host: "smtp.office365.com".into(),
        port: 587,
        tls: imapc::TLS_STARTTLS.into(),
        username: MAILBOX.into(),
        password: String::new(),
    };
    assert_eq!(cfg.smtp, want);

    // Explicit servers and a different sign-in name (shared mailbox, alias) stay.
    let mut cfg = Config::new(dialer());
    cfg.email = MAILBOX.into();
    cfg.imap = Endpoint {
        host: "127.0.0.1".into(),
        port: 1143,
        tls: imapc::TLS_NONE.into(),
        username: "adele@contoso.onmicrosoft.test".into(),
        password: String::new(),
    };
    let cfg = with_defaults(cfg);
    assert!(
        cfg.imap.host == "127.0.0.1"
            && cfg.imap.port == 1143
            && cfg.smtp.username == "adele@contoso.onmicrosoft.test",
        "explicit values replaced: {cfg:?}"
    );
}

#[tokio::test]
async fn test_registered() {
    let dir = tempfile::tempdir().unwrap();
    let idx = Arc::new(Store::open(dir.path(), "msreg").await.unwrap());
    let mut cfg = Config::new(dialer());
    cfg.kind = KIND_MICROSOFT.into();
    cfg.email = MAILBOX.into();
    assert!(
        up::new(cfg.clone(), idx).is_err(),
        "factory accepted a config without an OAuth token source"
    );
    assert!(
        up::probe(cfg).await.is_err(),
        "prober accepted a config without an OAuth token source"
    );
}

/// The connection test signs in with XOAUTH2 on both servers, with the format
/// Microsoft documents: user=<mailbox>^Aauth=Bearer <token>^A^A.
#[tokio::test]
async fn test_probe_xoauth2() {
    const TOK: &str = "eyJ0eXAiOiJKV1QiLCJub25jZSI6Im1zZnQifQ.payload.sig";
    let im = exchange_imap(TOK).await;
    let sm = exchange_smtp(TOK).await;
    let rep = up::probe(probe_config(&im.addr, &sm.addr, TOK))
        .await
        .unwrap();
    assert!(
        rep.imap.ok,
        "IMAP failed: {:?} (lines {:?})",
        rep.imap,
        im.lines()
    );
    let smtp = rep.smtp.clone().unwrap();
    assert!(smtp.ok, "SMTP failed: {smtp:?}");
    let want = format!("user={MAILBOX}\x01auth=Bearer {TOK}\x01\x01");
    assert_eq!(im.sasl(), std::slice::from_ref(&want), "IMAP XOAUTH2");
    assert_eq!(sm.sasl(), [want], "SMTP XOAUTH2");
    let c = rep.imap.capabilities.unwrap();
    assert!(
        c.idle
            && c.move_
            && c.uid_plus
            && !c.cond_store
            && !c.qresync
            && !c.notify
            && !c.object_id
            && !c.xguid
            && !c.list_status,
        "capabilities {c:?}"
    );
    assert_eq!(smtp.auth, ["LOGIN", "XOAUTH2"]);
}

#[tokio::test]
async fn test_probe_failures_rejected_token() {
    const TOK: &str = "good-token";
    let im = exchange_imap(TOK).await;
    let sm = exchange_smtp(TOK).await;
    let rep = up::probe(probe_config(&im.addr, &sm.addr, "stale-token"))
        .await
        .unwrap();
    assert!(
        !rep.imap.ok && rep.imap.code == CODE_PROBE_AUTH && rep.imap.msg == "authentication_failed",
        "IMAP {:?}",
        rep.imap
    );
    let smtp = rep.smtp.unwrap();
    assert!(!smtp.ok && smtp.code == CODE_PROBE_AUTH, "SMTP {smtp:?}");
}

#[tokio::test]
async fn test_probe_failures_imap_off() {
    const TOK: &str = "good-token";
    let im = exchange_imap(TOK).await;
    im.set_disabled();
    let sm = exchange_smtp(TOK).await;
    let rep = up::probe(probe_config(&im.addr, &sm.addr, TOK))
        .await
        .unwrap();
    assert!(
        !rep.imap.ok
            && rep.imap.code == CODE_PROBE_IMAP_DISABLED
            && rep.imap.msg == "mailbox_not_connected",
        "IMAP {:?}",
        rep.imap
    );
    assert!(rep.smtp.unwrap().ok);
}

#[tokio::test]
async fn test_probe_failures_smtp_auth_off() {
    const TOK: &str = "good-token";
    let im = exchange_imap(TOK).await;
    let sm = exchange_smtp(TOK).await;
    sm.set_disabled();
    let rep = up::probe(probe_config(&im.addr, &sm.addr, TOK))
        .await
        .unwrap();
    assert!(rep.imap.ok, "IMAP {:?}", rep.imap);
    let smtp = rep.smtp.unwrap();
    assert!(
        !smtp.ok && smtp.code == CODE_PROBE_SMTP_AUTH_DISABLED && smtp.msg == "smtp_auth_disabled",
        "SMTP {smtp:?}"
    );
}

#[tokio::test]
async fn test_probe_failures_grant_gone() {
    const TOK: &str = "good-token";
    let im = exchange_imap(TOK).await;
    let sm = exchange_smtp(TOK).await;
    let mut cfg = probe_config(&im.addr, &sm.addr, TOK);
    cfg.access_token = Some(Arc::new(|| {
        Box::pin(async {
            Err(Error::new(
                ErrorKind::Auth,
                "oauth refresh",
                parse_token_error(400, br#"{"error":"invalid_grant","error_codes":[700082]}"#),
            ))
        })
    }));
    let rep = up::probe(cfg).await.unwrap();
    assert!(
        !rep.imap.ok && rep.imap.code == CODE_PROBE_AUTH,
        "IMAP {:?}",
        rep.imap
    );
    let smtp = rep.smtp.unwrap();
    assert!(!smtp.ok && smtp.code == CODE_PROBE_AUTH, "SMTP {smtp:?}");
    assert!(
        im.sasl().is_empty() && sm.sasl().is_empty(),
        "signed in without a token"
    );
}

fn not_connected(command: &str, status: &str) -> imapc::Error {
    imapc::Error::Status(imapc::StatusError {
        command: command.into(),
        status: status.into(),
        code: String::new(),
        text: "User is authenticated but not connected.".into(),
    })
}

/// "User is authenticated but not connected" is not a refused sign-in: a new
/// authorisation does not fix it (IMAP off for the mailbox, or a mailbox not
/// ready yet right after the first authorisation), so it is retried.
#[test]
fn test_not_connected_is_retried() {
    for e in [
        not_connected("CAPABILITY", "BAD"),
        not_connected("AUTHENTICATE", "NO"),
    ] {
        let err = up::classify("imap", e);
        assert_eq!(err.kind, ErrorKind::Unreachable, "{err}");
    }
}

#[test]
fn test_not_connected_retries_then_auth_required() {
    let nc = NotConnected::default();
    let mut cfg = Config::new(dialer());
    cfg.account_id = "a1".into();
    let nope = || Err(up::classify("sign in", not_connected("AUTHENTICATE", "NO")));
    for i in 1..=NOT_CONNECTED_RETRIES {
        let err = nc.classify(nope(), &cfg).unwrap_err();
        assert_eq!(err.code, CODE_PROBE_IMAP_DISABLED, "attempt {i}: {err}");
        let want = if i == NOT_CONNECTED_RETRIES {
            ErrorKind::Auth
        } else {
            ErrorKind::Unreachable
        };
        let (_, code) = err.status();
        assert!(
            err.kind == want && code == CODE_PROBE_IMAP_DISABLED,
            "attempt {i}: {err:?}"
        );
    }

    // A good sign-in starts the count again; other errors leave it alone.
    nc.classify(Ok(()), &cfg).unwrap();
    let other = imapc::Error::Status(imapc::StatusError {
        command: "AUTHENTICATE".into(),
        status: "NO".into(),
        code: String::new(),
        text: "AUTHENTICATE failed.".into(),
    });
    let err = nc
        .classify(Err(up::classify("sign in", other)), &cfg)
        .unwrap_err();
    assert!(
        err.code == 0 && err.kind == ErrorKind::Auth,
        "other error changed: {err:?}"
    );
    let err = nc.classify(nope(), &cfg).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Unreachable, "after a good sign-in");
    assert!(is_kind(&err, ErrorKind::Unreachable));
}

/// Collects the JSON log lines of the current thread.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Write for Logs {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logs {
    fn capture() -> (Self, tracing::subscriber::DefaultGuard) {
        let logs = Self::default();
        let w = logs.clone();
        let sub = tracing_subscriber::fmt()
            .json()
            .with_writer(move || w.clone())
            .finish();
        (logs, tracing::subscriber::set_default(sub))
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

#[test]
fn test_not_connected_logs_token_owner() {
    let (logs, _g) = Logs::capture();
    let mut cfg = Config::new(dialer());
    cfg.account_id = "a2".into();
    cfg.imap.username = "robert@outlook.test".into();
    cfg.token_owner = Some(Arc::new(|| "oid=o-1 email=zurn@outlook.test".into()));
    let _ = NotConnected::default().classify(
        Err(up::classify("sign in", not_connected("AUTHENTICATE", "NO"))),
        &cfg,
    );
    let out = logs.text();
    for want in [
        r#""message":"microsoft imap not connected""#,
        r#""account":"a2""#,
        r#""user":"robert@outlook.test""#,
        r#""token_account":"oid=o-1 email=zurn@outlook.test""#,
    ] {
        assert!(out.contains(want), "log lacks {want}: {out}");
    }
}

/// A refused sign-in logs the user= it sent and whose grant the token was, so
/// a token of another account shows up next to the mailbox it was used for.
#[tokio::test(flavor = "current_thread")]
async fn test_sign_in_failure_logs_token_owner() {
    let (logs, _g) = Logs::capture();
    let im = exchange_imap("good-token").await;
    let sm = exchange_smtp("good-token").await;
    let mut cfg = probe_config(&im.addr, &sm.addr, "other-accounts-token");
    cfg.token_owner = Some(Arc::new(|| "oid=o-2 email=other@outlook.test".into()));
    let dir = tempfile::tempdir().unwrap();
    let idx = Arc::new(Store::open(dir.path(), "msft1").await.unwrap());
    let u = new(cfg, idx).unwrap();
    assert!(
        u.probe().await.is_err(),
        "sign-in with the wrong token succeeded"
    );
    u.close();
    let out = logs.text();
    assert!(
        out.contains(r#""message":"microsoft imap sign in""#)
            && out.contains(&format!(r#""user":"{MAILBOX}""#))
            && out.contains(r#""token_account":"oid=o-2 email=other@outlook.test""#)
            && !out.contains("other-accounts-token"),
        "log {out}"
    );
}
