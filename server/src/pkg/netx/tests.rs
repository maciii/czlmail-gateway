use std::net::IpAddr;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// An echo server on loopback; the task ends with the test runtime.
async fn echo_server() -> std::io::Result<(String, JoinHandle<()>)> {
    let ln = TcpListener::bind("127.0.0.1:0").await?;
    let addr = ln.local_addr()?.to_string();
    let task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        while let Ok((c, _)) = ln.accept().await {
            conns.spawn(async move {
                let mut r = BufReader::new(c);
                let mut line = String::new();
                if r.read_line(&mut line).await.is_ok() {
                    let _ = r
                        .get_mut()
                        .write_all(format!("echo {line}").as_bytes())
                        .await;
                }
            });
        }
    });
    Ok((addr, task))
}

async fn round_trip(d: &Dialer, addr: &str) -> TestResult {
    let c = d.dial_context(addr).await?;
    let mut r = BufReader::new(c);
    r.get_mut().write_all(b"hi\n").await?;
    let mut got = String::new();
    r.read_line(&mut got).await?;
    assert_eq!(got, "echo hi\n");
    Ok(())
}

#[tokio::test]
async fn direct_guard() -> TestResult {
    let (addr, _srv) = echo_server().await?;
    let err = new(Options::default()).dial_context(&addr).await.err();
    assert!(
        err.as_ref().is_some_and(Error::is_private_address),
        "loopback without allow: {err:?}"
    );
    let err = new(Options::default())
        .dial_context("localhost:1")
        .await
        .err();
    assert!(
        err.as_ref().is_some_and(Error::is_private_address),
        "localhost name without allow: {err:?}"
    );
    round_trip(
        &new(Options {
            allow_private: true,
            ..Options::default()
        }),
        &addr,
    )
    .await
}

#[tokio::test]
async fn socks5() -> TestResult {
    let (addr, _srv) = echo_server().await?;
    let (_, port) = split_host_port(&addr)?;
    for (user, pass) in [("", ""), ("u", "p w")] {
        let px = netxtest::start(user, pass).await?;
        let d = new(Options {
            allow_private: true,
            proxy: Some(Proxy {
                host: px.host(),
                port: px.port(),
                username: user.to_owned(),
                password: pass.to_owned(),
            }),
            ..Options::default()
        });
        // A name is passed to the proxy unresolved.
        let target = format!("localhost:{port}");
        round_trip(&d, &target).await?;
        assert_eq!(px.targets(), vec![target]);
        assert_eq!(px.connects(), 1);
    }
    Ok(())
}

#[tokio::test]
async fn socks5_failures() -> TestResult {
    let (addr, _srv) = echo_server().await?;
    let mut px = netxtest::start("u", "right").await?;
    let proxy = |password: &str| Proxy {
        host: px.host(),
        port: px.port(),
        username: "u".to_owned(),
        password: password.to_owned(),
    };
    let wrong = new(Options {
        allow_private: true,
        proxy: Some(proxy("wrong")),
        ..Options::default()
    });
    let right = new(Options {
        allow_private: true,
        proxy: Some(proxy("right")),
        ..Options::default()
    });
    let err = wrong.dial_context(&addr).await.err();
    assert!(
        err.as_ref().is_some_and(Error::is_proxy),
        "wrong proxy password: {err:?}"
    );
    px.stop().await;
    let err = right.dial_context(&addr).await.err();
    assert!(
        err.as_ref().is_some_and(Error::is_proxy),
        "proxy down: {err:?}"
    );
    // The proxy host itself goes through the guard.
    let guarded = new(Options {
        proxy: Some(Proxy {
            host: "127.0.0.1".to_owned(),
            port: 1,
            ..Proxy::default()
        }),
        ..Options::default()
    });
    let err = guarded.dial_context("example.com:993").await.err();
    assert!(
        err.as_ref().is_some_and(Error::is_private_address),
        "private proxy host: {err:?}"
    );
    // So does an IP-literal target.
    let err = guarded.dial_context("10.0.0.1:993").await.err();
    assert!(
        err.as_ref().is_some_and(Error::is_private_address),
        "private target: {err:?}"
    );
    Ok(())
}

#[test]
fn parse_proxy_url_cases() -> TestResult {
    let p = parse_proxy_url("socks5://bob@proxy.example:1080")?;
    assert_eq!(
        p,
        Proxy {
            host: "proxy.example".to_owned(),
            port: 1080,
            username: "bob".to_owned(),
            password: String::new(),
        }
    );
    for bad in [
        "http://h:1",
        "socks5://h",
        "socks5://u:pw@h:1",
        "socks5://h:0",
        "socks5://h:1/x",
        "h:1",
    ] {
        assert!(parse_proxy_url(bad).is_err(), "{bad:?} accepted");
    }
    Ok(())
}

#[test]
fn is_private_cases() -> TestResult {
    for (s, want) in [
        ("127.0.0.1", true),
        ("10.1.2.3", true),
        ("172.20.0.1", true),
        ("192.168.1.1", true),
        ("169.254.169.254", true),
        ("100.64.0.1", true),
        ("0.0.0.0", true),
        ("::1", true),
        ("fd00::1", true),
        ("fe80::1", true),
        ("::ffff:10.0.0.1", true),
        ("8.8.8.8", false),
        ("2606:4700::1111", false),
        ("1.1.1.1", false),
    ] {
        let ip: IpAddr = s.parse()?;
        assert_eq!(is_private(ip), want, "{s}");
    }
    Ok(())
}

#[test]
fn split_and_join_host_port() -> TestResult {
    assert_eq!(
        split_host_port("[::1]:993")?,
        ("::1".to_owned(), "993".to_owned())
    );
    assert_eq!(
        split_host_port("mail.example.com:143")?,
        ("mail.example.com".to_owned(), "143".to_owned())
    );
    assert!(split_host_port("::1:993").is_err());
    assert!(split_host_port("mail.example.com").is_err());
    assert_eq!(join_host_port("::1", "993"), "[::1]:993");
    Ok(())
}
