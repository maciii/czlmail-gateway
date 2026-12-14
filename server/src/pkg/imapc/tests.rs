use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::pkg::netx::{self, Conn, Dial, DialFuture};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Hands out one pre-connected pipe.
struct PipeDial(Mutex<Option<Conn>>);

impl Dial for PipeDial {
    fn dial_context<'a>(&'a self, addr: &'a str) -> DialFuture<'a> {
        let conn = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        Box::pin(async move { conn.ok_or_else(|| netx::Error::InvalidAddress(addr.to_owned())) })
    }
}

/// The server end of a pipe.
struct Peer {
    r: BufReader<DuplexStream>,
}

impl Peer {
    /// One line without CRLF; "" at EOF.
    async fn line(&mut self) -> Result<String, String> {
        let mut s = String::new();
        self.r.read_line(&mut s).await.map_err(|e| e.to_string())?;
        Ok(s.trim_end_matches(['\r', '\n']).to_owned())
    }

    async fn send(&mut self, s: &str) -> Result<(), String> {
        self.r
            .get_mut()
            .write_all(s.as_bytes())
            .await
            .map_err(|e| e.to_string())
    }

    async fn bytes(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let mut b = vec![0u8; n];
        self.r.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        Ok(b)
    }

    /// Waits for the client to hang up.
    async fn drain(&mut self) {
        let mut b = Vec::new();
        let _ = self.r.read_to_end(&mut b).await;
    }
}

fn split_tag(line: &str) -> (String, String) {
    let (tag, rest) = line.split_once(' ').unwrap_or((line, ""));
    (tag.to_owned(), rest.to_owned())
}

type ServerTask = JoinHandle<Result<(), String>>;

/// Starts a fake server running `script` and dials it.
async fn serve_fn<F, Fut>(
    greeting: &str,
    opts: Options,
    script: F,
) -> Result<(Client, ServerTask), Error>
where
    F: FnOnce(Peer) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), String>> + Send,
{
    let (cli, srv) = tokio::io::duplex(1 << 20);
    let greeting = format!("{greeting}\r\n");
    let task = tokio::spawn(async move {
        let mut peer = Peer {
            r: BufReader::new(srv),
        };
        peer.send(&greeting).await?;
        script(peer).await
    });
    let dialer = PipeDial(Mutex::new(Some(Box::new(cli))));
    let timeout = if opts.timeout.is_zero() {
        Duration::from_secs(5)
    } else {
        opts.timeout
    };
    let c = dial(
        &dialer,
        "example.test:143",
        Options {
            tls: TlsMode::None,
            timeout,
            ..opts
        },
    )
    .await?;
    Ok((c, task))
}

type Steps = Vec<(&'static str, String)>;

/// A scripted fake server: for each command line it receives (tag stripped and
/// matched by prefix), it writes the reply with TAG replaced.
async fn serve_opts(
    greeting: &str,
    opts: Options,
    steps: Steps,
) -> Result<(Client, ServerTask), Error> {
    serve_fn(greeting, opts, move |mut peer| async move {
        for (cmd, reply) in steps {
            let (tag, rest) = split_tag(&peer.line().await?);
            if !rest.starts_with(cmd) {
                return Err(format!("got command {rest:?}, want prefix {cmd:?}"));
            }
            peer.send(&reply.replace("TAG", &tag)).await?;
        }
        peer.drain().await;
        Ok(())
    })
    .await
}

async fn serve(greeting: &str, steps: Steps) -> Result<(Client, ServerTask), Error> {
    serve_opts(greeting, Options::default(), steps).await
}

fn step(cmd: &'static str, reply: &str) -> (&'static str, String) {
    (cmd, reply.to_owned())
}

/// Closes the client and checks the server script ran to the end.
async fn finish(mut c: Client, task: ServerTask) -> TestResult {
    c.close();
    drop(c);
    task.await?.map_err(|e| e.into())
}

#[tokio::test]
async fn fetch_parsing() -> TestResult {
    let refs = "References: <a@x> <b@x>\r\n\r\n";
    let fetch = format!(
        "* 1 FETCH (UID 7 FLAGS (\\Seen $Label1) INTERNALDATE \"17-Jul-1996 02:44:25 -0700\" RFC822.SIZE 4286 MODSEQ (12345) \
         X-GUID 0123abcd EMAILID (M6d99ac3275bb4e) THREADID (T64b478a75b7ea9) X-GM-MSGID 1278455344230334865 \
         ENVELOPE (\"Wed, 17 Jul 1996 02:23:25 -0700\" \"=?utf-8?q?Hi?=\" ((\"Terry\" NIL \"gray\" \"cac.example\")) NIL NIL \
         ((NIL NIL \"imap\" \"cac.example\")) NIL NIL \"<p@x>\" \"<m@x>\") \
         BODYSTRUCTURE ((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"US-ASCII\") NIL NIL \"7BIT\" 1152 23 NIL NIL NIL NIL)\
         (\"APPLICATION\" \"PDF\" (\"NAME\" \"a b.pdf\") NIL NIL \"BASE64\" 4554 NIL (\"attachment\" (\"filename\" \"a b.pdf\")) NIL NIL) \"MIXED\" (\"BOUNDARY\" \"x\") NIL NIL NIL) \
         BODY[HEADER.FIELDS (REFERENCES)] {{{}}}\r\n{refs})\r\n",
        refs.len()
    );
    let (mut c, task) = serve(
        "* OK [CAPABILITY IMAP4rev1 LITERAL+ CONDSTORE] hi",
        vec![step("UID FETCH 7 (UID", &format!("{fetch}TAG OK done\r\n"))],
    )
    .await?;
    let mut got = None;
    c.fetch(
        "7",
        &["UID", "FLAGS"],
        FetchOptions {
            uid: true,
            ..FetchOptions::default()
        },
        Some(&mut |m: Message| got = Some(m)),
        None,
    )
    .await?;
    let got = got.ok_or("no message")?;
    assert_eq!(
        (
            got.uid,
            got.mod_seq,
            got.size,
            got.x_guid.as_str(),
            got.email_id.as_str(),
            got.thread_id.as_str()
        ),
        (
            7,
            12345,
            4286,
            "0123abcd",
            "M6d99ac3275bb4e",
            "T64b478a75b7ea9"
        )
    );
    assert_eq!(got.flags.join(","), r"\Seen,$Label1");
    let date = got.internal_date.ok_or("no date")?;
    assert_eq!(
        date.with_timezone(&chrono::Utc).to_rfc3339(),
        "1996-07-17T09:44:25+00:00"
    );
    let e = got.envelope.as_ref().ok_or("no envelope")?;
    assert_eq!(e.subject, "=?utf-8?q?Hi?=");
    assert_eq!(e.from.first().map(|a| a.name.as_str()), Some("Terry"));
    assert_eq!(
        e.from.first().map(Address::email).as_deref(),
        Some("gray@cac.example")
    );
    assert_eq!(
        e.to.first().map(Address::email).as_deref(),
        Some("imap@cac.example")
    );
    assert_eq!(
        (e.message_id.as_str(), e.in_reply_to.as_str()),
        ("<m@x>", "<p@x>")
    );
    let b = got.body.as_ref().ok_or("no body")?;
    let paths: Vec<&str> = b.parts.iter().map(|p| p.path.as_str()).collect();
    assert_eq!(
        (b.path.as_str(), b.subtype.as_str(), paths),
        ("", "mixed", vec!["1", "2"])
    );
    let p = b.parts.get(1).ok_or("no part 2")?;
    assert_eq!(p.media_type(), "application/pdf");
    assert_eq!(p.disposition, "attachment");
    assert_eq!(p.filename(), "a b.pdf");
    assert_eq!(p.encoding, "base64");
    assert_eq!(
        got.sections
            .get("HEADER.FIELDS (REFERENCES)")
            .map(Vec::as_slice),
        Some(refs.as_bytes())
    );
    assert_eq!(
        got.extra.get("X-GM-MSGID").map(|v| v.num),
        Some(1278455344230334865)
    );
    finish(c, task).await
}

#[tokio::test]
async fn select_qresync() -> TestResult {
    let (mut c, task) = serve(
        "* OK hi",
        vec![step(
            r#"SELECT "INBOX" (QRESYNC (67890007 20050715194045000))"#,
            "* 314 EXISTS\r\n* OK [UIDVALIDITY 67890007] x\r\n* OK [UIDNEXT 567] x\r\n* OK [HIGHESTMODSEQ 90060115205545359] x\r\n\
             * OK [MAILBOXID (F2212ea87)] x\r\n* VANISHED (EARLIER) 41,43:45\r\n* 49 FETCH (UID 117 FLAGS (\\Seen) MODSEQ (90060115194045001))\r\n\
             TAG OK [READ-WRITE] done\r\n",
        )],
    )
    .await?;
    let mb = c
        .select(
            "INBOX",
            SelectOptions {
                qresync: Some(QResync {
                    uid_validity: 67890007,
                    mod_seq: 20050715194045000,
                }),
                ..SelectOptions::default()
            },
        )
        .await?;
    assert_eq!(
        (
            mb.exists,
            mb.uid_validity,
            mb.uid_next,
            mb.highest_mod_seq,
            mb.mailbox_id.as_str()
        ),
        (314, 67890007, 567, 90060115205545359, "F2212ea87")
    );
    assert_eq!(mb.vanished.compact(), "41,43:45");
    assert_eq!(
        mb.changed.iter().map(|m| m.uid).collect::<Vec<_>>(),
        vec![117]
    );
    assert_eq!(c.selected().map(|s| s.exists), Some(314));
    finish(c, task).await
}

#[tokio::test]
async fn list_status_and_move() -> TestResult {
    let (mut c, task) = serve(
        "* OK [CAPABILITY IMAP4rev1 SPECIAL-USE LIST-STATUS CONDSTORE MOVE UIDPLUS] hi",
        vec![
            step(
                r#"LIST "" "*" RETURN (SPECIAL-USE STATUS (MESSAGES UIDNEXT UIDVALIDITY UNSEEN HIGHESTMODSEQ))"#,
                "* LIST (\\HasNoChildren) \"/\" INBOX\r\n* STATUS INBOX (MESSAGES 3 UIDNEXT 9 UIDVALIDITY 5 UNSEEN 1 HIGHESTMODSEQ 77)\r\n\
                 * LIST (\\HasNoChildren \\Sent) \"/\" \"Sent &AMk-l&AOk-ments\"\r\n* STATUS \"Sent &AMk-l&AOk-ments\" (MESSAGES 0 UIDNEXT 1 UIDVALIDITY 6 UNSEEN 0 HIGHESTMODSEQ 1)\r\n\
                 TAG OK done\r\n",
            ),
            step(
                r#"UID MOVE 4:5 "Sent &AMk-l&AOk-ments""#,
                "* OK [COPYUID 6 4:5 10:11] moved\r\n* 1 EXPUNGE\r\n* 1 EXPUNGE\r\nTAG OK done\r\n",
            ),
        ],
    )
    .await?;
    let list = c.list(true).await?;
    let [inbox, sent] = list.as_slice() else {
        return Err(format!("{list:?}").into());
    };
    assert_eq!(sent.name, "Sent Éléments");
    assert!(sent.has_attr(r"\sent"));
    assert_eq!(sent.status.as_ref().map(|s| s.uid_validity), Some(6));
    assert_eq!(inbox.status.as_ref().map(|s| s.highest_mod_seq), Some(77));
    let cu = c
        .move_uids(&UidSet(vec![4, 5]), "Sent Éléments")
        .await?
        .ok_or("no COPYUID")?;
    assert_eq!(cu.map().get(&5), Some(&11));
    assert_eq!(cu.uid_validity, 6);
    finish(c, task).await
}

#[tokio::test]
async fn status_error_code() -> TestResult {
    let (mut c, task) = serve(
        "* OK hi",
        vec![
            step("CAPABILITY", "* CAPABILITY IMAP4rev1\r\nTAG OK\r\n"),
            step(
                r#"LOGIN "u" "p\"w""#,
                "TAG NO [AUTHENTICATIONFAILED] Authentication failed.\r\n",
            ),
        ],
    )
    .await?;
    let err = c.login("u", r#"p"w"#).await.err().ok_or("login passed")?;
    let se = err.status().ok_or("not a status error")?;
    assert_eq!(
        (se.code.as_str(), se.status.as_str()),
        ("AUTHENTICATIONFAILED", "NO")
    );
    assert_eq!(
        err.to_string(),
        "imap LOGIN: NO [AUTHENTICATIONFAILED] Authentication failed."
    );
    // A NO leaves the connection usable.
    assert!(!c.is_closed());
    finish(c, task).await
}

#[test]
fn utf7_and_sets() -> TestResult {
    for s in [
        "INBOX",
        "Entwürfe",
        "已发送",
        "a&b",
        "~peter/mail/台北/日本語",
    ] {
        assert_eq!(decode_mailbox(&encode_mailbox(s)), s, "{s:?}");
    }
    assert_eq!(
        encode_mailbox("~peter/mail/台北/日本語"),
        "~peter/mail/&U,BTFw-/&ZeVnLIqe-"
    );
    assert_eq!(decode_mailbox("&Jjo-!"), "☺!");
    assert_eq!(decode_mailbox("bad &AMk"), "bad &AMk");
    assert_eq!(parse_uid_set("9,1:3,5")?.compact(), "1:3,5,9");
    assert_eq!(parse_uid_set("5:3")?.0, vec![3, 4, 5]);
    assert!(parse_uid_set("1,x").is_err());
    assert!(parse_uid_set("1:4294967295").is_err());
    assert_eq!(UidSet::default().compact(), "");
    assert_eq!(range(5, 0), "5:*");
    assert_eq!(range(5, 9), "5:9");
    Ok(())
}

#[tokio::test]
async fn streamed_literal() -> TestResult {
    let body = "Subject: x\r\n\r\nhello\r\n";
    let (mut c, task) = serve(
        "* OK hi",
        vec![step(
            "UID FETCH 3 (UID BODY.PEEK[])",
            &format!(
                "* 1 FETCH (UID 3 BODY[] {{{}}}\r\n{body})\r\nTAG OK\r\n",
                body.len()
            ),
        )],
    )
    .await?;
    let mut buf = Vec::new();
    let found = c.fetch_body(3, "", &mut buf).await?;
    assert!(found);
    assert_eq!(buf, body.as_bytes());
    finish(c, task).await
}

#[tokio::test]
async fn on_command_counts_commands() -> TestResult {
    let names = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&names);
    let opts = Options {
        on_command: Some(Arc::new(move |name: &str| {
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(name.to_owned());
        })),
        ..Options::default()
    };
    let (mut c, task) = serve_opts(
        "* OK hi",
        opts,
        vec![
            step("CAPABILITY", "* CAPABILITY IMAP4rev1\r\nTAG OK\r\n"),
            step(r#"LOGIN "u" "p""#, "TAG OK done\r\n"),
            step("CAPABILITY", "* CAPABILITY IMAP4rev1\r\nTAG OK\r\n"),
        ],
    )
    .await?;
    c.login("u", "p").await?;
    let got = names
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .join(",");
    assert_eq!(got, "CAPABILITY,LOGIN,CAPABILITY");
    finish(c, task).await
}

/// With SASL-IR the XOAUTH2 initial response goes on the command line, and the
/// error challenge Gmail and Microsoft send before failing is answered with an
/// empty line, so the client gets the tagged NO instead of hanging.
#[tokio::test]
async fn xoauth2_inline_and_error_challenge() -> TestResult {
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let record = Arc::clone(&lines);
    let (mut c, task) = serve_fn(
        "* OK [CAPABILITY IMAP4rev1 SASL-IR AUTH=XOAUTH2] ready",
        Options::default(),
        move |mut peer| async move {
            let mut auth_tag = String::new();
            loop {
                let line = peer.line().await?;
                record
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(line.clone());
                let (tag, rest) = split_tag(&line);
                let reply = if rest.starts_with("CAPABILITY") {
                    format!("* CAPABILITY IMAP4rev1 SASL-IR AUTH=XOAUTH2\r\n{tag} OK done\r\n")
                } else if rest.starts_with("AUTHENTICATE") {
                    auth_tag = tag;
                    "+ eyJzdGF0dXMiOiI0MDAifQ==\r\n".to_owned()
                } else if line.is_empty() && !auth_tag.is_empty() {
                    peer.send(&format!(
                        "{auth_tag} NO [AUTHENTICATIONFAILED] Invalid credentials (Failure)\r\n"
                    ))
                    .await?;
                    peer.drain().await;
                    return Ok(());
                } else {
                    format!("{tag} OK\r\n")
                };
                peer.send(&reply).await?;
            }
        },
    )
    .await?;
    let err = c
        .login_xoauth2("user@example.com", "expired")
        .await
        .err()
        .ok_or("login passed")?;
    let se = err.status().ok_or("not a status error")?;
    assert_eq!(
        (se.status.as_str(), se.code.as_str()),
        ("NO", "AUTHENTICATIONFAILED")
    );
    finish(c, task).await?;
    let lines = lines.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let auth = lines
        .iter()
        .find(|l| l.contains("AUTHENTICATE"))
        .ok_or("no AUTHENTICATE")?;
    assert!(
        auth.contains("AUTHENTICATE XOAUTH2 ") && auth.split_whitespace().count() == 4,
        "AUTHENTICATE line {auth:?}: the initial response must be inline with SASL-IR"
    );
    Ok(())
}

/// Without SASL-IR (and with LOGINDISABLED) the initial response follows the "+".
#[tokio::test]
async fn auth_plain_continued() -> TestResult {
    let (mut c, task) = serve_fn(
        "* OK [CAPABILITY IMAP4rev1 LOGINDISABLED AUTH=PLAIN] hi",
        Options::default(),
        |mut peer| async move {
            let (tag, rest) = split_tag(&peer.line().await?);
            if rest != "AUTHENTICATE PLAIN" {
                return Err(format!("got {rest:?}"));
            }
            peer.send("+ \r\n").await?;
            let ir = peer.line().await?;
            if ir != "AHUAcA==" {
                return Err(format!("initial response {ir:?}"));
            }
            peer.send(&format!("{tag} OK in\r\n")).await?;
            let (tag, _) = split_tag(&peer.line().await?);
            peer.send(&format!("* CAPABILITY IMAP4rev1 IDLE\r\n{tag} OK\r\n"))
                .await?;
            peer.drain().await;
            Ok(())
        },
    )
    .await?;
    c.login("u", "p").await?;
    assert!(c.has("IDLE"));
    finish(c, task).await
}

/// A synchronising literal waits for "+"; LITERAL+ sends it in one go.
#[tokio::test]
async fn append_literals() -> TestResult {
    let (mut c, task) = serve_fn("* OK hi", Options::default(), |mut peer| async move {
        let (tag, rest) = split_tag(&peer.line().await?);
        if rest != r#"APPEND "Entw&APw-rfe" (\Seen) {5}"# {
            return Err(format!("got {rest:?}"));
        }
        peer.send("* 3 EXISTS\r\n+ go\r\n").await?;
        let body = peer.bytes(7).await?;
        if body != b"hello\r\n" {
            return Err(format!("body {body:?}"));
        }
        peer.send(&format!("{tag} OK [APPENDUID 9 4] done\r\n"))
            .await?;
        // After ENABLE-style capability change the client uses LITERAL+.
        let (tag, rest) = split_tag(&peer.line().await?);
        if rest != "CAPABILITY" {
            return Err(format!("got {rest:?}"));
        }
        peer.send(&format!("* CAPABILITY IMAP4rev1 LITERAL+\r\n{tag} OK\r\n"))
            .await?;
        let (tag, rest) = split_tag(&peer.line().await?);
        if rest != r#"APPEND "INBOX" () "01-Feb-2026 10:00:00 +0100" {2+}"# {
            return Err(format!("got {rest:?}"));
        }
        let body = peer.bytes(4).await?;
        if body != b"hi\r\n" {
            return Err(format!("body {body:?}"));
        }
        peer.send(&format!("{tag} OK done\r\n")).await?;
        peer.drain().await;
        Ok(())
    })
    .await?;
    let au = c
        .append("Entwürfe", &[r"\Seen"], None, b"hello")
        .await?
        .ok_or("no APPENDUID")?;
    assert_eq!((au.uid_validity, au.uid), (9, 4));
    c.caps().await?;
    let date = chrono::DateTime::parse_from_rfc3339("2026-02-01T10:00:00+01:00")?;
    let none: [&str; 0] = [];
    assert_eq!(c.append("INBOX", &none, Some(date), b"hi").await?, None);
    finish(c, task).await
}

/// Unknown response types and message items never break the connection;
/// mailbox events reach the unsolicited callback.
#[tokio::test]
async fn unknown_data_and_unsolicited() -> TestResult {
    let events = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&events);
    let opts = Options {
        unsolicited: Some(Arc::new(move |r: &Response| {
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(format!("{} {}", r.num, r.typ));
        })),
        ..Options::default()
    };
    let (mut c, task) = serve_opts(
        "* OK hi",
        opts,
        vec![step(
            "NOOP",
            "* XFOO bar [baz qux] (1 (2 3)) {3}\r\nabc NIL\r\n* 4 EXISTS\r\n\
             * 2 FETCH (X-NEW-THING (a b) UID 9 FLAGS ())\r\n* VANISHED 5:6\r\n* OK [XUNKNOWN 1 2] fine\r\nTAG OK\r\n",
        )],
    )
    .await?;
    c.noop().await?;
    let got = events
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(got, vec!["4 EXISTS", "2 FETCH", "0 VANISHED"]);
    finish(c, task).await
}

#[tokio::test]
async fn idle_wake_and_stop() -> TestResult {
    let (mut c, task) = serve_fn(
        "* OK [CAPABILITY IMAP4rev1 IDLE] hi",
        Options::default(),
        |mut peer| async move {
            for round in 0..3 {
                let (tag, rest) = split_tag(&peer.line().await?);
                if rest != "IDLE" {
                    return Err(format!("round {round}: got {rest:?}"));
                }
                peer.send("+ idling\r\n").await?;
                if round == 0 {
                    peer.send("* 1 RECENT\r\n* 3 EXISTS\r\n").await?;
                }
                let done = peer.line().await?;
                if done != "DONE" {
                    return Err(format!("round {round}: got {done:?}"));
                }
                peer.send(&format!("* 4 EXISTS\r\n{tag} OK idle done\r\n"))
                    .await?;
            }
            let (tag, _) = split_tag(&peer.line().await?);
            peer.send(&format!("{tag} OK\r\n")).await?;
            peer.drain().await;
            Ok(())
        },
    )
    .await?;
    let never = CancellationToken::new();
    // Woken by EXISTS.
    let mut seen = Vec::new();
    c.idle(
        &never,
        Duration::from_secs(30),
        Some(&mut |r: &Response| {
            seen.push(r.typ.clone());
            r.typ == "EXISTS"
        }),
    )
    .await?;
    assert_eq!(seen, vec!["RECENT", "EXISTS"]);
    assert_eq!(c.selected(), None);
    // Ended by max_wait.
    c.idle(&never, Duration::from_millis(50), None).await?;
    // Stopped: DONE is sent and the connection stays usable.
    let stop = CancellationToken::new();
    let stopper = stop.clone();
    let timer = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        stopper.cancel();
    });
    let err = c.idle(&stop, Duration::from_secs(30), None).await.err();
    timer.await?;
    assert!(matches!(err, Some(Error::Cancelled)), "{err:?}");
    c.noop().await?;
    finish(c, task).await
}

#[tokio::test]
async fn idle_unsupported() -> TestResult {
    let (mut c, task) = serve("* OK [CAPABILITY IMAP4rev1] hi", vec![]).await?;
    let err = c
        .idle(&CancellationToken::new(), Duration::from_secs(1), None)
        .await
        .err();
    assert!(matches!(err, Some(Error::IdleUnsupported)), "{err:?}");
    assert!(!c.is_closed());
    finish(c, task).await
}

/// Dropping a command mid-flight closes the connection: its position in the
/// stream is unknown.
#[tokio::test]
async fn dropped_command_closes() -> TestResult {
    let (mut c, task) = serve_fn("* OK hi", Options::default(), |mut peer| async move {
        let _ = peer.line().await?; // NOOP, never answered
        peer.drain().await;
        Ok(())
    })
    .await?;
    let done = c.done();
    let res = tokio::time::timeout(Duration::from_millis(50), c.noop()).await;
    assert!(res.is_err(), "NOOP answered");
    tokio::time::timeout(Duration::from_secs(1), done).await?;
    assert!(c.is_closed());
    assert!(matches!(c.noop().await, Err(Error::Closed)));
    finish(c, task).await
}

#[tokio::test]
async fn closer_and_shutdown_end_commands() -> TestResult {
    let silent = |mut peer: Peer| async move {
        let _ = peer.line().await?;
        peer.drain().await;
        Ok(())
    };
    let (mut c, task) = serve_fn("* OK hi", Options::default(), silent).await?;
    let closer = c.closer();
    let t = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        closer.close();
    });
    assert!(matches!(c.noop().await, Err(Error::Closed)));
    t.await?;
    finish(c, task).await?;

    let shutdown = CancellationToken::new();
    let opts = Options {
        shutdown: Some(shutdown.clone()),
        ..Options::default()
    };
    let (mut c, task) = serve_fn("* OK hi", opts, silent).await?;
    let t = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        shutdown.cancel();
    });
    assert!(matches!(c.noop().await, Err(Error::Closed)));
    t.await?;
    finish(c, task).await
}

#[tokio::test]
async fn timeout_and_bye_close() -> TestResult {
    let opts = Options {
        timeout: Duration::from_millis(50),
        ..Options::default()
    };
    let (mut c, task) = serve_fn("* OK hi", opts, |mut peer| async move {
        let _ = peer.line().await?;
        peer.drain().await;
        Ok(())
    })
    .await?;
    let err = c.noop().await.err();
    assert!(matches!(err, Some(Error::Timeout(_))), "{err:?}");
    assert!(err.as_ref().is_some_and(Error::is_conn_loss));
    assert!(c.is_closed());
    finish(c, task).await?;

    let (mut c, task) = serve(
        "* OK hi",
        vec![step("NOOP", "* BYE [UNAVAILABLE] going away\r\n")],
    )
    .await?;
    let err = c.noop().await.err().ok_or("NOOP passed")?;
    let se = err.status().ok_or("not a status error")?;
    assert_eq!(
        (se.status.as_str(), se.code.as_str()),
        ("BYE", "UNAVAILABLE")
    );
    assert!(c.is_closed());
    finish(c, task).await
}

#[tokio::test]
async fn greeting_bye() -> TestResult {
    let (cli, mut srv) = tokio::io::duplex(1024);
    srv.write_all(b"* BYE [UNAVAILABLE] maintenance\r\n")
        .await?;
    let dialer = PipeDial(Mutex::new(Some(Box::new(cli))));
    let res = dial(
        &dialer,
        "example.test:143",
        Options {
            tls: TlsMode::None,
            ..Options::default()
        },
    )
    .await;
    let err = res.err().ok_or("dial passed")?;
    let se = err.status().ok_or("not a status error")?;
    assert_eq!(
        (se.command.as_str(), se.status.as_str()),
        ("greeting", "BYE")
    );
    Ok(())
}

#[tokio::test]
async fn store_search_notify_expunge() -> TestResult {
    let (mut c, task) = serve(
        "* OK [CAPABILITY IMAP4rev1 UIDPLUS CONDSTORE ENABLE QRESYNC ID] hi",
        vec![
            step("ENABLE QRESYNC", "* ENABLED QRESYNC\r\nTAG OK\r\n"),
            step(
                r#"ID ("name" "czlmail" "version" "1")"#,
                "* ID NIL\r\nTAG OK\r\n",
            ),
            step(
                r"UID STORE 1:3 +FLAGS.SILENT (\Seen)",
                "* 1 FETCH (UID 1 MODSEQ (5))\r\nTAG OK\r\n",
            ),
            step(
                "UID SEARCH ALL",
                "* SEARCH 2 3 7\r\n* ESEARCH (TAG \"x\") UID ALL 9:10\r\nTAG OK\r\n",
            ),
            step(
                "NOTIFY SET STATUS (personal (MessageNew MessageExpunge FlagChange MailboxName SubscriptionChange))",
                "TAG OK\r\n",
            ),
            step("UID EXPUNGE 4", "* VANISHED 4\r\nTAG OK\r\n"),
        ],
    )
    .await?;
    c.enable(&["QRESYNC", "UTF8=ACCEPT"]).await?;
    assert!(c.enabled("QRESYNC"));
    c.id("czlmail", "1").await;
    let mut modseqs = Vec::new();
    c.store(
        &UidSet(vec![3, 1, 2]),
        STORE_ADD,
        &[r"\Seen"],
        Some(&mut |m: Message| modseqs.push((m.uid, m.mod_seq))),
    )
    .await?;
    assert_eq!(modseqs, vec![(1, 5)]);
    let uids = c.search_uids(&[Arg::atom("ALL")]).await?;
    assert_eq!(uids.0, vec![2, 3, 7, 9, 10]);
    c.notify_personal().await?;
    c.uid_expunge(&UidSet(vec![4])).await?;
    finish(c, task).await
}

#[test]
fn body_part_json_matches_go() -> TestResult {
    let p = BodyPart {
        path: String::new(),
        typ: "multipart".to_owned(),
        subtype: "mixed".to_owned(),
        parts: vec![BodyPart {
            path: "1".to_owned(),
            typ: "text".to_owned(),
            subtype: "plain".to_owned(),
            params: [("charset".to_owned(), "utf-8".to_owned())].into(),
            size: 12,
            lines: 1,
            ..BodyPart::default()
        }],
        ..BodyPart::default()
    };
    let json = serde_json::to_string(&p)?;
    assert_eq!(
        json,
        r#"{"path":"","type":"multipart","subtype":"mixed","size":0,"parts":[{"path":"1","type":"text","subtype":"plain","params":{"charset":"utf-8"},"size":12,"lines":1}]}"#
    );
    let back: BodyPart = serde_json::from_str(&json)?;
    assert_eq!(back, p);
    Ok(())
}

#[test]
fn internal_date_variants() {
    let r = Response {
        typ: "FETCH".to_owned(),
        fields: vec![Value {
            kind: Kind::List,
            list: vec![
                Value {
                    kind: Kind::Atom,
                    bytes: b"INTERNALDATE".to_vec(),
                    ..Value::default()
                },
                Value {
                    kind: Kind::String,
                    bytes: b" 7-Jul-1996 02:44:25 +0000".to_vec(),
                    ..Value::default()
                },
            ],
            ..Value::default()
        }],
        ..Response::default()
    };
    let m = parse_fetch(&r).ok();
    assert_eq!(
        m.and_then(|m| m.internal_date).map(|d| d.to_rfc3339()),
        Some("1996-07-07T02:44:25+00:00".to_owned())
    );
}

#[test]
fn client_futures_are_send() {
    fn assert_send<T: Send>(_: &T) {}
    let dialer = PipeDial(Mutex::new(None));
    let fut = dial(&dialer, "example.test:143", Options::default());
    assert_send(&fut);
}

/// Commands can run on spawned tasks.
async fn commands(c: &mut Client, stop: &CancellationToken, w: &mut Vec<u8>) {
    let _ = c.noop().await;
    let _ = c.idle(stop, Duration::from_secs(1), None).await;
    let _ = c.fetch_body(1, "", w).await;
    let _ = c.list(true).await;
}

#[test]
fn command_futures_are_send() {
    fn assert_send<T: Send>(_: &T) {}
    let mut buf = Vec::new();
    let stop = CancellationToken::new();
    let dialer = PipeDial(Mutex::new(None));
    let fut = async {
        if let Ok(mut c) = dial(&dialer, "example.test:143", Options::default()).await {
            commands(&mut c, &stop, &mut buf).await;
        }
    };
    assert_send(&fut);
}
