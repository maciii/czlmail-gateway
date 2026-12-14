//! Scripted stand-ins for outlook.office365.com and smtp.office365.com.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

const EXCHANGE_CAPS: &str = "IMAP4 IMAP4rev1 AUTH=PLAIN AUTH=XOAUTH2 SASL-IR UIDPLUS MOVE ID UNSELECT CHILDREN IDLE NAMESPACE LITERAL+";

#[derive(Default)]
struct Shared {
    /// The only access token accepted; anything else gets Exchange's refusal.
    token: String,
    /// IMAP: every command after a good AUTHENTICATE fails the way Exchange
    /// does when IMAP is off for the mailbox. SMTP: answers like a tenant with
    /// SMTP AUTH turned off.
    disabled: AtomicBool,
    sasl: Mutex<Vec<String>>,
    lines: Mutex<Vec<String>>,
}

/// A stand-in server; it stops when dropped.
pub(super) struct Exchange {
    pub(super) addr: String,
    shared: Arc<Shared>,
    stop: CancellationToken,
}

impl Drop for Exchange {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl Exchange {
    pub(super) fn set_disabled(&self) {
        self.shared.disabled.store(true, Ordering::SeqCst);
    }

    /// Every XOAUTH2 initial response, decoded.
    pub(super) fn sasl(&self) -> Vec<String> {
        self.shared.sasl.lock().unwrap().clone()
    }

    pub(super) fn lines(&self) -> Vec<String> {
        self.shared.lines.lock().unwrap().clone()
    }
}

async fn start(token: &str, imap: bool) -> Exchange {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let shared = Arc::new(Shared {
        token: token.to_owned(),
        ..Shared::default()
    });
    let stop = CancellationToken::new();
    {
        let (shared, stop) = (shared.clone(), stop.clone());
        tokio::spawn(async move {
            loop {
                let c = tokio::select! {
                    () = stop.cancelled() => return,
                    c = ln.accept() => match c { Ok((c, _)) => c, Err(_) => return },
                };
                let (shared, stop) = (shared.clone(), stop.clone());
                tokio::spawn(async move {
                    tokio::select! {
                        () = stop.cancelled() => {}
                        () = async { if imap { serve_imap(c, &shared).await } else { serve_smtp(c, &shared).await } } => {}
                    }
                });
            }
        });
    }
    Exchange { addr, shared, stop }
}

pub(super) async fn exchange_imap(token: &str) -> Exchange {
    start(token, true).await
}

pub(super) async fn exchange_smtp(token: &str) -> Exchange {
    start(token, false).await
}

async fn serve_imap(c: TcpStream, s: &Shared) {
    let (r, mut w) = c.into_split();
    let mut r = BufReader::new(r);
    macro_rules! w {
        ($($a:tt)*) => {
            if w.write_all(format!("{}\r\n", format!($($a)*)).as_bytes()).await.is_err() { return; }
        };
    }
    w!(
        "* OK The Microsoft Exchange IMAP4 service is ready. [TQBXADIAUABSADEAMAAwAEMAQQAwADAAMQAuAG4AYQBtAHAAcgBkADEAMAAuAHAAcgBvAGQALgBvAHUAdABsAG8AbwBrAC4AYwBvAG0A]"
    );
    let mut authed = false;
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).await.unwrap_or(0) == 0 {
            return;
        }
        let line = line.trim_end_matches(['\r', '\n']).to_owned();
        s.lines.lock().unwrap().push(line.clone());
        let (tag, rest) = line.split_once(' ').unwrap_or((&line, ""));
        let (cmd, args) = rest.split_once(' ').unwrap_or((rest, ""));
        let cmd = cmd.to_ascii_uppercase();
        if authed && s.disabled.load(Ordering::SeqCst) && cmd != "LOGOUT" {
            w!("{tag} BAD User is authenticated but not connected.");
            continue;
        }
        match cmd.as_str() {
            "CAPABILITY" => {
                w!("* CAPABILITY {EXCHANGE_CAPS}");
                w!("{tag} OK CAPABILITY completed.");
            }
            "AUTHENTICATE" => {
                let (mech, ir) = args.split_once(' ').unwrap_or((args, ""));
                if !mech.eq_ignore_ascii_case("XOAUTH2") {
                    w!("{tag} BAD Command Argument Error. 12");
                    continue;
                }
                let mut ir = ir.to_owned();
                if ir.is_empty() {
                    // without SASL-IR: initial response after "+"
                    w!("+ ");
                    let mut l = String::new();
                    if r.read_line(&mut l).await.unwrap_or(0) == 0 {
                        return;
                    }
                    ir = l.trim_end_matches(['\r', '\n']).to_owned();
                }
                let raw =
                    String::from_utf8_lossy(&STANDARD.decode(ir).unwrap_or_default()).into_owned();
                s.sasl.lock().unwrap().push(raw.clone());
                if !raw.ends_with(&format!("auth=Bearer {}\x01\x01", s.token)) {
                    w!("{tag} NO AUTHENTICATE failed.");
                    continue;
                }
                authed = true;
                w!("{tag} OK AUTHENTICATE completed.");
            }
            "ID" => {
                w!(r#"* ID ("name" "Microsoft.Exchange.Imap4.Imap4Server" "version" "15.20")"#);
                w!("{tag} OK ID completed.");
            }
            "ENABLE" => w!("{tag} BAD Command Error. 10"), // Exchange has no ENABLE
            "SELECT" | "EXAMINE" => {
                w!("* 0 EXISTS");
                w!("* 0 RECENT");
                w!(r"* FLAGS (\Seen \Answered \Flagged \Deleted \Draft $MDNSent)");
                w!("* OK [PERMANENTFLAGS ()] Permanent flags");
                w!("* OK [UIDVALIDITY 14] UIDVALIDITY value");
                w!("* OK [UIDNEXT 1] The next unique identifier value");
                w!("{tag} OK [READ-ONLY] {cmd} completed.");
            }
            "UNSELECT" => w!("{tag} OK UNSELECT completed."),
            "NOOP" => w!("{tag} OK NOOP completed."),
            "LOGOUT" => {
                w!("* BYE Microsoft Exchange Server IMAP4 server signing off.");
                w!("{tag} OK LOGOUT completed.");
                return;
            }
            _ => w!("{tag} BAD Command Argument Error. 11"), // UID FETCH ... X-GUID and the rest
        }
    }
}

async fn serve_smtp(c: TcpStream, s: &Shared) {
    let (r, mut w) = c.into_split();
    let mut r = BufReader::new(r);
    macro_rules! w {
        ($($a:tt)*) => {
            if w.write_all(format!("{}\r\n", format!($($a)*)).as_bytes()).await.is_err() { return; }
        };
    }
    w!("220 SN4PR0201CA0012.outlook.office365.com Microsoft ESMTP MAIL Service ready");
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).await.unwrap_or(0) == 0 {
            return;
        }
        let line = line.trim_end_matches(['\r', '\n']).to_owned();
        let (verb, args) = line.split_once(' ').unwrap_or((&line, ""));
        match verb.to_ascii_uppercase().as_str() {
            "EHLO" => {
                w!("250-SN4PR0201CA0012.outlook.office365.com Hello [192.0.2.1]");
                w!("250-SIZE 157286400");
                w!("250-8BITMIME");
                w!("250-AUTH LOGIN XOAUTH2");
                w!("250 SMTPUTF8");
            }
            "AUTH" => {
                let (mech, ir) = args.split_once(' ').unwrap_or((args, ""));
                if !mech.eq_ignore_ascii_case("XOAUTH2") {
                    w!("504 5.7.4 Unrecognized authentication type");
                    continue;
                }
                let mut ir = ir.to_owned();
                if ir.is_empty() {
                    // two-step form
                    w!("334 ");
                    let mut l = String::new();
                    let _ = r.read_line(&mut l).await;
                    ir = l.trim_end_matches(['\r', '\n']).to_owned();
                }
                let raw =
                    String::from_utf8_lossy(&STANDARD.decode(ir).unwrap_or_default()).into_owned();
                s.sasl.lock().unwrap().push(raw.clone());
                if s.disabled.load(Ordering::SeqCst) {
                    w!(
                        "535 5.7.139 Authentication unsuccessful, SmtpClientAuthentication is disabled for the Tenant. Visit https://aka.ms/smtp_auth_disabled for more information."
                    );
                } else if !raw.ends_with(&format!("auth=Bearer {}\x01\x01", s.token)) {
                    w!(
                        "535 5.7.3 Authentication unsuccessful [SN4PR0201CA0012.namprd02.prod.outlook.com]"
                    );
                } else {
                    w!("235 2.7.0 Authentication successful");
                }
            }
            "QUIT" => {
                w!("221 2.0.0 Service closing transmission channel");
                return;
            }
            _ => w!("500 5.3.3 Unrecognized command"),
        }
    }
}
