//! SMTP submission over the upstream's dialer: EHLO, STARTTLS or implicit TLS,
//! AUTH PLAIN / LOGIN / XOAUTH2 (or none, for relays), and one transaction with
//! an explicit envelope. A small client rather than a library: a refused
//! recipient must not end the transaction before the others are tried, the
//! connection comes from `netx` (SOCKS5), and the reply codes are classified
//! like the IMAP answers.

use std::collections::HashMap;
use std::io;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use super::Upstream;
use crate::pkg::{imapc, netx};
use crate::service::upstream::{
    Config, DeliveryResult, Error, Outgoing, RecipientResult, STAGE_CONNECT, STAGE_DATA,
    STAGE_MAIL, STAGE_RCPT, SendError, Sender, SmtpReply, classify, smtp_code,
};

/// Bounds connecting and signing in for a send, and each reply or write after it.
pub(super) const SEND_TIMEOUT: Duration = Duration::from_secs(120);
/// Bounds each reply while connecting and signing in.
const DIAL_TIMEOUT: Duration = Duration::from_secs(120);
/// Bounds QUIT after a delivered message; its outcome does not matter.
const QUIT_TIMEOUT: Duration = Duration::from_secs(10);
/// The message data is written in pieces of this size, each within the client's
/// timeout, so a slow but moving upload is not cut.
const DATA_CHUNK: usize = 64 << 10;

/// The timeouts of a send. As in Go, only connecting and signing in have an overall
/// deadline; the transaction after it may take as long as the server keeps
/// answering, each reply and each piece of the upload within `io`.
#[derive(Clone, Copy, Debug)]
pub struct SmtpTimeouts {
    /// Connect, greeting, EHLO, TLS and AUTH together.
    pub sign_in: Duration,
    /// Each reply and each write of the transaction.
    pub io: Duration,
    pub quit: Duration,
}

impl Default for SmtpTimeouts {
    fn default() -> Self {
        Self {
            sign_in: SEND_TIMEOUT,
            io: SEND_TIMEOUT,
            quit: QUIT_TIMEOUT,
        }
    }
}

/// An SMTP client failure other than a reply.
#[derive(Debug, thiserror::Error)]
pub enum SmtpError {
    #[error("{0}")]
    Reply(#[source] SmtpReply),
    #[error("smtp: {0}")]
    Io(#[source] io::Error),
    #[error("smtp: tls: {0}")]
    Tls(#[source] io::Error),
    #[error("smtp: no reply within {0:?}")]
    Timeout(Duration, #[source] tokio::time::error::Elapsed),
    #[error("smtp: {0}")]
    Dial(#[source] netx::Error),
    #[error("smtp: malformed reply {0:?}")]
    Malformed(String),
    #[error("server does not offer STARTTLS")]
    NoStartTls,
    #[error("no supported AUTH mechanism")]
    NoMechanism,
    #[error("no SMTP server configured")]
    NotConfigured,
    #[error("message is {size} bytes, the server accepts {limit}")]
    TooLarge { size: usize, limit: u64 },
}

impl From<io::Error> for SmtpError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// One SMTP session.
pub struct SmtpClient {
    stream: Option<BufReader<netx::Conn>>,
    host: String,
    ext: HashMap<String, String>,
    timeout: Duration,
}

impl SmtpClient {
    fn stream(&mut self) -> Result<&mut BufReader<netx::Conn>, SmtpError> {
        self.stream
            .as_mut()
            .ok_or_else(|| SmtpError::Io(io::ErrorKind::NotConnected.into()))
    }

    async fn write_line(&mut self, line: &str) -> Result<(), SmtpError> {
        let timeout = self.timeout;
        let s = self.stream()?;
        let io = async {
            s.write_all(line.as_bytes()).await?;
            s.write_all(b"\r\n").await?;
            s.flush().await
        };
        match tokio::time::timeout(timeout, io).await {
            Ok(r) => Ok(r?),
            Err(e) => Err(SmtpError::Timeout(timeout, e)),
        }
    }

    /// Reads one (possibly multi-line) reply: code and text, lines joined by "\n".
    async fn read_reply(&mut self) -> Result<(u16, String), SmtpError> {
        let timeout = self.timeout;
        let s = self.stream()?;
        let read = async {
            let mut code = 0u16;
            let mut msg = String::new();
            loop {
                let mut line = String::new();
                if s.read_line(&mut line).await? == 0 {
                    return Err(SmtpError::Io(io::ErrorKind::UnexpectedEof.into()));
                }
                let line = line.trim_end_matches(['\r', '\n']);
                let (num, rest) = (line.get(..3), line.get(3..).unwrap_or_default());
                let c = num
                    .and_then(|n| n.parse::<u16>().ok())
                    .filter(|c| (100..1000).contains(c))
                    .ok_or_else(|| SmtpError::Malformed(line.to_owned()))?;
                if code != 0 && c != code {
                    return Err(SmtpError::Malformed(line.to_owned()));
                }
                code = c;
                let (more, text) = match rest.as_bytes().first() {
                    Some(b'-') => (true, &rest[1..]),
                    Some(b' ') => (false, &rest[1..]),
                    None => (false, ""),
                    _ => return Err(SmtpError::Malformed(line.to_owned())),
                };
                if !msg.is_empty() {
                    msg.push('\n');
                }
                msg.push_str(text);
                if !more {
                    return Ok((code, msg));
                }
            }
        };
        match tokio::time::timeout(timeout, read).await {
            Ok(r) => r,
            Err(e) => Err(SmtpError::Timeout(timeout, e)),
        }
    }

    /// Sends a command and expects a reply code starting with `expect` (one
    /// or two digits, as net/textproto checks them).
    async fn cmd(&mut self, expect: u16, line: &str) -> Result<(u16, String), SmtpError> {
        self.write_line(line).await?;
        let (code, msg) = self.read_reply().await?;
        if !code_matches(code, expect) {
            return Err(SmtpError::Reply(SmtpReply { code, msg }));
        }
        Ok((code, msg))
    }

    async fn ehlo(&mut self) -> Result<(), SmtpError> {
        let msg = match self.cmd(250, "EHLO czlmail-gateway").await {
            Ok((_, msg)) => msg,
            Err(SmtpError::Reply(_)) => {
                self.cmd(250, "HELO czlmail-gateway").await?;
                self.ext.clear();
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        self.ext.clear();
        for line in msg.split('\n').skip(1) {
            let (k, v) = line.split_once(' ').unwrap_or((line, ""));
            self.ext.insert(k.to_ascii_uppercase(), v.to_owned());
        }
        Ok(())
    }

    /// The parameters of an EHLO extension, `None` when not offered.
    pub fn extension(&self, name: &str) -> Option<&str> {
        self.ext.get(&name.to_ascii_uppercase()).map(String::as_str)
    }

    async fn start_tls(&mut self) -> Result<(), SmtpError> {
        self.cmd(220, "STARTTLS").await?;
        let conn = self
            .stream
            .take()
            .ok_or(SmtpError::NoStartTls)?
            .into_inner();
        let conn = netx::tls::connect(conn, &self.host, None)
            .await
            .map_err(SmtpError::Tls)?;
        self.stream = Some(BufReader::new(conn));
        self.ehlo().await
    }

    /// AUTH as net/smtp runs it: initial response, then answers to 334
    /// challenges; a failure cancels with "*".
    async fn auth(&mut self, mech: Mech<'_>) -> Result<(), SmtpError> {
        let (name, ir) = mech.start();
        let first = match &ir {
            Some(r) => format!("AUTH {name} {}", STANDARD.encode(r)),
            None => format!("AUTH {name}"),
        };
        self.write_line(first.trim()).await?;
        loop {
            let (code, msg64) = self.read_reply().await?;
            let next = match code {
                334 => {
                    let challenge = STANDARD
                        .decode(msg64.trim())
                        .map_err(|_| SmtpError::Malformed(msg64.clone()));
                    match challenge {
                        Ok(ch) => Ok(mech.next(&ch, true)),
                        Err(e) => Err(e),
                    }
                }
                235 => Ok(mech.next(msg64.as_bytes(), false)),
                _ => Err(SmtpError::Reply(SmtpReply { code, msg: msg64 })),
            };
            let resp = match next {
                Ok(r) => r,
                Err(e) => {
                    let _ = self.write_line("*").await;
                    let _ = self.read_reply().await;
                    self.quit().await;
                    return Err(e);
                }
            };
            let Some(resp) = resp else { return Ok(()) };
            self.write_line(&STANDARD.encode(resp)).await?;
        }
    }

    /// MAIL FROM, with BODY=8BITMIME and SMTPUTF8 when offered.
    pub async fn mail(&mut self, from: &str) -> Result<(), SmtpError> {
        let mut cmd = format!("MAIL FROM:<{from}>");
        if self.ext.contains_key("8BITMIME") {
            cmd.push_str(" BODY=8BITMIME");
        }
        if self.ext.contains_key("SMTPUTF8") {
            cmd.push_str(" SMTPUTF8");
        }
        self.cmd(250, &cmd).await.map(drop)
    }

    pub async fn rcpt(&mut self, to: &str) -> Result<(), SmtpError> {
        self.cmd(25, &format!("RCPT TO:<{to}>")).await.map(drop)
    }

    /// DATA with dot-stuffing and CRLF line ends.
    pub async fn data(&mut self, raw: &[u8]) -> Result<(), SmtpError> {
        self.cmd(354, "DATA").await?;
        let mut out = Vec::with_capacity(raw.len() + raw.len() / 64 + 5);
        let mut bol = true;
        let mut prev_cr = false;
        for &b in raw {
            if bol && b == b'.' {
                out.push(b'.');
            }
            if b == b'\n' && !prev_cr {
                out.push(b'\r');
            }
            out.push(b);
            prev_cr = b == b'\r';
            bol = b == b'\n';
        }
        if !bol {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b".");
        let timeout = self.timeout;
        let s = self.stream()?;
        for chunk in out.chunks(DATA_CHUNK) {
            match tokio::time::timeout(timeout, s.write_all(chunk)).await {
                Ok(r) => r?,
                Err(e) => return Err(SmtpError::Timeout(timeout, e)),
            }
        }
        self.write_line("").await?;
        let (code, msg) = self.read_reply().await?;
        if code != 250 {
            return Err(SmtpError::Reply(SmtpReply { code, msg }));
        }
        Ok(())
    }

    pub async fn reset(&mut self) -> Result<(), SmtpError> {
        self.cmd(250, "RSET").await.map(drop)
    }

    /// Sends QUIT and closes.
    pub async fn quit(&mut self) {
        if self.stream.is_some() {
            let _ = self.cmd(221, "QUIT").await;
        }
        self.stream = None;
    }
}

/// net/textproto's expectCode: 25 accepts 250-259, 2 any 2xx.
fn code_matches(code: u16, expect: u16) -> bool {
    match expect {
        0 => true,
        e if e < 10 => code / 100 == e,
        e if e < 100 => code / 10 == e,
        e => code == e,
    }
}

enum Mech<'a> {
    Plain { user: &'a str, pass: &'a str },
    Login { user: &'a str, pass: &'a str },
    XOAuth2 { user: &'a str, token: String },
}

impl Mech<'_> {
    fn start(&self) -> (&'static str, Option<Vec<u8>>) {
        match self {
            // AUTH PLAIN without net/smtp's refusal of plaintext connections:
            // the operator chose the TLS mode explicitly (plain only for
            // trusted networks).
            Self::Plain { user, pass } => ("PLAIN", Some(format!("\0{user}\0{pass}").into_bytes())),
            Self::Login { .. } => ("LOGIN", None),
            Self::XOAuth2 { user, token } => (
                "XOAUTH2",
                Some(format!("user={user}\x01auth=Bearer {token}\x01\x01").into_bytes()),
            ),
        }
    }

    fn next(&self, from_server: &[u8], more: bool) -> Option<Vec<u8>> {
        if !more {
            return None;
        }
        match self {
            Self::Plain { .. } => None,
            Self::Login { user, pass } => {
                if String::from_utf8_lossy(from_server)
                    .to_lowercase()
                    .contains("user")
                {
                    Some(user.as_bytes().to_vec())
                } else {
                    Some(pass.as_bytes().to_vec())
                }
            }
            // An error challenge: reply empty to get the final status.
            Self::XOAuth2 { .. } => Some(Vec::new()),
        }
    }
}

/// Connects to `cfg`'s SMTP server through its dialer, says EHLO, upgrades to
/// TLS as configured and authenticates. It returns the client and the AUTH
/// mechanisms offered (also with an error, when the server got that far).
pub async fn dial_smtp(cfg: &Config) -> (Result<SmtpClient, Error>, Vec<String>) {
    let mut mechs = Vec::new();
    let res = dial_smtp_inner(cfg, &mut mechs).await;
    (res, mechs)
}

async fn dial_smtp_inner(cfg: &Config, mechs: &mut Vec<String>) -> Result<SmtpClient, Error> {
    let ep = &cfg.smtp;
    let addr = netx::join_host_port(&ep.host, &ep.port.to_string());
    let conn = cfg
        .dialer
        .dial_context(&addr)
        .await
        .map_err(|e| classify("smtp connect", SmtpError::Dial(e)))?;
    let conn = if ep.tls == imapc::TLS_IMPLICIT {
        match tokio::time::timeout(DIAL_TIMEOUT, netx::tls::connect(conn, &ep.host, None)).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => return Err(classify("smtp tls", SmtpError::Tls(e))),
            Err(e) => return Err(classify("smtp tls", SmtpError::Timeout(DIAL_TIMEOUT, e))),
        }
    } else {
        conn
    };
    let mut c = SmtpClient {
        stream: Some(BufReader::new(conn)),
        host: ep.host.clone(),
        ext: HashMap::new(),
        timeout: DIAL_TIMEOUT,
    };
    match c.read_reply().await {
        Ok((220, _)) => {}
        Ok((code, msg)) => {
            return Err(classify(
                "smtp greeting",
                SmtpError::Reply(SmtpReply { code, msg }),
            ));
        }
        Err(e) => return Err(classify("smtp greeting", e)),
    }
    c.ehlo().await.map_err(|e| classify("smtp ehlo", e))?;
    if ep.tls == imapc::TLS_STARTTLS {
        if c.extension("STARTTLS").is_none() {
            return Err(classify("smtp starttls", SmtpError::NoStartTls));
        }
        c.start_tls()
            .await
            .map_err(|e| classify("smtp starttls", e))?;
    }
    *mechs = c
        .extension("AUTH")
        .unwrap_or_default()
        .to_uppercase()
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let (user, pass) = if ep.username.is_empty() {
        (cfg.imap.username.as_str(), cfg.imap.password.as_str())
    } else {
        (ep.username.as_str(), ep.password.as_str())
    };
    let mech = if let Some(access_token) = &cfg.access_token {
        let token = access_token().await?;
        Mech::XOAuth2 { user, token }
    } else if mechs.iter().any(|m| m == "PLAIN") {
        Mech::Plain { user, pass }
    } else if mechs.iter().any(|m| m == "LOGIN") {
        Mech::Login { user, pass }
    } else if mechs.is_empty() {
        return Ok(c); // no AUTH offered: relay without authentication
    } else {
        c.quit().await;
        return Err(classify("smtp auth", SmtpError::NoMechanism));
    };
    c.auth(mech).await.map_err(|e| classify("smtp auth", e))?;
    c.timeout = SEND_TIMEOUT;
    Ok(c)
}

fn stage_error(stage: &'static str, err: Option<SmtpError>) -> SendError {
    let mut se = SendError {
        stage,
        ..SendError::default()
    };
    if let Some(e) = err {
        (se.code, se.reply) = smtp_code(&e);
        se.err = Some(Box::new(e));
    }
    se
}

async fn transact(c: &mut SmtpClient, msg: &Outgoing) -> Result<DeliveryResult, SendError> {
    if let Some(limit) = c
        .extension("SIZE")
        .and_then(|p| p.trim().parse::<u64>().ok())
        && limit > 0
        && msg.raw.len() as u64 > limit
    {
        return Err(SendError {
            stage: STAGE_MAIL,
            code: 552,
            reply: SmtpError::TooLarge {
                size: msg.raw.len(),
                limit,
            }
            .to_string(),
            ..SendError::default()
        });
    }
    c.mail(&msg.mail_from)
        .await
        .map_err(|e| stage_error(STAGE_MAIL, Some(e)))?;
    let mut res = DeliveryResult::default();
    let mut rejected: HashMap<String, RecipientResult> = HashMap::new();
    let mut temporary: Option<SmtpError> = None;
    for rcpt in &msg.rcpt_to {
        let err = match c.rcpt(rcpt).await {
            Ok(()) => {
                res.recipients.insert(
                    rcpt.clone(),
                    RecipientResult {
                        accepted: true,
                        code: 250,
                        reply: String::new(),
                    },
                );
                continue;
            }
            Err(e) => e,
        };
        let (code, reply) = smtp_code(&err);
        if code >= 500 {
            rejected.insert(
                rcpt.clone(),
                RecipientResult {
                    accepted: false,
                    code,
                    reply,
                },
            );
        } else if code >= 400 {
            temporary.get_or_insert(err);
            res.recipients.insert(
                rcpt.clone(),
                RecipientResult {
                    accepted: false,
                    code,
                    reply,
                },
            );
        } else {
            return Err(stage_error(STAGE_RCPT, Some(err))); // the connection broke
        }
    }
    if !rejected.is_empty() || temporary.is_some() {
        let _ = c.reset().await;
        let mut se = stage_error(STAGE_RCPT, temporary);
        if let Some(r) = rejected.values().next() {
            se.code = r.code;
            se.reply.clone_from(&r.reply);
        }
        se.rejected = rejected;
        return Err(se);
    }
    c.data(&msg.raw)
        .await
        .map_err(|e| stage_error(STAGE_DATA, Some(e)))?;
    res.reply = "250".into();
    Ok(res)
}

impl Upstream {
    /// Delivers a message over the upstream's SMTP server (through its proxy).
    /// Every permanent RCPT refusal aborts the transaction before DATA, so a
    /// message either reaches every recipient or none.
    pub(super) async fn send_smtp(&self, msg: &Outgoing) -> Result<DeliveryResult, SendError> {
        if self.cfg.smtp.host.is_empty() {
            return Err(SendError {
                stage: STAGE_CONNECT,
                err: Some(Box::new(SmtpError::NotConfigured)),
                ..SendError::default()
            });
        }
        let t = self.opts.smtp_timeouts;
        let mut c = match tokio::time::timeout(t.sign_in, dial_smtp(&self.cfg)).await {
            Ok((Ok(c), _)) => c,
            Ok((Err(e), _)) => {
                let (code, reply) = smtp_code(&e);
                return Err(SendError {
                    stage: STAGE_CONNECT,
                    code,
                    reply,
                    err: Some(Box::new(e)),
                    ..SendError::default()
                });
            }
            Err(e) => {
                return Err(SendError {
                    stage: STAGE_CONNECT,
                    err: Some(Box::new(SmtpError::Timeout(t.sign_in, e))),
                    ..SendError::default()
                });
            }
        };
        c.timeout = t.io;
        let res = transact(&mut c, msg).await;
        match &res {
            Ok(_) => {
                // The message is delivered; a slow or failed QUIT changes nothing.
                let _ = tokio::time::timeout(t.quit, c.quit()).await;
                tracing::info!(account = %self.cfg.account_id, email = %msg.email_id, recipients = msg.rcpt_to.len(), "smtp send accepted");
            }
            Err(e) => {
                tracing::warn!(account = %self.cfg.account_id, email = %msg.email_id, err = %e, "smtp send failed");
            }
        }
        res
    }
}

#[async_trait]
impl Sender for Upstream {
    async fn send(&self, msg: &Outgoing) -> Result<DeliveryResult, SendError> {
        self.send_smtp(msg).await
    }
}
