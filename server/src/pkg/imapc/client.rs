use std::collections::HashSet;
use std::io;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use super::mailbox::Mailbox;
use super::utf7::encode_mailbox;
use super::wire::{self, LiteralSink, Response, Stream, Value};
use crate::pkg::netx::{self, Conn, Dial};

/// TLS modes of a connection, as stored in the upstream settings.
pub const TLS_IMPLICIT: &str = "tls";
pub const TLS_STARTTLS: &str = "starttls";
pub const TLS_NONE: &str = "plain";

/// How the connection is secured.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TlsMode {
    /// TLS from the first byte (port 993).
    #[default]
    Implicit,
    /// Plaintext, then STARTTLS (required).
    StartTls,
    /// No TLS; only for tests and trusted networks.
    None,
}

impl TlsMode {
    /// Maps a stored setting: [`TLS_IMPLICIT`], [`TLS_STARTTLS`], anything else
    /// is plaintext.
    pub fn parse(s: &str) -> Self {
        match s {
            TLS_IMPLICIT => Self::Implicit,
            TLS_STARTTLS => Self::StartTls,
            _ => Self::None,
        }
    }
}

/// Receives untagged responses; see [`Options::unsolicited`].
pub type UnsolicitedFn = dyn Fn(&Response) + Send + Sync;
/// Called with each command name; see [`Options::on_command`].
pub type OnCommandFn = dyn Fn(&str) + Send + Sync;
/// Receives the untagged responses of one command.
pub type HandleFn<'a> = dyn FnMut(&Response) + Send + 'a;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const LOGOUT_TIMEOUT: Duration = Duration::from_secs(5);
const READ_BUFFER: usize = 64 << 10;

/// Configure [`dial`].
#[derive(Clone, Default)]
pub struct Options {
    pub tls: TlsMode,
    /// `None` trusts the system roots (see `netx::tls`).
    pub tls_config: Option<Arc<rustls::ClientConfig>>,
    /// Bounds each command's wait for the server (not IDLE). Zero means 2 min.
    pub timeout: Duration,
    /// Receives the EXISTS / EXPUNGE / FETCH / VANISHED / STATUS / LIST / RECENT
    /// responses of any command, solicited or not. It runs inside the command
    /// and cannot call the client.
    pub unsolicited: Option<Arc<UnsolicitedFn>>,
    /// Called before each command is sent; the gateway counts upstream
    /// requests with it.
    pub on_command: Option<Arc<OnCommandFn>>,
    /// Closes the connection when cancelled (gateway shutdown).
    pub shutdown: Option<CancellationToken>,
}

/// A NO, BAD or BYE answer.
#[derive(Clone, Debug, Default, PartialEq, Eq, thiserror::Error)]
#[error("imap {command}: {status} {}{text}", code_prefix(.code))]
pub struct StatusError {
    pub command: String,
    /// NO, BAD, BYE
    pub status: String,
    /// The response code, e.g. AUTHENTICATIONFAILED, LIMIT, TRYCREATE.
    pub code: String,
    pub text: String,
}

fn code_prefix(code: &str) -> String {
    if code.is_empty() {
        String::new()
    } else {
        format!("[{code}] ")
    }
}

impl StatusError {
    pub(super) fn from_response(command: &str, resp: &Response) -> Self {
        Self {
            command: command.to_owned(),
            status: resp.typ.clone(),
            code: resp.code.clone(),
            text: resp.text.clone(),
        }
    }
}

/// An IMAP client failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Status(#[from] StatusError),
    /// The connection is gone.
    #[error("imapc: connection closed")]
    Closed,
    #[error("imapc: server has no IDLE")]
    IdleUnsupported,
    /// IDLE or a wait ended by its stop signal; the connection is still usable.
    #[error("imapc: stopped")]
    Cancelled,
    #[error("imapc: no answer within {0:?}")]
    Timeout(Duration),
    #[error("imapc: malformed server response: {0}")]
    Protocol(String),
    #[error("tls: {0}")]
    Tls(#[source] io::Error),
    #[error(transparent)]
    Dial(#[from] netx::Error),
    #[error("imapc: {0}")]
    Io(#[from] io::Error),
}

impl Error {
    /// The NO / BAD / BYE answer, if this is one.
    pub fn status(&self) -> Option<&StatusError> {
        match self {
            Self::Status(se) => Some(se),
            _ => None,
        }
    }

    /// Reports a lost connection: BYE, closed, I/O failure or timeout.
    pub fn is_conn_loss(&self) -> bool {
        match self {
            Self::Status(se) => se.status == "BYE",
            Self::Closed | Self::Io(_) | Self::Timeout(_) => true,
            _ => false,
        }
    }

    /// Reports errors after which the stream position is unknown.
    fn breaks_connection(&self) -> bool {
        match self {
            Self::Status(se) => se.status == "BYE",
            Self::IdleUnsupported | Self::Cancelled => false,
            _ => true,
        }
    }
}

/// An argument of [`Client::execute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Arg {
    /// Sent as is.
    Atom(String),
    /// Sent quoted, or as a literal when it holds CR, LF, NUL or 8-bit bytes.
    Str(String),
    /// A mailbox name, encoded as modified UTF-7 and quoted.
    Mailbox(String),
    /// Sent as a literal (LITERAL+ when available).
    Literal(Vec<u8>),
    /// A parenthesised list.
    List(Vec<Arg>),
    Num(u64),
}

impl Arg {
    pub fn atom(s: impl Into<String>) -> Self {
        Self::Atom(s.into())
    }

    pub fn mailbox(s: impl Into<String>) -> Self {
        Self::Mailbox(s.into())
    }
}

impl From<&str> for Arg {
    fn from(s: &str) -> Self {
        Self::Str(s.to_owned())
    }
}

impl From<String> for Arg {
    fn from(s: String) -> Self {
        Self::Str(s)
    }
}

impl From<u32> for Arg {
    fn from(n: u32) -> Self {
        Self::Num(u64::from(n))
    }
}

impl From<u64> for Arg {
    fn from(n: u64) -> Self {
        Self::Num(n)
    }
}

/// Closes a [`Client`] from another task.
#[derive(Clone, Debug)]
pub struct Closer(CancellationToken);

impl Closer {
    /// Drops the connection without LOGOUT. A running command ends with
    /// [`Error::Closed`].
    pub fn close(&self) {
        self.0.cancel();
    }

    pub fn is_closed(&self) -> bool {
        self.0.is_cancelled()
    }

    /// Completes once the client is closed.
    pub fn done(&self) -> WaitForCancellationFutureOwned {
        self.0.clone().cancelled_owned()
    }
}

/// Closes the client when a command future is dropped mid-exchange.
pub(super) struct CloseOnDrop(Option<CancellationToken>);

impl CloseOnDrop {
    pub(super) fn arm(token: CancellationToken) -> Self {
        Self(Some(token))
    }

    pub(super) fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if let Some(token) = self.0.take() {
            token.cancel();
        }
    }
}

static NO_CAPS: LazyLock<HashSet<String>> = LazyLock::new(HashSet::new);

/// One IMAP connection.
pub struct Client {
    stream: Option<Stream>,
    pub(super) opts: Options,
    tag_n: u64,
    caps: Option<HashSet<String>>,
    enabled: HashSet<String>,
    pub(super) closed: CancellationToken,
    pub(super) selected: Option<Mailbox>,
}

/// Connects with `dialer` (the upstream's `netx::Dialer`), reads the greeting
/// and, for [`TlsMode::StartTls`], upgrades. `addr` is `host:port`; the host is
/// the TLS server name.
pub async fn dial(dialer: &dyn Dial, addr: &str, mut opts: Options) -> Result<Client, Error> {
    if opts.timeout.is_zero() {
        opts.timeout = DEFAULT_TIMEOUT;
    }
    let (host, _) = netx::split_host_port(addr)?;
    let closed = opts
        .shutdown
        .as_ref()
        .map_or_else(CancellationToken::new, CancellationToken::child_token);
    let tls = opts.tls;
    let tls_config = opts.tls_config.clone();
    let setup = async {
        let mut conn = dialer.dial_context(addr).await?;
        if tls == TlsMode::Implicit {
            conn = handshake(conn, &host, tls_config.clone()).await?;
        }
        let mut c = Client::new(conn, opts, closed.clone());
        let greet = c.read(None).await?;
        if greet.typ == "BYE" {
            return Err(StatusError::from_response("greeting", &greet).into());
        }
        if greet.code == "CAPABILITY" {
            c.set_caps(&greet.code_args);
        }
        if tls == TlsMode::StartTls {
            c.start_tls(&host, tls_config).await?;
        }
        Ok(c)
    };
    tokio::select! {
        biased;
        () = closed.cancelled() => Err(Error::Closed),
        r = setup => r,
    }
}

async fn handshake(
    conn: Conn,
    host: &str,
    config: Option<Arc<rustls::ClientConfig>>,
) -> Result<Conn, Error> {
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, netx::tls::connect(conn, host, config)).await {
        Ok(Ok(conn)) => Ok(conn),
        Ok(Err(e)) => Err(Error::Tls(e)),
        Err(_) => Err(Error::Timeout(HANDSHAKE_TIMEOUT)),
    }
}

impl Client {
    fn new(conn: Conn, opts: Options, closed: CancellationToken) -> Self {
        Self {
            stream: Some(BufReader::with_capacity(READ_BUFFER, conn)),
            opts,
            tag_n: 0,
            caps: None,
            enabled: HashSet::new(),
            closed,
            selected: None,
        }
    }

    async fn start_tls(
        &mut self,
        host: &str,
        config: Option<Arc<rustls::ClientConfig>>,
    ) -> Result<(), Error> {
        self.execute("STARTTLS", None, &[]).await?;
        let stream = self.stream.take().ok_or(Error::Closed)?;
        let conn = handshake(stream.into_inner(), host, config).await?;
        self.stream = Some(BufReader::with_capacity(READ_BUFFER, conn));
        self.caps = None; // must be re-read after STARTTLS
        Ok(())
    }

    /// Drops the connection without LOGOUT.
    pub fn close(&mut self) {
        self.closed.cancel();
        self.stream = None;
    }

    /// A handle that closes this client from any task.
    pub fn closer(&self) -> Closer {
        Closer(self.closed.clone())
    }

    /// Completes once the client is closed.
    pub fn done(&self) -> WaitForCancellationFutureOwned {
        self.closed.clone().cancelled_owned()
    }

    pub fn is_closed(&self) -> bool {
        self.closed.is_cancelled() || self.stream.is_none()
    }

    /// Sends LOGOUT and closes.
    pub async fn logout(&mut self) {
        let _ = tokio::time::timeout(LOGOUT_TIMEOUT, self.execute("LOGOUT", None, &[])).await;
        self.close();
    }

    /// The server capabilities, asking for them when unknown.
    pub async fn caps(&mut self) -> Result<&HashSet<String>, Error> {
        if self.caps.is_none() {
            self.execute("CAPABILITY", None, &[]).await?;
        }
        Ok(self.caps.as_ref().unwrap_or(&NO_CAPS))
    }

    /// Reports a capability (upper-case name, e.g. "QRESYNC", "AUTH=PLAIN").
    /// Call [`Client::caps`] first.
    pub fn has(&self, cap: &str) -> bool {
        self.caps.as_ref().is_some_and(|c| c.contains(cap))
    }

    /// Reports whether ENABLE accepted the extension.
    pub fn enabled(&self, ext: &str) -> bool {
        self.enabled.contains(ext)
    }

    fn set_caps(&mut self, vals: &[Value]) {
        self.caps = Some(
            vals.iter()
                .map(|v| v.string().to_ascii_uppercase())
                .collect(),
        );
    }

    /// Sends one command and waits for its tagged answer. Untagged responses
    /// go to `handle` and, for mailbox events, to [`Options::unsolicited`]. A
    /// NO, BAD or BYE answer is [`Error::Status`].
    pub async fn execute(
        &mut self,
        name: &str,
        handle: Option<&mut HandleFn<'_>>,
        args: &[Arg],
    ) -> Result<Response, Error> {
        guarded!(self, self.run(name, handle, None, args))
    }

    /// [`Client::execute`] with literals of the answer streamed to `sink`.
    pub async fn execute_sink(
        &mut self,
        name: &str,
        handle: Option<&mut HandleFn<'_>>,
        sink: &mut (dyn LiteralSink + '_),
        args: &[Arg],
    ) -> Result<Response, Error> {
        guarded!(self, self.run(name, handle, Some(sink), args))
    }

    pub(super) fn check_open(&mut self) -> Result<(), Error> {
        if self.is_closed() {
            self.close();
            return Err(Error::Closed);
        }
        Ok(())
    }

    pub(super) fn settle<T>(&mut self, res: Result<T, Error>) -> Result<T, Error> {
        if let Err(e) = &res
            && e.breaks_connection()
        {
            self.close();
        }
        res
    }

    pub(super) fn next_tag(&mut self) -> String {
        self.tag_n += 1;
        format!("A{}", self.tag_n)
    }

    async fn run(
        &mut self,
        name: &str,
        mut handle: Option<&mut HandleFn<'_>>,
        mut sink: Option<&mut (dyn LiteralSink + '_)>,
        args: &[Arg],
    ) -> Result<Response, Error> {
        let tag = self.next_tag();
        if let Some(f) = &self.opts.on_command {
            f(name);
        }
        let segments = encode_command(self.caps.as_ref(), &tag, name, args);
        self.send(segments).await?;
        loop {
            let resp = self.read(sink.as_deref_mut()).await?;
            match resp.tag.as_str() {
                "+" => {
                    if name == "AUTHENTICATE" {
                        // SASL-IR answered with an error challenge (XOAUTH2): reply
                        // empty to get the tagged NO instead of waiting for a timeout.
                        self.write(b"\r\n").await?;
                    }
                    continue;
                }
                "*" => {
                    self.untagged(&resp, handle.as_deref_mut());
                    if resp.typ == "BYE" && name != "LOGOUT" {
                        self.close();
                        return Err(StatusError::from_response(name, &resp).into());
                    }
                    continue;
                }
                t if t != tag => continue,
                _ => {}
            }
            if resp.code == "CAPABILITY" {
                self.set_caps(&resp.code_args);
            }
            if resp.typ != "OK" {
                return Err(StatusError::from_response(name, &resp).into());
            }
            return Ok(resp);
        }
    }

    /// Writes the command; before each synchronising literal it waits for the
    /// server's "+".
    async fn send(&mut self, segments: Vec<Vec<u8>>) -> Result<(), Error> {
        let last = segments.len().saturating_sub(1);
        for (i, seg) in segments.into_iter().enumerate() {
            self.write(&seg).await?;
            if i < last {
                self.wait_continuation().await?;
            }
        }
        Ok(())
    }

    async fn wait_continuation(&mut self) -> Result<(), Error> {
        loop {
            let resp = self.read(None).await?;
            match resp.tag.as_str() {
                "+" => return Ok(()),
                "*" => self.untagged(&resp, None),
                _ => return Err(StatusError::from_response("literal", &resp).into()),
            }
        }
    }

    pub(super) async fn write(&mut self, buf: &[u8]) -> Result<(), Error> {
        let timeout = self.opts.timeout;
        let s = self.stream.as_mut().ok_or(Error::Closed)?;
        let io = async {
            s.write_all(buf).await?;
            s.flush().await
        };
        match tokio::time::timeout(timeout, io).await {
            Ok(res) => Ok(res?),
            Err(_) => Err(Error::Timeout(timeout)),
        }
    }

    /// Reads one response; the timeout restarts with every response, so a long
    /// FETCH times out on silence, not on size.
    pub(super) async fn read(
        &mut self,
        sink: Option<&mut (dyn LiteralSink + '_)>,
    ) -> Result<Response, Error> {
        let timeout = self.opts.timeout;
        self.read_within(timeout, sink).await
    }

    pub(super) async fn read_within(
        &mut self,
        timeout: Duration,
        sink: Option<&mut (dyn LiteralSink + '_)>,
    ) -> Result<Response, Error> {
        let s = self.stream.as_mut().ok_or(Error::Closed)?;
        match tokio::time::timeout(timeout, wire::read_response(s, sink)).await {
            Ok(res) => res,
            Err(_) => Err(Error::Timeout(timeout)),
        }
    }

    /// Waits until the server has sent something, without consuming it. It can
    /// be abandoned at any time without losing data.
    pub(super) async fn readable(&mut self) -> Result<(), Error> {
        use tokio::io::AsyncBufReadExt;
        let s = self.stream.as_mut().ok_or(Error::Closed)?;
        s.fill_buf().await?;
        Ok(())
    }

    pub(super) fn untagged(&mut self, resp: &Response, handle: Option<&mut HandleFn<'_>>) {
        match resp.typ.as_str() {
            "CAPABILITY" => self.set_caps(&resp.fields),
            "ENABLED" => {
                for v in &resp.fields {
                    self.enabled.insert(v.string().to_ascii_uppercase());
                }
            }
            "OK" if resp.code == "CAPABILITY" => self.set_caps(&resp.code_args),
            _ => {}
        }
        if let Some(mb) = &mut self.selected {
            mb.track(resp);
        }
        if let Some(h) = handle {
            h(resp);
        }
        if let Some(f) = &self.opts.unsolicited
            && is_event(resp)
        {
            f(resp);
        }
    }

    /// Signs in with LOGIN, or AUTHENTICATE PLAIN when LOGINDISABLED.
    pub async fn login(&mut self, user: &str, password: &str) -> Result<(), Error> {
        self.caps().await?;
        if self.has("LOGINDISABLED") {
            let ir = STANDARD.encode(format!("\0{user}\0{password}"));
            return self.authenticate("PLAIN", &ir).await;
        }
        let res = self
            .execute("LOGIN", None, &[Arg::from(user), Arg::from(password)])
            .await
            .map(drop);
        self.after_auth(res).await
    }

    /// Signs in with AUTHENTICATE XOAUTH2 (Gmail, Microsoft).
    pub async fn login_xoauth2(&mut self, user: &str, access_token: &str) -> Result<(), Error> {
        self.caps().await?;
        let ir = STANDARD.encode(format!("user={user}\x01auth=Bearer {access_token}\x01\x01"));
        self.authenticate("XOAUTH2", &ir).await
    }

    async fn authenticate(&mut self, mech: &str, ir: &str) -> Result<(), Error> {
        let res = if self.has("SASL-IR") {
            self.execute("AUTHENTICATE", None, &[Arg::atom(mech), Arg::atom(ir)])
                .await
                .map(drop)
        } else {
            guarded!(self, self.run_authenticate_continued(mech, ir))
        };
        self.after_auth(res).await
    }

    /// Sends the initial response after the server's "+". An error challenge
    /// (XOAUTH2 failure details) is answered with an empty line.
    async fn run_authenticate_continued(&mut self, mech: &str, ir: &str) -> Result<(), Error> {
        let tag = self.next_tag();
        self.write(format!("{tag} AUTHENTICATE {mech}\r\n").as_bytes())
            .await?;
        let mut sent = false;
        loop {
            let resp = self.read(None).await?;
            match resp.tag.as_str() {
                "+" => {
                    let line = if sent { "" } else { ir };
                    sent = true;
                    self.write(format!("{line}\r\n").as_bytes()).await?;
                }
                "*" => self.untagged(&resp, None),
                t if t == tag => {
                    if resp.code == "CAPABILITY" {
                        self.set_caps(&resp.code_args);
                    }
                    if resp.typ != "OK" {
                        return Err(StatusError::from_response("AUTHENTICATE", &resp).into());
                    }
                    return Ok(());
                }
                _ => {}
            }
        }
    }

    /// Refreshes capabilities, which usually change after sign-in.
    async fn after_auth(&mut self, res: Result<(), Error>) -> Result<(), Error> {
        res?;
        self.caps = None;
        self.caps().await.map(drop)
    }

    /// Sends ENABLE for the extensions the server advertises.
    pub async fn enable(&mut self, exts: &[&str]) -> Result<(), Error> {
        let args: Vec<Arg> = exts
            .iter()
            .filter(|e| self.has(e))
            .map(|e| Arg::atom(*e))
            .collect();
        if args.is_empty() || !self.has("ENABLE") {
            return Ok(());
        }
        self.execute("ENABLE", None, &args).await.map(drop)
    }

    /// Sends NOOP, delivering pending events to [`Options::unsolicited`].
    pub async fn noop(&mut self) -> Result<(), Error> {
        self.execute("NOOP", None, &[]).await.map(drop)
    }

    /// Sends the client's ID when the server supports it (some providers
    /// require it). Errors are ignored.
    pub async fn id(&mut self, name: &str, version: &str) {
        if self.has("ID") {
            let list = Arg::List(vec![
                Arg::from("name"),
                Arg::from(name),
                Arg::from("version"),
                Arg::from(version),
            ]);
            let _ = self.execute("ID", None, &[list]).await;
        }
    }
}

fn is_event(r: &Response) -> bool {
    matches!(
        r.typ.as_str(),
        "EXISTS" | "EXPUNGE" | "FETCH" | "VANISHED" | "STATUS" | "LIST" | "RECENT"
    )
}

/// Serialises a command. The result is split before every synchronising
/// literal: each segment but the last ends with "{n}\r\n" and needs the
/// server's "+" before the next one is sent.
fn encode_command(
    caps: Option<&HashSet<String>>,
    tag: &str,
    name: &str,
    args: &[Arg],
) -> Vec<Vec<u8>> {
    let mut e = Encoder {
        caps,
        segments: Vec::new(),
        cur: Vec::new(),
    };
    e.cur.extend_from_slice(tag.as_bytes());
    e.cur.push(b' ');
    e.cur.extend_from_slice(name.as_bytes());
    for a in args {
        e.cur.push(b' ');
        e.arg(a);
    }
    e.cur.extend_from_slice(b"\r\n");
    e.segments.push(e.cur);
    e.segments
}

struct Encoder<'a> {
    caps: Option<&'a HashSet<String>>,
    segments: Vec<Vec<u8>>,
    cur: Vec<u8>,
}

impl Encoder<'_> {
    fn has(&self, cap: &str) -> bool {
        self.caps.is_some_and(|c| c.contains(cap))
    }

    fn arg(&mut self, a: &Arg) {
        match a {
            Arg::Atom(s) => self.cur.extend_from_slice(s.as_bytes()),
            Arg::Str(s) => self.string(s.as_bytes()),
            Arg::Mailbox(s) => self.string(encode_mailbox(s).as_bytes()),
            Arg::Literal(b) => self.literal(b),
            Arg::List(items) => {
                self.cur.push(b'(');
                for (i, x) in items.iter().enumerate() {
                    if i > 0 {
                        self.cur.push(b' ');
                    }
                    self.arg(x);
                }
                self.cur.push(b')');
            }
            Arg::Num(n) => self.cur.extend_from_slice(n.to_string().as_bytes()),
        }
    }

    /// Quoted, or a literal when `s` holds CR, LF, NUL or 8-bit bytes.
    fn string(&mut self, s: &[u8]) {
        if s.iter()
            .any(|&b| b == b'\r' || b == b'\n' || b >= 0x80 || b == 0)
        {
            self.literal(s);
            return;
        }
        self.cur.push(b'"');
        for &b in s {
            if b == b'"' || b == b'\\' {
                self.cur.push(b'\\');
            }
            self.cur.push(b);
        }
        self.cur.push(b'"');
    }

    fn literal(&mut self, b: &[u8]) {
        if self.has("LITERAL+") || self.has("LITERAL-") && b.len() <= 4096 {
            self.cur
                .extend_from_slice(format!("{{{}+}}\r\n", b.len()).as_bytes());
            self.cur.extend_from_slice(b);
            return;
        }
        self.cur
            .extend_from_slice(format!("{{{}}}\r\n", b.len()).as_bytes());
        self.segments.push(std::mem::take(&mut self.cur));
        self.cur.extend_from_slice(b);
    }
}
