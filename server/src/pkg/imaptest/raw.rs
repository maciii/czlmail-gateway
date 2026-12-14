use std::io;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// A line-level IMAP client for checking exact server replies, including
/// extensions imapc does not interpret. Literals in replies are inlined into
/// the response line.
pub struct Raw {
    r: BufReader<TcpStream>,
    tag: u32,
    pub greeting: String,
    /// Bounds every read and write; zero means 10 seconds.
    pub timeout: Duration,
}

/// Everything a server sent for one command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reply {
    /// "* ..." lines without the leading "* ", and "+ ..." lines as sent.
    pub untagged: Vec<String>,
    /// The tagged line without the tag, e.g. "OK [APPENDUID 7 3] done".
    pub status: String,
}

impl Reply {
    /// Reports whether the command completed with OK.
    pub fn ok(&self) -> bool {
        self.status.starts_with("OK")
    }

    /// The first untagged response containing `substr`, or "".
    pub fn find(&self, substr: &str) -> &str {
        self.untagged
            .iter()
            .find(|u| u.contains(substr))
            .map_or("", String::as_str)
    }
}

/// Connects to `addr` and reads the greeting.
pub async fn dial_raw(addr: &str) -> Raw {
    let conn = match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => panic!("imaptest: dial {addr}: {e}"),
        Err(_) => panic!("imaptest: dial {addr}: timeout"),
    };
    let mut c = Raw {
        r: BufReader::new(conn),
        tag: 0,
        greeting: String::new(),
        timeout: Duration::ZERO,
    };
    match c.read_response().await {
        Ok(g) => c.greeting = g,
        Err(e) => panic!("imaptest: greeting from {addr}: {e}"),
    }
    c
}

impl Raw {
    /// Sends one command (without tag) and reads until its tagged reply.
    pub async fn cmd(&mut self, command: &str) -> Reply {
        let tag = self.next_tag();
        self.send(&format!("{tag} {command}")).await;
        self.read_until(&tag).await
    }

    /// [`Raw::cmd`] that panics unless the reply is OK.
    pub async fn must_ok(&mut self, command: &str) -> Reply {
        let rep = self.cmd(command).await;
        if !rep.ok() {
            panic!("imaptest: {command}: {}", rep.status);
        }
        rep
    }

    /// Sends `prefix` followed by `data` as a synchronising literal, then
    /// `suffix`, e.g. `cmd_literal(r"APPEND INBOX (\Seen)", raw, "")`.
    pub async fn cmd_literal(&mut self, prefix: &str, data: &[u8], suffix: &str) -> Reply {
        let tag = self.next_tag();
        self.send(&format!("{tag} {prefix} {{{}}}", data.len()))
            .await;
        let line = match self.read_response().await {
            Ok(l) => l,
            Err(e) => panic!("imaptest: {prefix}: {e}"),
        };
        if !line.starts_with('+') {
            let status = line
                .strip_prefix(&format!("{tag} "))
                .unwrap_or(&line)
                .to_owned();
            return Reply {
                untagged: Vec::new(),
                status,
            };
        }
        let mut buf = data.to_vec();
        buf.extend_from_slice(suffix.as_bytes());
        buf.extend_from_slice(b"\r\n");
        self.write(&buf).await;
        self.read_until(&tag).await
    }

    /// Writes one line; CRLF is added.
    pub async fn send(&mut self, line: &str) {
        self.write(format!("{line}\r\n").as_bytes()).await;
    }

    async fn write(&mut self, b: &[u8]) {
        let timeout = self.timeout();
        match tokio::time::timeout(timeout, self.r.get_mut().write_all(b)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => panic!("imaptest: write: {e}"),
            Err(_) => panic!("imaptest: write: timeout"),
        }
    }

    /// Reads one server response with literals inlined, without the final CRLF.
    pub async fn read_response(&mut self) -> io::Result<String> {
        self.read_response_within(self.timeout()).await
    }

    /// [`Raw::read_response`] with its own timeout, for waiting on IDLE pushes.
    pub async fn read_response_within(&mut self, d: Duration) -> io::Result<String> {
        match tokio::time::timeout(d, self.read_response_inner()).await {
            Ok(res) => res,
            Err(_) => Err(io::ErrorKind::TimedOut.into()),
        }
    }

    async fn read_response_inner(&mut self) -> io::Result<String> {
        let mut out = Vec::new();
        loop {
            let mut line = Vec::new();
            self.r.read_until(b'\n', &mut line).await?;
            if line.last() != Some(&b'\n') {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            while matches!(line.last(), Some(b'\r' | b'\n')) {
                line.pop();
            }
            out.extend_from_slice(&line);
            let Some(n) = literal_suffix(&line) else {
                return Ok(String::from_utf8_lossy(&out).into_owned());
            };
            out.extend_from_slice(b"\r\n");
            let mut buf = vec![0u8; n];
            self.r.read_exact(&mut buf).await?;
            out.extend_from_slice(&buf);
        }
    }

    async fn read_until(&mut self, tag: &str) -> Reply {
        let mut rep = Reply::default();
        let prefix = format!("{tag} ");
        loop {
            let line = match self.read_response().await {
                Ok(l) => l,
                Err(e) => panic!("imaptest: waiting for {tag}: {e} (got {:?})", rep.untagged),
            };
            if let Some(status) = line.strip_prefix(&prefix) {
                rep.status = status.to_owned();
                return rep;
            }
            match line.strip_prefix("* ") {
                Some(u) => rep.untagged.push(u.to_owned()),
                None => rep.untagged.push(line),
            }
        }
    }

    fn next_tag(&mut self) -> String {
        self.tag += 1;
        format!("t{}", self.tag)
    }

    fn timeout(&self) -> Duration {
        if self.timeout.is_zero() {
            DEFAULT_TIMEOUT
        } else {
            self.timeout
        }
    }
}

/// The size of a `{n}` or `{n+}` literal announced at the end of `line`.
fn literal_suffix(line: &[u8]) -> Option<usize> {
    let inner = line.strip_suffix(b"}")?;
    let inner = inner.strip_suffix(b"+").unwrap_or(inner);
    let open = inner.iter().rposition(|&b| b == b'{')?;
    let digits = inner.get(open + 1..)?;
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}
