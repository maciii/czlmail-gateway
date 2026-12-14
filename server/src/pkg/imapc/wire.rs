//! Response parsing: every server response is read into a generic value tree
//! first and interpreted afterwards, so extensions the client does not know
//! never break the connection.

use std::io;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, BufReader};

use super::Error;
use crate::pkg::netx::Conn;

/// The buffered connection of a client.
pub(crate) type Stream = BufReader<Conn>;

/// The type of a parsed IMAP value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    #[default]
    Atom,
    /// An atom made of digits; its text is kept in `bytes` too.
    Number,
    /// A quoted string or literal.
    String,
    List,
    Nil,
}

/// One token of a server response.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Value {
    pub kind: Kind,
    /// The text of an atom, number or string, as sent (literals may be 8-bit).
    pub bytes: Vec<u8>,
    pub num: u64,
    pub list: Vec<Value>,
    /// A literal that went to a [`LiteralSink`] instead of `bytes`.
    pub streamed: bool,
}

impl Value {
    /// Reports whether the value is the atom `s` (case-insensitive).
    pub fn is_atom(&self, s: &str) -> bool {
        self.kind == Kind::Atom && self.bytes.eq_ignore_ascii_case(s.as_bytes())
    }

    /// The text of an atom, number or string; "" for NIL and lists. Invalid
    /// UTF-8 is replaced.
    pub fn string(&self) -> String {
        String::from_utf8_lossy(self.as_bytes()).into_owned()
    }

    /// The raw text of an atom, number or string; empty for NIL and lists.
    pub fn as_bytes(&self) -> &[u8] {
        match self.kind {
            Kind::List | Kind::Nil => &[],
            _ => &self.bytes,
        }
    }
}

/// One server response, with literals inlined.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Response {
    /// "*" for untagged data, "+" for a continuation request, else the command tag.
    pub tag: String,
    /// The number of "* 12 EXISTS" style responses; `has_num` tells it is set.
    pub num: u32,
    pub has_num: bool,
    /// Upper-case: OK NO BAD BYE PREAUTH CAPABILITY LIST STATUS FETCH EXISTS ...
    pub typ: String,
    /// The response code of a status response: "[UIDNEXT 5]".
    pub code: String,
    pub code_args: Vec<Value>,
    /// The human text of a status response.
    pub text: String,
    /// The parsed values after `typ`, for data responses.
    pub fields: Vec<Value>,
}

impl Response {
    fn is_status(&self) -> bool {
        matches!(self.typ.as_str(), "OK" | "NO" | "BAD" | "BYE" | "PREAUTH")
    }
}

/// Lets a command stream a large literal (a message body) instead of holding it
/// in memory.
pub trait LiteralSink: Send {
    /// Called for each literal of the answer with its size; `None` keeps the
    /// literal in [`Value::bytes`].
    fn open(&mut self, size: u64) -> Option<&mut (dyn AsyncWrite + Unpin + Send)>;
}

/// Bounds literals held in memory; bigger ones need a sink.
const MAX_INLINE_LITERAL: u64 = 64 << 20;

fn proto_err(msg: impl Into<String>) -> Error {
    Error::Protocol(msg.into())
}

fn eof() -> Error {
    Error::Io(io::ErrorKind::UnexpectedEof.into())
}

/// Reads one complete response.
pub(crate) async fn read_response(
    s: &mut Stream,
    sink: Option<&mut (dyn LiteralSink + '_)>,
) -> Result<Response, Error> {
    Reader { s, sink }.read_response().await
}

struct Reader<'a, 'b, 'c> {
    s: &'a mut Stream,
    sink: Option<&'b mut (dyn LiteralSink + 'c)>,
}

impl Reader<'_, '_, '_> {
    async fn peek(&mut self) -> Result<u8, Error> {
        let buf = self.s.fill_buf().await?;
        buf.first().copied().ok_or_else(eof)
    }

    fn skip(&mut self) {
        self.s.consume(1);
    }

    async fn read_byte(&mut self) -> Result<u8, Error> {
        let b = self.peek().await?;
        self.skip();
        Ok(b)
    }

    async fn read_response(&mut self) -> Result<Response, Error> {
        let tag = self.read_until_sp().await?;
        let mut resp = Response {
            tag,
            ..Response::default()
        };
        if resp.tag == "+" {
            resp.text = self.read_line().await?;
            return Ok(resp);
        }
        let mut word = self.read_until_sp().await?;
        if resp.tag == "*"
            && let Some(n) = parse_u32(&word)
        {
            resp.num = n;
            resp.has_num = true;
            word = self.read_until_sp().await?;
        }
        resp.typ = word.to_ascii_uppercase();
        if resp.is_status() {
            self.read_status_rest(&mut resp).await?;
        } else {
            resp.fields = self.read_values().await?;
        }
        Ok(resp)
    }

    /// Reads a word ending at a space or the end of the line. At the end of the
    /// line the CRLF is left in place for the caller.
    async fn read_until_sp(&mut self) -> Result<String, Error> {
        let mut out = Vec::new();
        loop {
            match self.peek().await? {
                b' ' => {
                    self.skip();
                    break;
                }
                b'\r' | b'\n' => break,
                b => {
                    self.skip();
                    out.push(b);
                }
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    async fn read_line(&mut self) -> Result<String, Error> {
        let mut line = Vec::new();
        self.s.read_until(b'\n', &mut line).await?;
        if line.last() != Some(&b'\n') {
            return Err(eof());
        }
        while matches!(line.last(), Some(b'\r' | b'\n')) {
            line.pop();
        }
        Ok(String::from_utf8_lossy(&line).into_owned())
    }

    /// Parses "[CODE args] text" up to the end of the line.
    async fn read_status_rest(&mut self, resp: &mut Response) -> Result<(), Error> {
        if self.peek().await? == b'[' {
            self.skip();
            resp.code = self.read_code_atom().await?.to_ascii_uppercase();
            loop {
                self.skip_spaces().await;
                match self.peek().await? {
                    b']' => {
                        self.skip();
                        break;
                    }
                    b'\r' | b'\n' => break, // unterminated code: tolerate
                    _ => {
                        let v = self.read_value(true).await?;
                        resp.code_args.push(v);
                    }
                }
            }
            self.skip_spaces().await;
        }
        resp.text = self.read_line().await?;
        Ok(())
    }

    async fn read_code_atom(&mut self) -> Result<String, Error> {
        let mut out = Vec::new();
        loop {
            match self.peek().await? {
                b' ' | b']' | b'\r' | b'\n' => break,
                b => {
                    self.skip();
                    out.push(b);
                }
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    async fn skip_spaces(&mut self) {
        while let Ok(b' ') = self.peek().await {
            self.skip();
        }
    }

    /// Reads values to the end of the line and consumes the CRLF.
    async fn read_values(&mut self) -> Result<Vec<Value>, Error> {
        let mut out = Vec::new();
        loop {
            self.skip_spaces().await;
            if matches!(self.peek().await?, b'\r' | b'\n') {
                self.read_line().await?;
                return Ok(out);
            }
            out.push(self.read_value(false).await?);
        }
    }

    /// Reads one value. `in_code` stops atoms at ']' (response codes).
    async fn read_value(&mut self, in_code: bool) -> Result<Value, Error> {
        match self.peek().await? {
            b'(' => {
                self.skip();
                Box::pin(self.read_list(in_code)).await
            }
            b'"' => {
                self.skip();
                Ok(Value {
                    kind: Kind::String,
                    bytes: self.read_quoted().await?,
                    ..Value::default()
                })
            }
            b'{' => self.read_literal().await,
            _ => {
                let atom = self.read_atom(in_code).await?;
                if atom.is_empty() {
                    let c = self.read_byte().await?;
                    return Err(proto_err(format!("unexpected {:?}", char::from(c))));
                }
                if atom.eq_ignore_ascii_case(b"NIL") {
                    return Ok(Value {
                        kind: Kind::Nil,
                        ..Value::default()
                    });
                }
                if let Some(n) = parse_u64(&atom) {
                    return Ok(Value {
                        kind: Kind::Number,
                        num: n,
                        bytes: atom,
                        ..Value::default()
                    });
                }
                Ok(Value {
                    kind: Kind::Atom,
                    bytes: atom,
                    ..Value::default()
                })
            }
        }
    }

    async fn read_list(&mut self, in_code: bool) -> Result<Value, Error> {
        let mut list = Vec::new();
        loop {
            self.skip_spaces().await;
            match self.peek().await? {
                b')' => {
                    self.skip();
                    return Ok(Value {
                        kind: Kind::List,
                        list,
                        ..Value::default()
                    });
                }
                b'\r' | b'\n' => return Err(proto_err("unterminated list")),
                _ => list.push(self.read_value(in_code).await?),
            }
        }
    }

    async fn read_quoted(&mut self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        loop {
            match self.read_byte().await? {
                b'"' => return Ok(out),
                b'\\' => out.push(self.read_byte().await?),
                b'\r' | b'\n' => return Err(proto_err("newline in quoted string")),
                b => out.push(b),
            }
        }
    }

    async fn read_literal(&mut self) -> Result<Value, Error> {
        self.skip(); // {
        let mut digits = Vec::new();
        loop {
            match self.read_byte().await? {
                b'}' => break,
                b'+' | b'~' => {}
                b => digits.push(b),
            }
        }
        self.read_line().await?;
        let n = parse_u64(&digits).ok_or_else(|| {
            proto_err(format!(
                "bad literal size {:?}",
                String::from_utf8_lossy(&digits)
            ))
        })?;
        if let Some(w) = self.sink.as_deref_mut().and_then(|sink| sink.open(n)) {
            let copied = tokio::io::copy(&mut (&mut *self.s).take(n), w).await?;
            if copied < n {
                return Err(eof());
            }
            return Ok(Value {
                kind: Kind::String,
                streamed: true,
                ..Value::default()
            });
        }
        if n > MAX_INLINE_LITERAL {
            return Err(proto_err(format!("literal of {n} bytes too large")));
        }
        let len = usize::try_from(n).map_err(|_| proto_err("literal too large"))?;
        let mut buf = vec![0u8; len];
        self.s.read_exact(&mut buf).await?;
        Ok(Value {
            kind: Kind::String,
            bytes: buf,
            ..Value::default()
        })
    }

    /// Reads an atom. A "[...]" segment is taken whole, spaces included, so
    /// BODY[HEADER.FIELDS (REFERENCES)]<0> is one atom; so is a "<origin>" suffix.
    async fn read_atom(&mut self, in_code: bool) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        loop {
            let c = self.peek().await?;
            match c {
                b'[' if !in_code => {
                    self.skip();
                    out.push(c);
                    let mut depth = 1;
                    while depth > 0 {
                        let c = self.read_byte().await?;
                        match c {
                            b'\r' | b'\n' => return Err(proto_err("unterminated section")),
                            b'[' => depth += 1,
                            b']' => depth -= 1,
                            _ => {}
                        }
                        out.push(c);
                    }
                }
                b' ' | b'(' | b')' | b'{' | b'"' | b'\r' | b'\n' => return Ok(out),
                b']' if in_code => return Ok(out),
                _ => {
                    self.skip();
                    out.push(c);
                }
            }
        }
    }
}

/// Parses a decimal number the way Go's `strconv.ParseUint` does: digits only.
pub(crate) fn parse_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(s).ok()?.parse().ok()
}

fn parse_u32(s: &str) -> Option<u32> {
    u32::try_from(parse_u64(s.as_bytes())?).ok()
}
