use std::io;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

use super::session::{CmdError, bad};

const MAX_LITERAL: usize = 50 << 20;

/// One parsed IMAP argument.
#[derive(Clone, Debug, Default)]
pub(super) struct Token {
    pub(super) kind: TokKind,
    /// Atom text or string value.
    pub(super) s: Vec<u8>,
    /// For [`TokKind::List`].
    pub(super) list: Vec<Token>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum TokKind {
    #[default]
    Atom,
    /// Quoted or literal.
    String,
    List,
}

impl Token {
    pub(super) fn is_atom(&self, s: &str) -> bool {
        self.kind == TokKind::Atom && self.s.eq_ignore_ascii_case(s.as_bytes())
    }

    pub(super) fn text(&self) -> String {
        String::from_utf8_lossy(&self.s).into_owned()
    }
}

/// The size of a `{n}` or `{n+}` literal at the end of `line`, and whether it
/// is synchronising.
fn line_literal(line: &[u8]) -> Option<(&[u8], bool)> {
    let inner = line.strip_suffix(b"}")?;
    let (inner, plus) = match inner.strip_suffix(b"+") {
        Some(i) => (i, true),
        None => (inner, false),
    };
    let open = inner.iter().rposition(|&b| b == b'{')?;
    let digits = inner.get(open + 1..)?;
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some((digits, !plus))
}

/// Reads one command line including its literals. Before each synchronising
/// literal it sends "+ go ahead".
pub(super) async fn read_command<R, W>(r: &mut R, w: &mut W) -> io::Result<Vec<u8>>
where
    R: AsyncBufReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut buf = Vec::new();
    loop {
        let mut line = Vec::new();
        r.read_until(b'\n', &mut line).await?;
        if line.last() != Some(&b'\n') {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        while matches!(line.last(), Some(b'\r' | b'\n')) {
            line.pop();
        }
        buf.extend_from_slice(&line);
        let Some((digits, sync)) = line_literal(&line) else {
            return Ok(buf);
        };
        let n: usize = std::str::from_utf8(digits)
            .ok()
            .and_then(|d| d.parse().ok())
            .unwrap_or(usize::MAX);
        if n > MAX_LITERAL {
            return Err(io::Error::other("literal too large"));
        }
        if sync {
            w.write_all(b"+ go ahead\r\n").await?;
            w.flush().await?;
        }
        buf.extend_from_slice(b"\r\n");
        let start = buf.len();
        buf.resize(start + n, 0);
        if let Some(dst) = buf.get_mut(start..) {
            r.read_exact(dst).await?;
        }
    }
}

/// Tokenises a command line produced by [`read_command`].
pub(super) struct Parser<'a> {
    s: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    pub(super) fn new(s: &'a [u8]) -> Self {
        Self { s, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    pub(super) fn done(&mut self) -> bool {
        self.skip_space();
        self.pos >= self.s.len()
    }

    fn skip_space(&mut self) {
        while self.peek() == Some(b' ') {
            self.pos += 1;
        }
    }

    pub(super) fn next(&mut self) -> Result<Token, CmdError> {
        self.skip_space();
        let Some(c) = self.peek() else {
            return Err(bad("missing argument"));
        };
        match c {
            b'(' => {
                self.pos += 1;
                let mut list = Vec::new();
                loop {
                    self.skip_space();
                    match self.peek() {
                        None => return Err(bad("unclosed list")),
                        Some(b')') => {
                            self.pos += 1;
                            return Ok(Token {
                                kind: TokKind::List,
                                s: Vec::new(),
                                list,
                            });
                        }
                        Some(_) => list.push(self.next()?),
                    }
                }
            }
            b')' => Err(bad("unexpected )")),
            b'"' => {
                self.pos += 1;
                let mut b = Vec::new();
                while let Some(c) = self.peek() {
                    self.pos += 1;
                    match c {
                        b'\\' => {
                            if let Some(e) = self.peek() {
                                b.push(e);
                                self.pos += 1;
                            }
                        }
                        b'"' => {
                            return Ok(Token {
                                kind: TokKind::String,
                                s: b,
                                list: Vec::new(),
                            });
                        }
                        _ => b.push(c),
                    }
                }
                Err(bad("unclosed string"))
            }
            b'{' => {
                let rest = self.s.get(self.pos..).unwrap_or_default();
                let Some(end) = find(rest, b"}\r\n") else {
                    return Err(bad("bad literal"));
                };
                let digits = rest.get(1..end).unwrap_or_default();
                let digits = digits.strip_suffix(b"+").unwrap_or(digits);
                let n: usize = std::str::from_utf8(digits)
                    .ok()
                    .and_then(|d| d.parse().ok())
                    .ok_or_else(|| bad("bad literal"))?;
                let start = self.pos + end + 3;
                let Some(data) = self.s.get(start..start + n) else {
                    return Err(bad("short literal"));
                };
                self.pos = start + n;
                Ok(Token {
                    kind: TokKind::String,
                    s: data.to_vec(),
                    list: Vec::new(),
                })
            }
            _ => {
                let start = self.pos;
                let mut depth = 0i32;
                while let Some(c) = self.peek() {
                    if depth == 0 && matches!(c, b' ' | b'(' | b')') {
                        break;
                    }
                    match c {
                        b'[' => depth += 1,
                        b']' => depth -= 1,
                        _ => {}
                    }
                    self.pos += 1;
                }
                Ok(Token {
                    kind: TokKind::Atom,
                    s: self.s.get(start..self.pos).unwrap_or_default().to_vec(),
                    list: Vec::new(),
                })
            }
        }
    }

    /// Reads an astring.
    pub(super) fn str(&mut self) -> Result<String, CmdError> {
        let t = self.next()?;
        if t.kind == TokKind::List {
            return Err(bad("expected string"));
        }
        Ok(t.text())
    }

    /// Reads every remaining token.
    pub(super) fn all(&mut self) -> Result<Vec<Token>, CmdError> {
        let mut out = Vec::new();
        while !self.done() {
            out.push(self.next()?);
        }
        Ok(out)
    }
}

pub(super) fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Flattens tokens and lists of tokens into strings (for flag and label lists).
pub(super) fn token_strings(toks: &[Token]) -> Vec<String> {
    let mut out = Vec::new();
    for t in toks {
        if t.kind == TokKind::List {
            out.extend(token_strings(&t.list));
        } else {
            out.push(t.text());
        }
    }
    out
}

/// Renders s as an IMAP atom when safe, otherwise as a quoted string.
pub(super) fn quote(s: &str) -> String {
    if !s.is_empty()
        && !s.contains([' ', '(', ')', '"', '\\', '{', '%', '*', '[', ']'])
        && !s.eq_ignore_ascii_case("NIL")
    {
        return s.to_owned();
    }
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Renders an optional string, NIL when empty.
pub(super) fn nstring(s: &str) -> String {
    if s.is_empty() {
        return "NIL".to_owned();
    }
    if s.contains(['\r', '\n', '"', '\\']) || s.len() > 200 {
        return format!("{{{}}}\r\n{s}", s.len());
    }
    format!("\"{s}\"")
}

/// A quoted, escaped string for error texts.
pub(super) fn go_quote(s: &str) -> String {
    format!("{s:?}")
}

/// A parsed sequence set; 0 stands for `*`.
#[derive(Clone, Debug, Default)]
pub(super) struct NumSet(Vec<(u32, u32)>);

pub(super) fn parse_num_set(s: &str) -> Result<NumSet, CmdError> {
    let mut out = Vec::new();
    for part in s.split(',') {
        let (lo, hi) = match part.split_once(':') {
            Some((lo, hi)) => (parse_num(lo)?, Some(hi)),
            None => (parse_num(part)?, None),
        };
        let hi = match hi {
            Some(h) => parse_num(h)?,
            None => lo,
        };
        out.push((lo, hi));
    }
    Ok(NumSet(out))
}

fn parse_num(s: &str) -> Result<u32, CmdError> {
    if s == "*" {
        return Ok(0);
    }
    // Digits only: no sign.
    match s.parse::<u32>() {
        Ok(n) if n != 0 && s.bytes().all(|b| b.is_ascii_digit()) => Ok(n),
        _ => Err(bad(format!("bad number {}", go_quote(s)))),
    }
}

impl NumSet {
    /// Reports whether n is in the set, with * meaning max.
    pub(super) fn contains(&self, n: u32, max: u32) -> bool {
        self.0.iter().any(|&(lo, hi)| {
            let lo = if lo == 0 { max } else { lo };
            let hi = if hi == 0 { max } else { hi };
            let (lo, hi) = if lo > hi { (hi, lo) } else { (lo, hi) };
            n >= lo && n <= hi
        })
    }
}
