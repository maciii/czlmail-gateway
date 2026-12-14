use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use sqlx::{AssertSqlSafe, SqlitePool};
use tokio::fs::File;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::task::JoinError;

use super::body::{BodyLists, build_body};
use super::cache::cache_key;
use super::gomime::{
    Base64Decoder, DecodeError, QpDecoder, charset_decode, decode_base64_clean, decode_qp,
    is_base64_alphabet, to_valid_utf8,
};
use super::mime_raw::{RawMessage, parse_raw_message};
use super::{Account, Error, Service};
use crate::pkg::imapc::BodyPart;
use crate::service::cpu_bound;
use crate::service::mailindex::{IndexEmail, IndexMembership};
use crate::service::upstream;

/// One email as the methods see it: its index row and, loaded on demand, its
/// body structure and sections.
#[derive(Debug, Clone)]
pub(super) struct Message {
    pub(super) row: IndexEmail,
    pub(super) mailboxes: Vec<String>,
    pub(super) body: Option<BodyLists>,
    /// Parsed locally when the index has no BODYSTRUCTURE.
    pub(super) raw: Option<RawMessage>,
}

/// `?, ?, ?` for an IN list.
pub(super) fn placeholders(n: usize) -> String {
    vec!["?"; n].join(", ")
}

/// Reads the index rows of ids (orphans count as missing).
pub(super) async fn load_messages(
    db: &SqlitePool,
    ids: &[String],
) -> Result<HashMap<String, Message>, Error> {
    let mut out: HashMap<String, Message> = HashMap::with_capacity(ids.len());
    for part in ids.chunks(500) {
        // `+` keeps SQLite off idx_emails_orphaned_from: nearly every row has
        // '', and without statistics the planner (3.50) scanned the whole
        // table through that index instead of looking up the ids.
        let sql = format!(
            "SELECT * FROM emails WHERE id IN ({}) AND +orphaned_from = ''",
            placeholders(part.len())
        );
        let mut q = sqlx::query(AssertSqlSafe(sql));
        for id in part {
            q = q.bind(id);
        }
        for r in q.fetch_all(db).await? {
            let row = IndexEmail::from_row(&r)?;
            out.insert(
                row.id.clone(),
                Message {
                    row,
                    mailboxes: Vec::new(),
                    body: None,
                    raw: None,
                },
            );
        }
        // Hidden mailboxes (Gmail's All Mail) are not in mailboxIds.
        let sql = format!(
            "SELECT m.* FROM memberships m JOIN mailboxes b ON b.id = m.mailbox_id \
             WHERE m.email_id IN ({}) AND b.hidden = 0",
            placeholders(part.len())
        );
        let mut q = sqlx::query(AssertSqlSafe(sql));
        for id in part {
            q = q.bind(id);
        }
        for r in q.fetch_all(db).await? {
            let m = IndexMembership::from_row(&r)?;
            if let Some(e) = out.get_mut(&m.email_id) {
                e.mailboxes.push(m.mailbox_id);
            }
        }
    }
    Ok(out)
}

/// The most of a header or text part read into memory for Email/get.
const MAX_SECTION_IN_MEMORY: u64 = 32 << 20;

/// The largest message parsed locally (servers without BODYSTRUCTURE).
pub(super) const MAX_RAW_PARSE: u64 = 64 << 20;

/// A message too large to parse without BODYSTRUCTURE.
#[derive(Debug, thiserror::Error)]
#[error("message {0} is too large to parse without BODYSTRUCTURE")]
pub(super) struct TooLarge(pub(super) String);

impl Service {
    /// Makes sure the body lists are there, parsing the whole message when the
    /// server gave no BODYSTRUCTURE.
    pub(super) async fn structure(&self, a: &Account, m: &mut Message) -> Result<(), Error> {
        if m.body.is_some() {
            return Ok(());
        }
        let mut root: Option<BodyPart> = None;
        if !m.row.body_structure.is_empty() {
            root = serde_json::from_str(&m.row.body_structure).ok();
        }
        if root.is_none() {
            // One beyond the largest message parsed tells a truncated read apart.
            let raw = self.read_section(a, m, "", MAX_RAW_PARSE + 1).await?;
            if raw.len() as u64 > MAX_RAW_PARSE {
                return Err(Error::Other(Box::new(TooLarge(m.row.id.clone()))));
            }
            let rm = cpu_bound(raw.len(), move || parse_raw_message(&raw))
                .await
                .map_err(|e| Error::Other(Box::new(e)))?;
            root = Some(rm.root.clone());
            m.raw = Some(rm);
        }
        m.body = Some(build_body(root));
        Ok(())
    }

    /// Reads a whole section into memory; limit 0 means MAX_SECTION_IN_MEMORY.
    pub(super) async fn read_section(
        &self,
        a: &Account,
        m: &Message,
        section: &str,
        limit: u64,
    ) -> Result<Vec<u8>, Error> {
        if let Some(raw) = &m.raw
            && !section.is_empty()
        {
            return Ok(raw.sections.get(section).cloned().unwrap_or_default());
        }
        let limit = if limit == 0 {
            MAX_SECTION_IN_MEMORY
        } else {
            limit
        };
        let f = self
            .open_section(a, &m.row.id, section)
            .await?
            .into_std()
            .await;
        // One trip to the blocking pool: through tokio's File every read is
        // one, and read_to_end starts at 32 bytes and doubles, so a 20 KB
        // section took about ten.
        let out = tokio::task::spawn_blocking(move || -> io::Result<Vec<u8>> {
            use std::io::Read;
            let len = f.metadata().map_or(0, |md| md.len()).min(limit);
            let mut out = Vec::with_capacity(usize::try_from(len).unwrap_or(0) + 1);
            f.take(limit).read_to_end(&mut out)?;
            Ok(out)
        })
        .await
        .map_err(io::Error::other)??;
        Ok(out)
    }

    /// Opens BODY[section] of an email through the cache.
    pub(super) async fn open_section(
        &self,
        a: &Account,
        email_id: &str,
        section: &str,
    ) -> Result<File, Error> {
        let up = &a.up;
        let key = cache_key(&a.id, email_id, section);
        let f = self
            .cache
            .open(&key, |mut w: File| async move {
                let r = if section.is_empty() {
                    up.fetch_raw(email_id, &mut w).await
                } else {
                    up.fetch_section(email_id, section, &mut w).await
                };
                (w, r)
            })
            .await?;
        Ok(f)
    }
}

/// Removes a Content-Transfer-Encoding. problem is set when the data was not
/// valid in that encoding (what decoded is still returned).
pub(super) fn decode_transfer(data: &[u8], encoding: &str) -> (Vec<u8>, bool) {
    match encoding.to_lowercase().as_str() {
        "base64" => {
            let clean: Vec<u8> = data
                .iter()
                .copied()
                .filter(|&b| is_base64_alphabet(b))
                .collect();
            let (dec, ok) = decode_base64_clean(&clean);
            // Anything besides the alphabet, blanks and padding is a problem
            // worth reporting.
            let text = to_valid_utf8(data);
            let stripped: String = text.chars().filter(|c| !c.is_whitespace()).collect();
            let junk = stripped.trim_end_matches('=').len() != clean.len();
            (dec, !ok || junk)
        }
        "quoted-printable" => decode_qp(data),
        _ => (data.to_vec(), false),
    }
}

/// [`decode_transfer`] off the runtime when the data is large.
pub(super) async fn decode_transfer_owned(
    data: Vec<u8>,
    encoding: String,
) -> Result<(Vec<u8>, bool), JoinError> {
    cpu_bound(data.len(), move || decode_transfer(&data, &encoding)).await
}

enum Decoder {
    Base64(Base64Decoder),
    Qp(QpDecoder),
}

impl Decoder {
    fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(), DecodeError> {
        match self {
            Decoder::Base64(d) => d.feed(input, out),
            Decoder::Qp(d) => d.feed(input, out),
        }
    }

    fn finish(&mut self, out: &mut Vec<u8>) -> Result<(), DecodeError> {
        match self {
            Decoder::Base64(d) => d.finish(out),
            Decoder::Qp(d) => d.finish(out),
        }
    }
}

/// The streaming form of decode_transfer, for blob downloads: junk in base64
/// is skipped, and a decoding error ends the stream after what decoded.
pub(super) struct TransferReader<R> {
    inner: R,
    dec: Decoder,
    out: Vec<u8>,
    pos: usize,
    eof: bool,
    err: Option<DecodeError>,
    buf: Box<[u8]>,
}

/// Wraps r to remove the encoding; None for encodings that need nothing.
pub(super) fn transfer_reader<R: AsyncRead + Unpin>(
    r: R,
    encoding: &str,
) -> Result<TransferReader<R>, R> {
    let dec = match encoding.to_lowercase().as_str() {
        "base64" => Decoder::Base64(Base64Decoder::default()),
        "quoted-printable" => Decoder::Qp(QpDecoder::default()),
        _ => return Err(r),
    };
    Ok(TransferReader {
        inner: r,
        dec,
        out: Vec::new(),
        pos: 0,
        eof: false,
        err: None,
        buf: vec![0u8; 32 * 1024].into_boxed_slice(),
    })
}

impl<R: AsyncRead + Unpin> AsyncRead for TransferReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.pos < this.out.len() {
                let n = (this.out.len() - this.pos).min(dst.remaining());
                dst.put_slice(&this.out[this.pos..this.pos + n]);
                this.pos += n;
                return Poll::Ready(Ok(()));
            }
            this.out.clear();
            this.pos = 0;
            if let Some(e) = &this.err {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e.clone())));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            let mut rb = ReadBuf::new(&mut this.buf);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    let res = if n == 0 {
                        this.eof = true;
                        this.dec.finish(&mut this.out)
                    } else {
                        this.dec.feed(rb.filled(), &mut this.out)
                    };
                    if let Err(e) = res {
                        this.err = Some(e);
                    }
                }
            }
        }
    }
}

/// Converts text to UTF-8. problem is set for an unknown charset or bytes
/// invalid in it.
pub(super) fn decode_charset(data: &[u8], charset: &str) -> (String, bool) {
    let cs = charset.trim().to_lowercase();
    let mut problem = false;
    let mut decoded: Option<String> = None;
    if !cs.is_empty() && cs != "utf-8" && cs != "us-ascii" && cs != "utf8" {
        match charset_decode(&cs, data) {
            Some(text) => decoded = Some(text),
            None => problem = true,
        }
    }
    if let Some(text) = decoded {
        return (text, problem);
    }
    match std::str::from_utf8(data) {
        Ok(s) => (s.to_string(), problem),
        Err(_) => (to_valid_utf8(data), true),
    }
}

/// Cuts s to at most n bytes without splitting a character.
pub(super) fn truncate_utf8(s: &str, mut n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    while n > 0 && !s.is_char_boundary(n) {
        n -= 1;
    }
    s[..n].to_string()
}

/// Reports an upstream answer meaning the message is no longer on the
/// server (the next sync removes it from the index).
pub(super) fn message_gone(e: &upstream::Error) -> bool {
    e.is_not_found()
}
