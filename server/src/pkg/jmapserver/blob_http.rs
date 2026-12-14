use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, SeekFrom};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::response::Response;
use bytes::Bytes;
use futures_util::Stream;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncSeekExt};
use tokio_util::io::ReaderStream;

use super::blob_store::{SaveError, UPLOAD_PREFIX, UploadMeta};
use super::problem::{
    problem_account_not_found, problem_blob_not_found, problem_internal, problem_limit,
    problem_upload_too_large, problem_upstream_unavailable,
};
use super::session::json_response;
use super::{BoxError, BoxFuture, Error, MAX_SIZE_UPLOAD, Server, UpstreamError};

/// A blob body that can be read at any offset; downloads of it support ranges.
pub trait SeekableRead: AsyncRead + AsyncSeek + Send + Unpin {}
impl<T: AsyncRead + AsyncSeek + Send + Unpin> SeekableRead for T {}

/// The content of a [`Blob`].
pub enum BlobBody {
    /// Served with Range and conditional request support.
    Seekable(Box<dyn SeekableRead>),
    /// Streamed as is.
    Stream(Pin<Box<dyn AsyncRead + Send>>),
}

/// A downloadable blob opened by a BlobSource.
pub struct Blob {
    pub body: BlobBody,
    /// Size in bytes, None when unknown.
    pub size: Option<u64>,
    /// Enables conditional requests when the body is seekable; optional.
    pub mod_time: Option<SystemTime>,
}

/// Why a blob cannot be opened.
#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    /// Unknown ids, and blobs of another user.
    #[error("blob not found")]
    NotFound,
    /// The upstream holding the blob cannot serve it.
    #[error(transparent)]
    Upstream(UpstreamError),
    #[error(transparent)]
    Other(BoxError),
}

/// Opens blobs whose id starts with its prefix.
pub trait BlobSource: Send + Sync {
    fn open_blob<'a>(
        &'a self,
        user_id: &'a str,
        account_id: &'a str,
        blob_id: &'a str,
    ) -> BoxFuture<'a, Result<Blob, BlobError>>;
}

impl Server {
    /// Routes downloads of blob ids starting with prefix to src. The 'u' prefix
    /// belongs to uploads.
    pub fn register_blob_source(&self, prefix: u8, src: Arc<dyn BlobSource>) -> Result<(), Error> {
        if prefix == UPLOAD_PREFIX {
            return Err(Error::ReservedPrefix);
        }
        let mut m = self.blob_src.write().unwrap_or_else(|e| e.into_inner());
        m.insert(prefix, src);
        Ok(())
    }

    async fn open_blob(
        &self,
        user_id: &str,
        account_id: &str,
        blob_id: &str,
    ) -> Result<Blob, BlobError> {
        let Some(&first) = blob_id.as_bytes().first() else {
            return Err(BlobError::NotFound);
        };
        if first == UPLOAD_PREFIX {
            let (f, _) = self.uploads.open(user_id, account_id, blob_id).await?;
            let info = f.metadata().await.map_err(|e| BlobError::Other(e.into()))?;
            return Ok(Blob {
                size: Some(info.len()),
                mod_time: info.modified().ok(),
                body: BlobBody::Seekable(Box::new(f)),
            });
        }
        let src = {
            let m = self.blob_src.read().unwrap_or_else(|e| e.into_inner());
            m.get(&first).cloned()
        };
        match src {
            Some(src) => src.open_blob(user_id, account_id, blob_id).await,
            None => Err(BlobError::NotFound),
        }
    }

    /// Answers 404 (or 500) when the user has no such account.
    async fn has_account(
        &self,
        parts: &http::request::Parts,
        user_id: &str,
        account_id: &str,
    ) -> Result<(), Response> {
        let sess = match self.load_session(user_id).await {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(trace_id = %self.trace_id(&parts.extensions), user = %user_id, err = %e, "load session");
                return Err(self.problem(parts, problem_internal()));
            }
        };
        if !sess.user.accounts.contains_key(account_id) {
            return Err(self.problem(parts, problem_account_not_found()));
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct UploadResponse {
    #[serde(rename = "accountId")]
    account_id: String,
    #[serde(rename = "blobId")]
    blob_id: String,
    #[serde(rename = "type")]
    type_: String,
    size: i64,
}

/// Serves POST /jmap/upload/{accountId}/ (RFC 8620 §6.1).
pub(crate) async fn upload(
    State(s): State<Arc<Server>>,
    Path(account_id): Path<String>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let user_id = match s.authenticate(&parts).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = s.has_account(&parts, &user_id, &account_id).await {
        return r;
    }
    let content_length = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if content_length.is_some_and(|n| n > MAX_SIZE_UPLOAD) {
        return s.problem(&parts, problem_upload_too_large());
    }
    let Some(_slot) = s.upl.acquire(&user_id) else {
        return s.problem(&parts, problem_limit("maxConcurrentUpload"));
    };

    let ctype = media_type(header_str(&parts.headers, header::CONTENT_TYPE));
    let meta = UploadMeta {
        user_id: user_id.clone(),
        account_id: account_id.clone(),
        type_: ctype,
        size: 0,
    };
    match s.uploads.save(meta, body.into_data_stream()).await {
        Ok((id, meta)) => {
            // 200 rather than RFC 8620's 201, like Stalwart: go-jmap's Upload only accepts 200.
            json_response(
                StatusCode::OK,
                &UploadResponse {
                    account_id,
                    blob_id: id,
                    type_: meta.type_,
                    size: meta.size,
                },
            )
        }
        Err(SaveError::TooLarge) => s.problem(&parts, problem_upload_too_large()),
        // The client went away; nobody reads the answer.
        Err(SaveError::Body(_)) => Response::new(Body::empty()),
        Err(SaveError::Io(e)) => {
            tracing::error!(trace_id = %s.trace_id(&parts.extensions), user = %user_id, err = %e, "save upload");
            s.problem(&parts, problem_internal())
        }
    }
}

/// Serves GET /jmap/download/{accountId}/{blobId}/{name}?type= (RFC 8620 §6.2).
pub(crate) async fn download(
    State(s): State<Arc<Server>>,
    Path((account_id, blob_id, name)): Path<(String, String, String)>,
    req: Request,
) -> Response {
    let (parts, _) = req.into_parts();
    let user_id = match s.authenticate(&parts).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = s.has_account(&parts, &user_id, &account_id).await {
        return r;
    }
    let blob = match s.open_blob(&user_id, &account_id, &blob_id).await {
        Ok(b) => b,
        Err(BlobError::Upstream(u)) => return s.problem(&parts, problem_upstream_unavailable(&u)),
        Err(BlobError::NotFound) => return s.problem(&parts, problem_blob_not_found()),
        Err(BlobError::Other(e)) => {
            tracing::error!(trace_id = %s.trace_id(&parts.extensions), user = %user_id, blob = %blob_id, err = %e, "open blob");
            return s.problem(&parts, problem_internal());
        }
    };

    let mut h = HeaderMap::new();
    let query_type = query_get(parts.uri.query(), "type");
    set_header(&mut h, header::CONTENT_TYPE, &media_type(&query_type));
    let mut params = HashMap::new();
    params.insert("filename".to_string(), name);
    set_header(
        &mut h,
        header::CONTENT_DISPOSITION,
        &format_media_type("attachment", &params),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox"),
    );
    // A blob id never changes content.
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=31536000, immutable"),
    );
    match blob.body {
        BlobBody::Seekable(content) => serve_content(&parts, h, blob.mod_time, content).await,
        BlobBody::Stream(r) => {
            if let Some(size) = blob.size {
                set_header(&mut h, header::CONTENT_LENGTH, &size.to_string());
            }
            let mut resp = Response::new(Body::from_stream(ReaderStream::new(r)));
            *resp.headers_mut() = h;
            resp
        }
    }
}

fn header_str(h: &HeaderMap, name: header::HeaderName) -> &str {
    h.get(name).and_then(|v| v.to_str().ok()).unwrap_or("")
}

fn set_header(h: &mut HeaderMap, name: header::HeaderName, value: &str) {
    if let Ok(v) = HeaderValue::from_str(value) {
        h.insert(name, v);
    }
}

/// The first value of a query parameter, as Go's URL.Query().Get.
pub(crate) fn query_get(query: Option<&str>, key: &str) -> String {
    query
        .and_then(|q| {
            form_urlencoded::parse(q.as_bytes())
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.into_owned())
        })
        .unwrap_or_default()
}

// ---- http.ServeContent ----

fn response(status: StatusCode, h: HeaderMap, body: Body) -> Response {
    let mut r = Response::new(body);
    *r.status_mut() = status;
    *r.headers_mut() = h;
    r
}

fn is_zero_time(t: Option<SystemTime>) -> bool {
    t.is_none_or(|t| t == UNIX_EPOCH)
}

fn unix_secs(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs_f64().ceil() as i64),
    }
}

/// serveError: an error text, without the headers that described the content.
fn serve_error(mut h: HeaderMap, text: &str, status: StatusCode) -> Response {
    for k in [
        header::CACHE_CONTROL,
        header::CONTENT_ENCODING,
        header::ETAG,
        header::LAST_MODIFIED,
        header::CONTENT_LENGTH,
    ] {
        h.remove(k);
    }
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response(status, h, Body::from(format!("{text}\n")))
}

#[derive(PartialEq)]
enum Cond {
    None,
    True,
    False,
}

/// Returns the ETag at the start of s and the rest, or empty strings.
fn scan_etag(s: &str) -> (&str, &str) {
    let s = s.trim_matches([' ', '\t']);
    let b = s.as_bytes();
    let start = if s.starts_with("W/") { 2 } else { 0 };
    if b.len() < start + 2 || b[start] != b'"' {
        return ("", "");
    }
    for i in start + 1..b.len() {
        let c = b[i];
        if c == b'"' {
            return (&s[..i + 1], &s[i + 1..]);
        }
        if !(c == 0x21 || (0x23..=0x7e).contains(&c) || c >= 0x80) {
            return ("", "");
        }
    }
    ("", "")
}

// The response never has an ETag, so every ETag comparison fails.
fn check_if_match(h: &HeaderMap) -> Cond {
    let im = header_str(h, header::IF_MATCH);
    if im.is_empty() {
        return Cond::None;
    }
    let mut im = im;
    loop {
        im = im.trim_matches([' ', '\t']);
        if im.is_empty() {
            break;
        }
        if let Some(rest) = im.strip_prefix(',') {
            im = rest;
            continue;
        }
        if im.starts_with('*') {
            return Cond::True;
        }
        let (etag, remain) = scan_etag(im);
        if etag.is_empty() {
            break;
        }
        im = remain;
    }
    Cond::False
}

fn check_if_none_match(h: &HeaderMap) -> Cond {
    let inm = header_str(h, header::IF_NONE_MATCH);
    if inm.is_empty() {
        return Cond::None;
    }
    let mut buf = inm;
    loop {
        buf = buf.trim_matches([' ', '\t']);
        if buf.is_empty() {
            break;
        }
        if let Some(rest) = buf.strip_prefix(',') {
            buf = rest;
            continue;
        }
        if buf.starts_with('*') {
            return Cond::False;
        }
        let (etag, remain) = scan_etag(buf);
        if etag.is_empty() {
            break;
        }
        buf = remain;
    }
    Cond::True
}

fn check_time(
    h: &HeaderMap,
    name: header::HeaderName,
    modtime: Option<SystemTime>,
) -> Option<bool> {
    let v = header_str(h, name);
    if v.is_empty() || is_zero_time(modtime) {
        return None;
    }
    let t = httpdate::parse_http_date(v).ok()?;
    // Last-Modified has no sub-second precision.
    let m = unix_secs(modtime?);
    Some(m <= unix_secs(t))
}

fn check_if_range(parts: &http::request::Parts, modtime: Option<SystemTime>) -> Cond {
    if parts.method != Method::GET && parts.method != Method::HEAD {
        return Cond::None;
    }
    let ir = header_str(&parts.headers, header::IF_RANGE);
    if ir.is_empty() {
        return Cond::None;
    }
    let (etag, _) = scan_etag(ir);
    if !etag.is_empty() {
        return Cond::False;
    }
    let Some(m) = modtime else {
        return Cond::False;
    };
    match httpdate::parse_http_date(ir) {
        Ok(t) if unix_secs(t) == unix_secs(m) => Cond::True,
        _ => Cond::False,
    }
}

struct HttpRange {
    start: u64,
    length: u64,
}

impl HttpRange {
    fn content_range(&self, size: u64) -> String {
        format!(
            "bytes {}-{}/{}",
            self.start,
            self.start + self.length - 1,
            size
        )
    }
}

enum RangeError {
    Invalid,
    NoOverlap,
}

const MAX_CONTENT_RANGES: usize = 200;

fn parse_range(s: &str, size: u64) -> Result<Vec<HttpRange>, RangeError> {
    if s.is_empty() {
        return Ok(Vec::new());
    }
    let Some(spec) = s.strip_prefix("bytes=") else {
        return Err(RangeError::Invalid);
    };
    if spec.matches(',').count() + 1 > MAX_CONTENT_RANGES {
        return Ok(Vec::new());
    }
    let mut ranges = Vec::new();
    let mut no_overlap = false;
    let size_i = size as i64;
    for ra in spec.split(',') {
        let ra = ra.trim_matches([' ', '\t']);
        if ra.is_empty() {
            continue;
        }
        let Some((start, end)) = ra.split_once('-') else {
            return Err(RangeError::Invalid);
        };
        let (start, end) = (
            start.trim_matches([' ', '\t']),
            end.trim_matches([' ', '\t']),
        );
        let r = if start.is_empty() {
            if end.is_empty() || end.starts_with('-') {
                return Err(RangeError::Invalid);
            }
            let mut i = parse_i64(end)
                .filter(|i| *i >= 0)
                .ok_or(RangeError::Invalid)?;
            if i > size_i {
                i = size_i;
            }
            HttpRange {
                start: (size_i - i) as u64,
                length: i as u64,
            }
        } else {
            let i = parse_i64(start)
                .filter(|i| *i >= 0)
                .ok_or(RangeError::Invalid)?;
            if i >= size_i {
                no_overlap = true;
                continue;
            }
            let length = if end.is_empty() {
                size_i - i
            } else {
                let mut e = parse_i64(end).ok_or(RangeError::Invalid)?;
                if i > e {
                    return Err(RangeError::Invalid);
                }
                if e >= size_i {
                    e = size_i - 1;
                }
                e - i + 1
            };
            HttpRange {
                start: i as u64,
                length: length as u64,
            }
        };
        ranges.push(r);
    }
    if no_overlap && ranges.is_empty() {
        return Err(RangeError::NoOverlap);
    }
    Ok(ranges)
}

/// strconv.ParseInt(s, 10, 64): an optional sign, then digits.
fn parse_i64(s: &str) -> Option<i64> {
    s.parse::<i64>().ok()
}

enum Segment {
    Bytes(Bytes),
    Range(u64, u64),
}

struct SegmentReader {
    content: Box<dyn SeekableRead>,
    segments: VecDeque<Segment>,
    remaining: u64,
}

fn segment_stream(
    content: Box<dyn SeekableRead>,
    segments: Vec<Segment>,
) -> impl Stream<Item = io::Result<Bytes>> + Send {
    let state = SegmentReader {
        content,
        segments: segments.into(),
        remaining: 0,
    };
    futures_util::stream::try_unfold(state, |mut st| async move {
        loop {
            if st.remaining > 0 {
                let want = st.remaining.min(64 * 1024) as usize;
                let mut buf = vec![0u8; want];
                let n = st.content.read(&mut buf).await?;
                if n == 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                buf.truncate(n);
                st.remaining -= n as u64;
                return Ok(Some((Bytes::from(buf), st)));
            }
            match st.segments.pop_front() {
                None => return Ok(None),
                Some(Segment::Bytes(b)) => return Ok(Some((b, st))),
                Some(Segment::Range(start, len)) => {
                    st.content.seek(SeekFrom::Start(start)).await?;
                    st.remaining = len;
                }
            }
        }
    })
}

/// http.ServeContent: conditional requests and Range support for a seekable body.
async fn serve_content(
    parts: &http::request::Parts,
    mut h: HeaderMap,
    modtime: Option<SystemTime>,
    mut content: Box<dyn SeekableRead>,
) -> Response {
    if !is_zero_time(modtime)
        && let Some(m) = modtime
    {
        set_header(&mut h, header::LAST_MODIFIED, &httpdate::fmt_http_date(m));
    }

    // RFC 7232 section 6.
    let req = &parts.headers;
    let mut ch = check_if_match(req);
    if ch == Cond::None {
        ch = match check_time(req, header::IF_UNMODIFIED_SINCE, modtime) {
            None => Cond::None,
            Some(true) => Cond::True,
            Some(false) => Cond::False,
        };
    }
    if ch == Cond::False {
        return response(StatusCode::PRECONDITION_FAILED, h, Body::empty());
    }
    let get_or_head = parts.method == Method::GET || parts.method == Method::HEAD;
    let not_modified = |mut h: HeaderMap| {
        h.remove(header::CONTENT_TYPE);
        h.remove(header::CONTENT_LENGTH);
        h.remove(header::CONTENT_ENCODING);
        response(StatusCode::NOT_MODIFIED, h, Body::empty())
    };
    match check_if_none_match(req) {
        Cond::False => {
            if get_or_head {
                return not_modified(h);
            }
            return response(StatusCode::PRECONDITION_FAILED, h, Body::empty());
        }
        Cond::None => {
            if get_or_head && check_time(req, header::IF_MODIFIED_SINCE, modtime) == Some(true) {
                return not_modified(h);
            }
        }
        Cond::True => {}
    }
    let mut range_header = header_str(req, header::RANGE);
    if !range_header.is_empty() && check_if_range(parts, modtime) == Cond::False {
        range_header = "";
    }

    let ctype = header_str(&h, header::CONTENT_TYPE).to_string();
    let size = match content.seek(SeekFrom::End(0)).await {
        Ok(n) => n,
        Err(e) => return serve_error(h, &e.to_string(), StatusCode::INTERNAL_SERVER_ERROR),
    };

    let mut ranges = match parse_range(range_header, size) {
        Ok(r) => r,
        Err(RangeError::NoOverlap) if size == 0 => Vec::new(),
        Err(RangeError::NoOverlap) => {
            set_header(&mut h, header::CONTENT_RANGE, &format!("bytes */{size}"));
            return serve_error(
                h,
                "invalid range: failed to overlap",
                StatusCode::RANGE_NOT_SATISFIABLE,
            );
        }
        Err(RangeError::Invalid) => {
            return serve_error(h, "invalid range", StatusCode::RANGE_NOT_SATISFIABLE);
        }
    };
    if ranges.iter().map(|r| r.length).sum::<u64>() > size {
        // Probably an attack or a dumb client: ignore the range request.
        ranges.clear();
    }

    let mut status = StatusCode::OK;
    let send_size;
    let segments;
    match ranges.as_slice() {
        [] => {
            send_size = size;
            segments = vec![Segment::Range(0, size)];
        }
        [ra] => {
            send_size = ra.length;
            status = StatusCode::PARTIAL_CONTENT;
            set_header(&mut h, header::CONTENT_RANGE, &ra.content_range(size));
            segments = vec![Segment::Range(ra.start, ra.length)];
        }
        _ => {
            status = StatusCode::PARTIAL_CONTENT;
            let mut rnd = [0u8; 30];
            if getrandom::fill(&mut rnd).is_err() {
                return serve_error(h, "no randomness", StatusCode::INTERNAL_SERVER_ERROR);
            }
            let boundary: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
            let mut segs = Vec::new();
            let mut total = 0u64;
            for (i, ra) in ranges.iter().enumerate() {
                let sep = if i == 0 { "" } else { "\r\n" };
                let head = format!(
                    "{sep}--{boundary}\r\nContent-Range: {}\r\nContent-Type: {ctype}\r\n\r\n",
                    ra.content_range(size)
                );
                total += head.len() as u64 + ra.length;
                segs.push(Segment::Bytes(Bytes::from(head)));
                segs.push(Segment::Range(ra.start, ra.length));
            }
            let tail = format!("\r\n--{boundary}--\r\n");
            total += tail.len() as u64;
            segs.push(Segment::Bytes(Bytes::from(tail)));
            set_header(
                &mut h,
                header::CONTENT_TYPE,
                &format!("multipart/byteranges; boundary={boundary}"),
            );
            send_size = total;
            segments = segs;
        }
    }
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    set_header(&mut h, header::CONTENT_LENGTH, &send_size.to_string());
    let body = if parts.method == Method::HEAD {
        Body::empty()
    } else {
        Body::from_stream(segment_stream(content, segments))
    };
    response(status, h, body)
}

// ---- mime.ParseMediaType / mime.FormatMediaType ----

/// Normalises a client-supplied media type, falling back to octet-stream.
pub(crate) fn media_type(t: &str) -> String {
    if t.is_empty() {
        return "application/octet-stream".to_string();
    }
    match parse_media_type(t) {
        Some((mt, params)) => format_media_type(&mt, &params),
        None => "application/octet-stream".to_string(),
    }
}

fn is_tspecial(c: u8) -> bool {
    b"()<>@,;:\\\"/[]?=".contains(&c)
}

fn is_token_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_token_char)
}

fn needs_encoding(s: &str) -> bool {
    s.chars().any(|b| !(' '..='~').contains(&b) && b != '\t')
}

/// mime.FormatMediaType: lower-cased type, parameters sorted, values quoted or
/// RFC 2231-encoded as needed; "" when the type or a parameter name is invalid.
pub(crate) fn format_media_type(t: &str, params: &HashMap<String, String>) -> String {
    const UPPERHEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut b = String::new();
    match t.split_once('/') {
        None => {
            if !is_token(t) {
                return String::new();
            }
            b.push_str(&t.to_ascii_lowercase());
        }
        Some((major, sub)) => {
            if !is_token(major) || !is_token(sub) {
                return String::new();
            }
            b.push_str(&major.to_ascii_lowercase());
            b.push('/');
            b.push_str(&sub.to_ascii_lowercase());
        }
    }
    let sorted: BTreeMap<&String, &String> = params.iter().collect();
    for (attribute, value) in sorted {
        b.push_str("; ");
        if !is_token(attribute) {
            return String::new();
        }
        b.push_str(&attribute.to_ascii_lowercase());
        let need_enc = needs_encoding(value);
        if need_enc {
            b.push('*');
        }
        b.push('=');
        if need_enc {
            b.push_str("utf-8''");
            for &ch in value.as_bytes() {
                if ch <= b' '
                    || ch >= 0x7f
                    || ch == b'*'
                    || ch == b'\''
                    || ch == b'%'
                    || is_tspecial(ch)
                {
                    b.push('%');
                    b.push(char::from(UPPERHEX[usize::from(ch >> 4)]));
                    b.push(char::from(UPPERHEX[usize::from(ch & 0x0f)]));
                } else {
                    b.push(char::from(ch));
                }
            }
            continue;
        }
        if is_token(value) {
            b.push_str(value);
            continue;
        }
        b.push('"');
        for c in value.chars() {
            if c == '"' || c == '\\' {
                b.push('\\');
            }
            b.push(c);
        }
        b.push('"');
    }
    b
}

fn consume_token(v: &str) -> (&str, &str) {
    match v.bytes().position(|c| !is_token_char(c)) {
        Some(i) => (&v[..i], &v[i..]),
        None => (v, ""),
    }
}

fn consume_value(v: &str) -> (String, &str) {
    if v.is_empty() {
        return (String::new(), v);
    }
    if !v.starts_with('"') {
        let (t, rest) = consume_token(v);
        return (t.to_string(), rest);
    }
    let b = v.as_bytes();
    let mut buf = Vec::new();
    let mut i = 1;
    while i < b.len() {
        let r = b[i];
        if r == b'"' {
            return (String::from_utf8_lossy(&buf).into_owned(), &v[i + 1..]);
        }
        if r == b'\\' && i + 1 < b.len() && is_tspecial(b[i + 1]) {
            buf.push(b[i + 1]);
            i += 2;
            continue;
        }
        if r == b'\r' || r == b'\n' {
            return (String::new(), v);
        }
        buf.push(r);
        i += 1;
    }
    (String::new(), v)
}

fn consume_media_param(v: &str) -> (String, String, &str) {
    let rest = v.trim_start();
    let Some(rest) = rest.strip_prefix(';') else {
        return (String::new(), String::new(), v);
    };
    let rest = rest.trim_start();
    let (param, rest) = consume_token(rest);
    let param = param.to_ascii_lowercase();
    if param.is_empty() {
        return (String::new(), String::new(), v);
    }
    let rest = rest.trim_start();
    let Some(rest) = rest.strip_prefix('=') else {
        return (String::new(), String::new(), v);
    };
    let rest = rest.trim_start();
    let (value, rest2) = consume_value(rest);
    if value.is_empty() && rest2.len() == rest.len() {
        return (String::new(), String::new(), v);
    }
    (param, value, rest2)
}

fn percent_hex_unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'%' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        if i + 2 >= b.len() {
            return None;
        }
        let hi = char::from(b[i + 1]).to_digit(16)?;
        let lo = char::from(b[i + 2]).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
        i += 3;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn decode_2231_enc(v: &str) -> Option<String> {
    let (charset, v) = v.split_once('\'')?;
    let (_, ext) = v.split_once('\'')?;
    match charset.to_ascii_lowercase().as_str() {
        "us-ascii" | "utf-8" => percent_hex_unescape(ext),
        _ => None,
    }
}

fn check_media_type_disposition(s: &str) -> bool {
    let (typ, rest) = consume_token(s);
    if typ.is_empty() {
        return false;
    }
    if rest.is_empty() {
        return true;
    }
    let Some(rest) = rest.strip_prefix('/') else {
        return false;
    };
    let (sub, rest) = consume_token(rest);
    !sub.is_empty() && rest.is_empty()
}

/// mime.ParseMediaType; None on any error.
fn parse_media_type(v: &str) -> Option<(String, HashMap<String, String>)> {
    let base = v.split(';').next().unwrap_or("");
    let mediatype = base.to_lowercase().trim().to_string();
    if !check_media_type_disposition(&mediatype) {
        return None;
    }
    let mut params: HashMap<String, String> = HashMap::new();
    let mut continuation: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut v = &v[base.len()..];
    while !v.is_empty() {
        v = v.trim_start();
        if v.is_empty() {
            break;
        }
        let (key, value, rest) = consume_media_param(v);
        if key.is_empty() {
            if rest.trim() == ";" {
                break;
            }
            return None;
        }
        let pmap = match key.split_once('*') {
            Some((base_name, _)) => continuation.entry(base_name.to_string()).or_default(),
            None => &mut params,
        };
        if let Some(existing) = pmap.get(&key)
            && *existing != value
        {
            return None;
        }
        pmap.insert(key, value);
        v = rest;
    }
    for (key, piece_map) in continuation {
        if let Some(v) = piece_map.get(&format!("{key}*")) {
            if let Some(dec) = decode_2231_enc(v) {
                params.insert(key, dec);
            }
            continue;
        }
        let mut buf = String::new();
        let mut valid = false;
        for n in 0.. {
            let simple = format!("{key}*{n}");
            if let Some(v) = piece_map.get(&simple) {
                valid = true;
                buf.push_str(v);
                continue;
            }
            let Some(v) = piece_map.get(&format!("{simple}*")) else {
                break;
            };
            valid = true;
            if n == 0 {
                if let Some(dec) = decode_2231_enc(v) {
                    buf.push_str(&dec);
                }
            } else {
                buf.push_str(&percent_hex_unescape(v).unwrap_or_default());
            }
        }
        if valid {
            params.insert(key, buf);
        }
    }
    Some((mediatype, params))
}
