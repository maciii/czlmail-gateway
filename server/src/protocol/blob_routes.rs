//! Explicit detached upload/download subset over Go-compatible local files.
//! Authenticated actor and account scope are supplied by Application, never
//! from a request header or caller-provided path.
use super::{problem, success};
use crate::uploads::{MAX_UPLOAD, OwnedUploads, UploadError, UploadMeta, go_id, valid_id};
use http::{Method, Request, Response, StatusCode, header};
use serde_json::{Value, json};
use std::sync::Mutex;

pub(super) enum Target<'a> {
    Upload { account: &'a str },
    Download { account: &'a str, id: &'a str, name: String },
}
impl Target<'_> {
    pub(super) fn account(&self) -> &str {
        match self { Self::Upload { account } | Self::Download { account, .. } => account }
    }
}

pub(super) fn target(req: &Request<Vec<u8>>) -> Option<Target<'_>> {
    let p: Vec<_> = req.uri().path().split('/').take(8).collect();
    match p.as_slice() {
        ["", "jmap", "upload", a] | ["", "jmap", "upload", a, ""]
            if req.method() == Method::POST =>
                Some(Target::Upload { account: a }),
        ["", "jmap", "download", a, id, name]
            if req.method() == Method::GET || req.method() == Method::HEAD =>
                Some(Target::Download { account: a, id, name: public_name(name) }),
        _ => None,
    }
}

/// The trusted adapter supplies a monotonic-now projection and 80 random
/// bits for each upload in production. The detached fixture injects constants.
pub trait UploadIdentitySource {
    fn next(&mut self) -> Result<(u64, [u8; 10]), UploadError>;
}

pub struct DetachedBlobs<S> {
    store: OwnedUploads,
    source: Mutex<S>,
}

impl<S: UploadIdentitySource> DetachedBlobs<S> {
    pub fn new(store: OwnedUploads, source: S) -> Self {
        Self { store, source: Mutex::new(source) }
    }

    pub(super) fn serve(&self, req: &Request<Vec<u8>>, target: Target<'_>, user: &str)
        -> Response<Vec<u8>> {
        match target {
            Target::Upload { account } => {
                let announced = req.headers().get(header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
                if req.body().len() > MAX_UPLOAD || announced.is_some_and(|n| n > MAX_UPLOAD as u64) {
                    return error(UploadError::TooLarge);
                }
                let ctype = media(req.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()));
                let answer = (|| {
                    let (millis, bytes) = self.source.lock().map_err(|_| UploadError::Storage)?.next()?;
                    let id = go_id(millis, bytes);
                    self.store.save(&id, UploadMeta {
                        user_id:user.into(), account_id:account.into(), media_type:ctype.clone(),
                        size:req.body().len(),
                    }, req.body())?;
                    Ok(to_wire(success(json!({"accountId":account,"blobId":id,"type":ctype,"size":req.body().len()}))))
                })();
                answer.unwrap_or_else(error)
            }
            Target::Download { account,id,name } => {
                if !valid_id(id) { return error(UploadError::NotFound); }
                let bytes = match self.store.open(user, account, id) {
                    Ok(bytes) => bytes,
                    Err(e) => return error(e),
                };
                attachment(req, bytes, &name, &download_media(req))
            }
        }
    }
}

pub(super) fn download_media(req:&Request<Vec<u8>>)->String{
    let kind=req.uri().query().and_then(|query|
        query.split('&').find_map(|arg|arg.strip_prefix("type="))).and_then(unquote);
    media(kind.as_deref())
}

fn public_name(raw: &str) -> String {
    unquote(raw).filter(|s| !s.is_empty() && s.len() <= 180 &&
        s.bytes().all(|b| (b' '..=b'~').contains(&b) &&
            !matches!(b, b'"' | b'\\' | b'/' | b';')))
        .unwrap_or_else(|| "attachment".into())
}
fn unquote(raw: &str) -> Option<String> {
    fn digit(b: u8) -> Option<u8> { (b as char).to_digit(16).map(|x| x as u8) }
    let mut s = Vec::with_capacity(raw.len());
    let mut inb = raw.bytes();
    while let Some(b) = inb.next() {
        s.push(if b == b'%' { digit(inb.next()?)? << 4 | digit(inb.next()?)? } else { b });
    }
    String::from_utf8(s).ok()
}

/// The transport preserves ordinary valid MIME tokens. More elaborate legacy
/// parameter/filename encoding belongs to the eventual full transport.
fn media(raw: Option<&str>) -> String {
    let fallback = "application/octet-stream";
    let token = |s: &str| !s.is_empty() && s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b));
    let Some((a,b)) = raw.and_then(|s| s.trim().split_once('/')) else { return fallback.into(); };
    if a.len()+b.len() > 127 || !token(a) || !token(b) { return fallback.into(); }
    format!("{}/{}",a.to_ascii_lowercase(),b.to_ascii_lowercase())
}

pub(super) fn attachment(req: &Request<Vec<u8>>, bytes: Vec<u8>, name: &str, ctype: &str) -> Response<Vec<u8>> {
    let len = bytes.len();
    let mut range = None;
    if let Some(raw) = req.headers().get(header::RANGE).and_then(|v| v.to_str().ok()) {
        if let Some(value) = raw.strip_prefix("bytes=") {
            let r = value.split_once('-').and_then(|(first, last)| {
                if len == 0 || last.contains(',') { return None; }
                if first.is_empty() {
                    let n = last.parse::<usize>().ok()?.min(len);
                    return (n != 0).then(|| (len - n, len - 1));
                }
                let first = first.parse::<usize>().ok()?;
                let last = if last.is_empty() { len - 1 }
                    else { last.parse::<usize>().ok()?.min(len - 1) };
                (first < len && first <= last).then_some((first,last))
            });
            if r.is_none() {
                let mut response = Response::new(Vec::new());
                *response.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
                response.headers_mut().insert(header::CONTENT_RANGE,
                    header::HeaderValue::from_str(&format!("bytes */{len}")).expect("numeric range"));
                return response;
            }
            range = r;
        }
    }
    let mut out = Response::new(if req.method() == Method::HEAD { Vec::new() }
        else if let Some((from,to)) = range { bytes[from..=to].to_vec() }
        else { bytes });
    let count = range.map(|(from,to)| to-from+1).unwrap_or(len);
    let h = out.headers_mut();
    h.insert(header::CONTENT_TYPE, header::HeaderValue::from_str(ctype).expect("MIME token"));
    h.insert(header::CONTENT_DISPOSITION,
        header::HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")).expect("ASCII name"));
    h.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("private, max-age=31536000, immutable"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, header::HeaderValue::from_static("nosniff"));
    h.insert(header::CONTENT_SECURITY_POLICY, header::HeaderValue::from_static("sandbox"));
    h.insert(header::ACCEPT_RANGES, header::HeaderValue::from_static("bytes"));
    h.insert(header::CONTENT_LENGTH, header::HeaderValue::from_str(&count.to_string()).expect("length"));
    if let Some((from,to)) = range {
        h.insert(header::CONTENT_RANGE, header::HeaderValue::from_str(&format!("bytes {from}-{to}/{len}"))
            .expect("numeric range"));
        *out.status_mut() = StatusCode::PARTIAL_CONTENT;
    }
    out
}

pub(super) fn to_wire(response: Response<Value>) -> Response<Vec<u8>> {
    let (parts,value) = response.into_parts();
    let mut out = serde_json::to_vec(&value).expect("JSON value");
    out.push(b'\n');
    Response::from_parts(parts,out)
}

pub(super) fn error(error: UploadError) -> Response<Vec<u8>> {
    let json = match error {
        UploadError::NotFound => problem(StatusCode::NOT_FOUND,"about:blank",40421,"blob_not_found","The blob does not exist."),
        UploadError::TooLarge => {
            let mut response = problem(StatusCode::PAYLOAD_TOO_LARGE,
                "urn:ietf:params:jmap:error:limit",41320,"upload_too_large","The upload exceeds maxSizeUpload.");
            response.body_mut()["limit"] = json!("maxSizeUpload");
            response
        }
        UploadError::Occupied | UploadError::Storage => super::catalog::internal(),
    };
    to_wire(json)
}
