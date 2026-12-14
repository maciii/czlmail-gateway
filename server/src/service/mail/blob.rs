use std::io::Cursor;
use std::sync::Arc;

use tokio::io::AsyncReadExt;

use super::body::build_body;
use super::cache::cache_key;
use super::message::{
    MAX_RAW_PARSE, decode_transfer, decode_transfer_owned, load_messages, message_gone,
    transfer_reader,
};
use super::mime_raw::parse_raw_message;
use super::{Account, Error, Service, unreachable_error};
use crate::pkg::imapc::BodyPart;
use crate::pkg::jmapserver::{Blob, BlobBody, BlobError, BlobSource, BoxFuture, UpstreamError};
use crate::service::cpu_bound;
use crate::service::upstream::ErrorKind;

/// Blob ids of stored mail: `m<emailId>` is the whole message,
/// `p<emailId>.<section>` one part with its transfer encoding removed. Email
/// ids never contain a dot.
pub(super) const BLOB_PREFIX_MESSAGE: u8 = b'm';
pub(super) const BLOB_PREFIX_PART: u8 = b'p';

pub(super) fn blob_id_message(email_id: &str) -> String {
    format!("m{email_id}")
}

pub(super) fn blob_id_part(email_id: &str, section: &str) -> String {
    format!("p{email_id}.{section}")
}

/// Splits a mail blob id into email id and section ("" for a whole message).
pub(super) fn parse_blob_id(blob_id: &str) -> Option<(&str, &str)> {
    if blob_id.len() < 2 {
        return None;
    }
    let rest = blob_id.get(1..)?;
    match blob_id.as_bytes()[0] {
        BLOB_PREFIX_MESSAGE => {
            if blob_id.contains('.') {
                return None;
            }
            Some((rest, ""))
        }
        BLOB_PREFIX_PART => {
            let (id, sec) = rest.split_once('.')?;
            if id.is_empty() || sec.is_empty() {
                return None;
            }
            Some((id, sec))
        }
        _ => None,
    }
}

/// Serves the m and p blobs.
pub(super) struct MailBlobs(pub(super) Arc<Service>);

impl BlobSource for MailBlobs {
    fn open_blob<'a>(
        &'a self,
        _user_id: &'a str,
        account_id: &'a str,
        blob_id: &'a str,
    ) -> BoxFuture<'a, Result<Blob, BlobError>> {
        Box::pin(async move {
            let (body, size) = self.0.open_blob(account_id, blob_id).await?;
            Ok(Blob {
                body,
                size,
                mod_time: None,
            })
        })
    }
}

fn other(e: impl Into<Error>) -> BlobError {
    BlobError::Other(Box::new(e.into()))
}

fn memory_blob(data: Vec<u8>) -> (BlobBody, Option<u64>) {
    let n = data.len() as u64;
    (BlobBody::Stream(Box::pin(Cursor::new(data))), Some(n))
}

impl Service {
    /// Opens a mail blob of the account: NotFound for unknown ids, Upstream
    /// when the upstream cannot serve it.
    pub(super) async fn open_blob(
        &self,
        account_id: &str,
        blob_id: &str,
    ) -> Result<(BlobBody, Option<u64>), BlobError> {
        let Some((email_id, section)) = parse_blob_id(blob_id) else {
            return Err(BlobError::NotFound);
        };
        let (h, uerr) = self.opts.upstreams.lookup(account_id);
        let Some(h) = h else {
            return Err(BlobError::Upstream(uerr.unwrap_or_else(unreachable_error)));
        };
        let idx = Arc::clone(h.upstream.index());
        let a = Account {
            id: account_id.to_string(),
            up: h.upstream,
            idx,
            down: uerr,
        };
        let mut msgs = load_messages(a.idx.db(), &[email_id.to_string()])
            .await
            .map_err(other)?;
        let Some(mut m) = msgs.remove(email_id) else {
            return self.open_deleted_draft_blob(&a, email_id, section).await;
        };
        let mut encoding = String::new();
        if !section.is_empty() {
            if let Err(e) = self.structure(&a, &mut m).await {
                return Err(blob_error(e, &a));
            }
            let Some(pt) = m.body.as_ref().and_then(|bl| bl.by_id(section)) else {
                return Err(BlobError::NotFound);
            };
            encoding = pt.node.encoding.clone();
            if let Some(mut raw) = m.raw.take() {
                let data = raw.sections.remove(section).unwrap_or_default();
                let (dec, _) = decode_transfer_owned(data, encoding)
                    .await
                    .map_err(|e| BlobError::Other(Box::new(e)))?;
                return Ok(memory_blob(dec));
            }
        }
        let key = cache_key(&a.id, email_id, section);
        let f = match self.cache.peek(&key).await {
            Some(f) => f,
            None => {
                if let Some(down) = &a.down {
                    return Err(BlobError::Upstream(down.clone()));
                }
                self.open_section(&a, email_id, section)
                    .await
                    .map_err(|e| blob_error(e, &a))?
            }
        };
        decoded_blob(f, &encoding).await
    }

    /// Serves a blob of a draft destroyed less than DELETED_DRAFT_GRACE ago,
    /// from the cache only (the message is gone from the server). A client
    /// saving a draft as create-new + destroy-old may still reference the old
    /// draft's parts; those were read, and so cached, when the next draft was
    /// built from them.
    async fn open_deleted_draft_blob(
        &self,
        a: &Account,
        email_id: &str,
        section: &str,
    ) -> Result<(BlobBody, Option<u64>), BlobError> {
        let Some(structure) = a.idx.deleted_draft(email_id).await else {
            return Err(BlobError::NotFound);
        };
        if structure.is_empty() && !section.is_empty() {
            return self.deleted_draft_raw_part(a, email_id, section).await;
        }
        let mut encoding = String::new();
        if !section.is_empty() {
            let root: BodyPart =
                serde_json::from_str(&structure).map_err(|_| BlobError::NotFound)?;
            let bl = build_body(Some(root));
            let Some(pt) = bl.by_id(section) else {
                return Err(BlobError::NotFound);
            };
            encoding = pt.node.encoding.clone();
        }
        let Some(f) = self.cache.peek(&cache_key(&a.id, email_id, section)).await else {
            return Err(BlobError::NotFound);
        };
        decoded_blob(f, &encoding).await
    }

    /// Cuts a part out of a deleted draft that was indexed without
    /// BODYSTRUCTURE: its parts were served from the whole message, which is
    /// what the cache holds.
    async fn deleted_draft_raw_part(
        &self,
        a: &Account,
        email_id: &str,
        section: &str,
    ) -> Result<(BlobBody, Option<u64>), BlobError> {
        let Some(f) = self.cache.peek(&cache_key(&a.id, email_id, "")).await else {
            return Err(BlobError::NotFound);
        };
        let mut raw = Vec::new();
        f.take(MAX_RAW_PARSE + 1)
            .read_to_end(&mut raw)
            .await
            .map_err(other)?;
        if raw.len() as u64 > MAX_RAW_PARSE {
            return Err(BlobError::NotFound);
        }
        let section = section.to_owned();
        let dec = cpu_bound(raw.len(), move || {
            let rm = parse_raw_message(&raw);
            let bl = build_body(Some(rm.root.clone()));
            let pt = bl.by_id(&section)?;
            let data = rm
                .sections
                .get(&section)
                .map(Vec::as_slice)
                .unwrap_or_default();
            Some(decode_transfer(data, &pt.node.encoding).0)
        })
        .await
        .map_err(|e| BlobError::Other(Box::new(e)))?;
        let Some(dec) = dec else {
            return Err(BlobError::NotFound);
        };
        Ok(memory_blob(dec))
    }
}

/// A cached section without its transfer encoding; the size is unknown when
/// only decoding tells it.
async fn decoded_blob(
    f: tokio::fs::File,
    encoding: &str,
) -> Result<(BlobBody, Option<u64>), BlobError> {
    match transfer_reader(f, encoding) {
        Ok(r) => Ok((BlobBody::Stream(Box::pin(r)), None)),
        Err(f) => {
            let info = f.metadata().await.map_err(other)?;
            Ok((BlobBody::Seekable(Box::new(f)), Some(info.len())))
        }
    }
}

fn blob_error(e: Error, a: &Account) -> BlobError {
    if let Error::Upstream(ue) = &e {
        if message_gone(ue) || ue.kind == ErrorKind::Rejected {
            return BlobError::NotFound;
        }
        let (status, code) = ue.status();
        return BlobError::Upstream(UpstreamError {
            status: status.to_string(),
            code,
        });
    }
    if let Some(down) = &a.down {
        return BlobError::Upstream(down.clone());
    }
    BlobError::Other(Box::new(e))
}
