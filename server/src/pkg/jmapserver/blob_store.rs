use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use super::blob_http::BlobError;
use super::{BoxError, MAX_SIZE_UPLOAD, new_sortable_id};

/// Starts the id of every uploaded blob.
pub const UPLOAD_PREFIX: u8 = b'u';

/// How long an upload survives without being referenced.
pub const UPLOAD_TTL: Duration = Duration::from_secs(24 * 3600);

/// Keeps uploaded blobs as files: `<id>` holds the data, `<id>.json` the owner
/// and type. A file's modification time is its last use.
pub struct UploadStore {
    dir: PathBuf,
}

/// Describes an uploaded blob.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadMeta {
    #[serde(rename = "userId")]
    pub user_id: String,
    #[serde(rename = "accountId")]
    pub account_id: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub size: i64,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum SaveError {
    /// The body exceeds MAX_SIZE_UPLOAD.
    #[error("upload too large")]
    TooLarge,
    /// Reading the request body failed: the client went away.
    #[error("read upload: {0}")]
    Body(#[source] BoxError),
    #[error("save upload: {0}")]
    Io(#[from] io::Error),
}

pub(crate) fn valid_upload_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 27
        && b[0] == UPLOAD_PREFIX
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'v').contains(c))
}

impl UploadStore {
    /// Creates dir if needed.
    pub fn new(dir: PathBuf) -> io::Result<Self> {
        create_private_dir(&dir)?;
        Ok(UploadStore { dir })
    }

    pub(crate) async fn save<S, E>(
        &self,
        mut meta: UploadMeta,
        mut body: S,
    ) -> Result<(String, UploadMeta), SaveError>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
        E: Into<BoxError>,
    {
        let id = new_sortable_id(
            char::from(UPLOAD_PREFIX),
            chrono::Utc::now().timestamp_millis(),
        )
        .map_err(|e| io::Error::other(e.to_string()))?;
        let tmp = self.dir.join(format!("upload-{}.tmp", &id[1..]));
        let res = self.write_tmp(&tmp, &mut body).await;
        let n = match res {
            Ok(n) => n,
            Err(e) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(e);
            }
        };
        meta.size = n as i64;
        let mj = serde_json::to_vec(&meta).map_err(io::Error::other)?;
        let meta_path = self.dir.join(format!("{id}.json"));
        if let Err(e) = write_private(&meta_path, &mj).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e.into());
        }
        if let Err(e) = tokio::fs::rename(&tmp, self.dir.join(&id)).await {
            let _ = tokio::fs::remove_file(&meta_path).await;
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e.into());
        }
        Ok((id, meta))
    }

    async fn write_tmp<S, E>(&self, tmp: &Path, body: &mut S) -> Result<u64, SaveError>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
        E: Into<BoxError>,
    {
        let mut f = open_private(tmp).await?;
        let mut n: u64 = 0;
        while let Some(chunk) = body.next().await {
            let chunk = chunk.map_err(|e| SaveError::Body(e.into()))?;
            n += chunk.len() as u64;
            if n > MAX_SIZE_UPLOAD {
                return Err(SaveError::TooLarge);
            }
            f.write_all(&chunk).await?;
        }
        f.flush().await?;
        Ok(n)
    }

    /// Returns an uploaded blob of the user's account.
    pub async fn open(
        &self,
        user_id: &str,
        account_id: &str,
        blob_id: &str,
    ) -> Result<(tokio::fs::File, UploadMeta), BlobError> {
        let meta = self.meta(blob_id).await?;
        if meta.user_id != user_id || meta.account_id != account_id {
            return Err(BlobError::NotFound);
        }
        match tokio::fs::File::open(self.dir.join(blob_id)).await {
            Ok(f) => Ok((f, meta)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(BlobError::NotFound),
            Err(e) => Err(BlobError::Other(e.into())),
        }
    }

    async fn meta(&self, blob_id: &str) -> Result<UploadMeta, BlobError> {
        if !valid_upload_id(blob_id) {
            return Err(BlobError::NotFound);
        }
        let raw = match tokio::fs::read(self.dir.join(format!("{blob_id}.json"))).await {
            Ok(raw) => raw,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(BlobError::NotFound),
            Err(e) => return Err(BlobError::Other(e.into())),
        };
        serde_json::from_slice(&raw).map_err(|e| BlobError::Other(e.into()))
    }

    /// Marks an upload as referenced (for example by a draft that has not been
    /// stored upstream yet), restarting its UPLOAD_TTL.
    pub async fn touch(&self, blob_id: &str) -> Result<(), BlobError> {
        if !valid_upload_id(blob_id) {
            return Err(BlobError::NotFound);
        }
        let path = self.dir.join(blob_id);
        let now = SystemTime::now();
        match tokio::task::spawn_blocking(move || set_times(&path, now)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) if e.kind() == io::ErrorKind::NotFound => Err(BlobError::NotFound),
            Ok(Err(e)) => Err(BlobError::Other(e.into())),
            Err(e) => Err(BlobError::Other(e.into())),
        }
    }

    /// Removes uploads not used for UPLOAD_TTL, and temp files left by a crash.
    /// It returns how many blobs were removed.
    pub async fn cleanup(&self, now: SystemTime) -> io::Result<usize> {
        let mut entries = tokio::fs::read_dir(&self.dir).await?;
        let mut removed = 0;
        while let Some(e) = entries.next_entry().await? {
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(modified) = e.metadata().await.and_then(|m| m.modified()) else {
                continue;
            };
            if now.duration_since(modified).unwrap_or_default() < UPLOAD_TTL {
                continue;
            }
            if name.ends_with(".tmp") {
                let _ = tokio::fs::remove_file(self.dir.join(&name)).await;
            } else if valid_upload_id(&name) {
                let _ = tokio::fs::remove_file(self.dir.join(format!("{name}.json"))).await;
                if tokio::fs::remove_file(self.dir.join(&name)).await.is_ok() {
                    removed += 1;
                }
            } else if let Some(id) = name.strip_suffix(".json")
                && valid_upload_id(id)
            {
                // Metadata whose data file is gone.
                if let Err(err) = tokio::fs::metadata(self.dir.join(id)).await
                    && err.kind() == io::ErrorKind::NotFound
                {
                    let _ = tokio::fs::remove_file(self.dir.join(&name)).await;
                }
            }
        }
        Ok(removed)
    }
}

/// Sets a file's access and modification times, as os.Chtimes does.
pub(crate) fn set_times(path: &Path, t: SystemTime) -> io::Result<()> {
    let f = std::fs::OpenOptions::new().write(true).open(path)?;
    f.set_times(std::fs::FileTimes::new().set_accessed(t).set_modified(t))
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)
}

async fn open_private(path: &Path) -> io::Result<tokio::fs::File> {
    let mut o = tokio::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    o.mode(0o600);
    o.open(path).await
}

async fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut o = tokio::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    o.mode(0o600);
    let mut f = o.open(path).await?;
    f.write_all(data).await?;
    f.flush().await
}
