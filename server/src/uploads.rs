//! Legacy upload artifacts in a caller-owned detached Go-compatible blob
//! directory. No provider or live gateway path is resolved from a request.
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc,Mutex},
};

pub const MAX_UPLOAD: usize = 50_000_000;
const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

#[derive(Debug)]
pub enum UploadError {
    NotFound,
    TooLarge,
    Occupied,
    Storage,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadMeta {
    pub user_id: String,
    pub account_id: String,
    #[serde(rename = "type")]
    pub media_type: String,
    pub size: usize,
}

pub fn go_id(unix_millis: u64, entropy: [u8; 10]) -> String {
    let mut bytes = [0u8; 16];
    bytes[..6].copy_from_slice(&unix_millis.to_be_bytes()[2..]);
    bytes[6..].copy_from_slice(&entropy);
    let mut out = String::from("u");
    let (mut bits, mut acc) = (0u32, 0u32);
    for byte in bytes {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits != 0 { out.push(ALPHABET[(acc << (5 - bits)) as usize] as char); }
    out
}

pub fn valid_id(id: &str) -> bool {
    id.as_bytes().split_first().is_some_and(|(prefix, rest)| {
        *prefix == b'u' && rest.len() == 26 && rest.iter().all(|c| ALPHABET.contains(c))
    })
}

fn ordinary(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() { return false; }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 { return false; }
    }
    true
}

#[derive(Clone)]
pub struct OwnedUploads {
    dir: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl OwnedUploads {
    /// Caller already owns the closed legacy snapshot including its private
    /// blobs directory, and excludes concurrent Go/other-process writers.
    pub fn claim_existing(dir: &Path) -> Result<Self, UploadError> {
        if !dir.is_absolute() || dir.file_name().and_then(|s| s.to_str()) != Some("blobs") {
            return Err(UploadError::Storage);
        }
        for p in dir.ancestors() {
            let meta = fs::symlink_metadata(p).map_err(|_| UploadError::Storage)?;
            if !ordinary(&meta) || !meta.is_dir() { return Err(UploadError::Storage); }
        }
        Ok(Self {
            dir: dir.canonicalize().map_err(|_| UploadError::Storage)?,
            lock: Arc::new(Mutex::new(())),
        })
    }

    // Publication uses a private same-directory temporary file and create-only
    // hard link. It cannot overwrite a blob id already handed to an owner.
    fn place(&self, temporary: &Path, final_name: &Path, bytes: &[u8]) -> Result<(), UploadError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(temporary).map_err(io_failure)?;
        let result = (|| {
            file.write_all(bytes)?;
            file.sync_all()
        })();
        drop(file);
        let published = result.and_then(|()| fs::hard_link(temporary, final_name));
        let _ = fs::remove_file(temporary);
        published.map_err(io_failure)
    }

    pub fn save(&self, id: &str, meta: UploadMeta, bytes: &[u8]) -> Result<(), UploadError> {
        if bytes.len() > MAX_UPLOAD { return Err(UploadError::TooLarge); }
        if !valid_id(id) || bytes.len() != meta.size { return Err(UploadError::Storage); }
        let _guard = self.lock.lock().map_err(|_| UploadError::Storage)?;
        let data = self.dir.join(id);
        let sidecar = self.dir.join(format!("{id}.json"));
        match fs::symlink_metadata(&sidecar) {
            Ok(_) => return Err(UploadError::Occupied),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(UploadError::Storage),
        }
        let packed = serde_json::to_vec(&meta).map_err(|_| UploadError::Storage)?;
        if packed.len() > 4096 { return Err(UploadError::Storage); }
        self.place(&self.dir.join(format!("{id}.upload.tmp")), &data, bytes)?;
        if let Err(err) = self.place(&self.dir.join(format!("{id}.owner.tmp")), &sidecar, &packed) {
            let _ = fs::remove_file(data);
            return Err(err);
        }
        Ok(())
    }

    pub fn open(&self, user: &str, account: &str, id: &str) -> Result<Vec<u8>, UploadError> {
        self.open_with_meta(user,account,id).map(|(bytes,_)|bytes)
    }

    pub(crate) fn open_with_meta(&self,user:&str,account:&str,id:&str)->Result<(Vec<u8>,UploadMeta),UploadError>{
        if !valid_id(id) { return Err(UploadError::NotFound); }
        let _guard = self.lock.lock().map_err(|_| UploadError::Storage)?;
        let sidecar = self.dir.join(format!("{id}.json"));
        let raw = read_ordinary(&sidecar, 4096)?;
        let meta: UploadMeta = serde_json::from_slice(&raw).map_err(|_| UploadError::Storage)?;
        if meta.user_id != user || meta.account_id != account { return Err(UploadError::NotFound); }
        if meta.size > MAX_UPLOAD { return Err(UploadError::Storage); }
        let bytes = read_ordinary(&self.dir.join(id), meta.size)?;
        if bytes.len() != meta.size { return Err(UploadError::Storage); }
        Ok((bytes,meta))
    }
}

fn read_ordinary(path: &Path, cap: usize) -> Result<Vec<u8>, UploadError> {
    let meta = fs::symlink_metadata(path).map_err(io_failure)?;
    if !ordinary(&meta) || !meta.is_file() || meta.len() > cap as u64 {
        return Err(UploadError::NotFound);
    }
    // Ownership of the private detached directory prevents interprocess
    // replacement between metadata check and open; this is not a live lease.
    let file = File::open(path).map_err(io_failure)?;
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(cap as u64 + 1).read_to_end(&mut bytes).map_err(io_failure)?;
    if bytes.len() > cap { return Err(UploadError::Storage); }
    Ok(bytes)
}
fn io_failure(e: io::Error) -> UploadError {
    match e.kind() {
        io::ErrorKind::AlreadyExists => UploadError::Occupied,
        io::ErrorKind::NotFound => UploadError::NotFound,
        _ => UploadError::Storage,
    }
}
