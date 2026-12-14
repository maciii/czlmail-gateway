use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use sha2::{Digest, Sha256};
use tokio::fs::File;
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio::sync::watch;

use crate::service::upstream;

/// The default bound of the on-disk cache of fetched messages and parts.
pub const DEFAULT_CACHE_BYTES: i64 = 500 << 20;

/// Why a cache entry could not be opened. Concurrent callers of one key share
/// the fetch, and so its error.
#[derive(Debug, Clone, thiserror::Error)]
pub enum CacheError {
    #[error("mail cache: {0}")]
    Io(Arc<io::Error>),
    #[error(transparent)]
    Fetch(Arc<upstream::Error>),
}

impl From<io::Error> for CacheError {
    fn from(e: io::Error) -> Self {
        CacheError::Io(Arc::new(e))
    }
}

type FillResult = Option<Result<(), CacheError>>;

/// Keeps fetched message sections on disk, least recently used first out.
/// Emails never change content and their ids are never reused, so an entry
/// never goes stale; entries of destroyed emails simply age out.
///
/// Every fill writes a file of its own (`<key>~<random>`), so a file a reader
/// still has open never blocks the next fill of its key. A file whose removal
/// fails (still open on some platforms) waits in `doomed`, still counted in
/// the size, and is retried on every eviction.
pub struct Cache {
    dir: PathBuf,
    max: i64,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    size: i64,
    tick: u64,
    entries: HashMap<String, Entry>,
    /// tick → key, oldest first.
    lru: BTreeMap<u64, String>,
    doomed: HashMap<PathBuf, i64>,
    /// Fetches in flight, so concurrent callers of one key share one.
    fills: HashMap<String, watch::Receiver<FillResult>>,
}

struct Entry {
    path: PathBuf,
    size: i64,
    tick: u64,
}

/// A file to remove, with the bytes it counts.
type Removal = (PathBuf, i64);

impl Inner {
    fn next_tick(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }

    /// Marks key as just used and returns its file.
    fn touch(&mut self, key: &str) -> Option<PathBuf> {
        let t = self.next_tick();
        let e = self.entries.get_mut(key)?;
        self.lru.remove(&e.tick);
        e.tick = t;
        self.lru.insert(t, key.to_string());
        Some(e.path.clone())
    }

    /// Removes an entry; the size drops now, assuming its file goes.
    fn drop_entry(&mut self, key: &str) -> Option<Removal> {
        let e = self.entries.remove(key)?;
        self.lru.remove(&e.tick);
        self.size -= e.size;
        Some((e.path, e.size))
    }

    fn insert(&mut self, key: &str, path: PathBuf, size: i64) -> Option<Removal> {
        let old = self.drop_entry(key);
        let tick = self.next_tick();
        self.entries
            .insert(key.to_string(), Entry { path, size, tick });
        self.lru.insert(tick, key.to_string());
        self.size += size;
        old
    }

    /// Drops least recently used entries until the cache fits max.
    fn evict(&mut self, max: i64) -> Vec<Removal> {
        let mut out = Vec::new();
        while self.size > max {
            let Some((_, key)) = self.lru.pop_first() else {
                break;
            };
            if let Some(e) = self.entries.remove(&key) {
                self.size -= e.size;
                out.push((e.path, e.size));
            }
        }
        out
    }

    fn take_doomed(&mut self) -> Vec<Removal> {
        let out: Vec<Removal> = self.doomed.drain().collect();
        for (_, n) in &out {
            self.size -= n;
        }
        out
    }

    fn doom(&mut self, path: PathBuf, n: i64) {
        self.size += n;
        self.doomed.insert(path, n);
    }
}

/// Names an email section's entry: `<account>/<hash of email and section>`.
pub(super) fn cache_key(account_id: &str, email_id: &str, section: &str) -> String {
    let h = Sha256::digest(format!("{email_id}\x00{section}").as_bytes());
    format!("{account_id}/{}", hex::encode(&h[..16]))
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    // A failing OS generator only makes names less random; they stay unique
    // enough with the key in front.
    let _ = getrandom::fill(&mut b);
    hex::encode(b)
}

fn remove_now(path: &Path) -> bool {
    match std::fs::remove_file(path) {
        Ok(()) => true,
        Err(e) => e.kind() == io::ErrorKind::NotFound,
    }
}

async fn remove_async(path: &Path) -> bool {
    match tokio::fs::remove_file(path).await {
        Ok(()) => true,
        Err(e) => e.kind() == io::ErrorKind::NotFound,
    }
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

async fn create_private_file(path: &Path) -> io::Result<File> {
    let mut o = tokio::fs::OpenOptions::new();
    o.read(true).write(true).create_new(true);
    #[cfg(unix)]
    o.mode(0o600);
    o.open(path).await
}

impl Cache {
    /// Opens the cache in dir, keeping what an earlier run left (oldest first
    /// out) within max_bytes. max_bytes <= 0 keeps nothing: every entry is
    /// served once and dropped.
    pub async fn new(dir: PathBuf, max_bytes: i64) -> io::Result<Cache> {
        tokio::task::spawn_blocking(move || Self::load(dir, max_bytes))
            .await
            .map_err(io::Error::other)?
    }

    fn load(dir: PathBuf, max: i64) -> io::Result<Cache> {
        create_private_dir(&dir)?;
        let mut found: Vec<(String, PathBuf, i64, SystemTime)> = Vec::new();
        let mut stack = vec![dir.clone()];
        while let Some(d) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&d) else {
                continue;
            };
            for ent in rd.flatten() {
                let path = ent.path();
                let Ok(info) = ent.metadata() else {
                    continue;
                };
                if info.is_dir() {
                    stack.push(path);
                    continue;
                }
                let rel = path
                    .strip_prefix(&dir)
                    .map(|r| {
                        r.components()
                            .map(|c| c.as_os_str().to_string_lossy().into_owned())
                            .collect::<Vec<_>>()
                            .join("/")
                    })
                    .unwrap_or_default();
                let key = rel.split_once('~').map(|(k, _)| k.to_string());
                match key {
                    Some(key) if !rel.ends_with(".tmp") => {
                        let mtime = info.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                        found.push((key, path, info.len() as i64, mtime));
                    }
                    // A crashed fill, or a file of an older layout.
                    _ => {
                        let _ = std::fs::remove_file(&path);
                    }
                }
            }
        }
        found.sort_by_key(|f| f.3);
        let mut inner = Inner::default();
        let mut removals = Vec::new();
        for (key, path, size, _) in found {
            removals.extend(inner.insert(&key, path, size));
        }
        removals.extend(inner.evict(max));
        for (path, n) in removals {
            if !remove_now(&path) {
                inner.doom(path, n);
            }
        }
        Ok(Cache {
            dir,
            max,
            inner: Mutex::new(inner),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn remove_files(&self, removals: Vec<Removal>) {
        for (path, n) in removals {
            if !remove_async(&path).await {
                self.lock().doom(path, n);
            }
        }
    }

    /// Retries doomed files, then drops least recently used entries until the
    /// cache fits.
    async fn evict(&self) {
        let doomed = self.lock().take_doomed();
        self.remove_files(doomed).await;
        let drops = self.lock().evict(self.max);
        self.remove_files(drops).await;
    }

    /// Opens key when it is cached, without fetching.
    pub async fn peek(&self, key: &str) -> Option<File> {
        let path = self.lock().touch(key)?;
        File::open(path).await.ok()
    }

    /// Returns the cached file of key, running fetch to fill it first when it
    /// is missing. fetch gets an empty file to write the content to and hands
    /// it back with its result. Concurrent callers of one key share one fetch;
    /// when the caller running it goes away, a waiting caller fetches again.
    pub async fn open<F, Fut>(&self, key: &str, fetch: F) -> Result<File, CacheError>
    where
        F: FnOnce(File) -> Fut,
        Fut: Future<Output = (File, Result<(), upstream::Error>)>,
    {
        enum Step {
            Open(PathBuf),
            Wait(watch::Receiver<FillResult>),
            Fill(watch::Sender<FillResult>),
        }
        let mut fetch = Some(fetch);
        loop {
            let step = {
                let mut inner = self.lock();
                if let Some(path) = inner.touch(key) {
                    Step::Open(path)
                } else if let Some(rx) = inner.fills.get(key) {
                    Step::Wait(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(None);
                    inner.fills.insert(key.to_string(), rx);
                    Step::Fill(tx)
                }
            };
            match step {
                Step::Open(path) => match File::open(&path).await {
                    Ok(f) => return Ok(f),
                    Err(_) => {
                        // Deleted behind our back.
                        let gone = {
                            let mut inner = self.lock();
                            match inner.entries.get(key) {
                                Some(e) if e.path == path => inner.drop_entry(key),
                                _ => None,
                            }
                        };
                        self.remove_files(gone.into_iter().collect()).await;
                    }
                },
                Step::Wait(mut rx) => {
                    let shared = rx
                        .wait_for(Option::is_some)
                        .await
                        .ok()
                        .and_then(|v| v.clone());
                    if let Some(Err(e)) = shared {
                        return Err(e);
                    }
                    // Done (the entry is there now, or it was too big to
                    // keep), or abandoned: look again.
                }
                Step::Fill(tx) => {
                    let mut guard = FillGuard {
                        cache: self,
                        key,
                        tx: Some(tx),
                    };
                    let Some(fetch) = fetch.take() else {
                        guard.finish(Ok(()));
                        return Err(io::Error::other("mail cache: fetch already used").into());
                    };
                    let res = self.fill(key, fetch).await;
                    guard.finish(res.as_ref().map(|_| ()).map_err(Clone::clone));
                    return res;
                }
            }
        }
    }

    async fn fill<F, Fut>(&self, key: &str, fetch: F) -> Result<File, CacheError>
    where
        F: FnOnce(File) -> Fut,
        Fut: Future<Output = (File, Result<(), upstream::Error>)>,
    {
        let mut base = self.dir.clone();
        for part in key.split('/') {
            base.push(part);
        }
        let parent = base.parent().unwrap_or(&self.dir).to_path_buf();
        let p = parent.clone();
        tokio::task::spawn_blocking(move || create_private_dir(&p))
            .await
            .map_err(io::Error::other)??;
        let tmp = parent.join(format!("fill-{}.tmp", random_hex(8)));
        let file = create_private_file(&tmp).await?;
        let (mut file, res) = fetch(file).await;
        let written = async {
            file.flush().await?;
            file.stream_position().await
        }
        .await;
        let size = match (res, written) {
            (Ok(()), Ok(n)) => n as i64,
            (res, written) => {
                drop(file);
                let _ = remove_async(&tmp).await;
                if let Err(e) = res {
                    return Err(CacheError::Fetch(Arc::new(e)));
                }
                return Err(written
                    .err()
                    .unwrap_or_else(|| io::Error::other("write"))
                    .into());
            }
        };
        if self.max <= 0 || size > self.max / 4 {
            // Too big to keep (or no cache): served once. The open handle
            // keeps the data after the name is gone.
            file.seek(io::SeekFrom::Start(0)).await?;
            let _ = remove_async(&tmp).await;
            return Ok(file);
        }
        drop(file.into_std().await);
        let path = PathBuf::from(format!("{}~{}", base.display(), random_hex(4)));
        if let Err(e) = tokio::fs::rename(&tmp, &path).await {
            let _ = remove_async(&tmp).await;
            return Err(e.into());
        }
        // Open before the entry is visible to eviction, so the caller always gets it.
        let f = match File::open(&path).await {
            Ok(f) => f,
            Err(e) => {
                let _ = remove_async(&path).await;
                return Err(e.into());
            }
        };
        let old = self.lock().insert(key, path, size);
        self.remove_files(old.into_iter().collect()).await;
        self.evict().await;
        Ok(f)
    }

    /// Removes every entry of an account (its upstream was deleted).
    pub async fn drop_account(&self, account_id: &str) {
        let prefix = format!("{account_id}/");
        let removals: Vec<Removal> = {
            let mut inner = self.lock();
            let keys: Vec<String> = inner
                .entries
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .cloned()
                .collect();
            keys.iter().filter_map(|k| inner.drop_entry(k)).collect()
        };
        self.remove_files(removals).await;
        // Leaves only files still open.
        let _ = tokio::fs::remove_dir_all(self.dir.join(account_id)).await;
    }

    #[cfg(test)]
    pub(super) fn size(&self) -> i64 {
        self.lock().size
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.lock().entries.len()
    }
}

/// Ends a shared fetch: waiters get its result, or retry when it was
/// abandoned (the guard dropped without a result).
struct FillGuard<'a> {
    cache: &'a Cache,
    key: &'a str,
    tx: Option<watch::Sender<FillResult>>,
}

impl FillGuard<'_> {
    fn finish(&mut self, res: Result<(), CacheError>) {
        self.cache.lock().fills.remove(self.key);
        if let Some(tx) = self.tx.take() {
            // Stored even when nobody waits, so no result is ever dropped.
            tx.send_replace(Some(res));
        }
    }
}

impl Drop for FillGuard<'_> {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let mut inner = self.cache.lock();
            if inner
                .fills
                .get(self.key)
                .is_some_and(|rx| rx.same_channel(&tx.subscribe()))
            {
                inner.fills.remove(self.key);
            }
        }
    }
}
