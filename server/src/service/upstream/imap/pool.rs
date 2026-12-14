use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::pkg::imapc;
use crate::service::upstream::{Error, ErrorKind};

/// A pooled connection unused for longer is closed rather than reused; servers
/// drop idle sessions after 30 minutes and NAT tables sooner.
const IDLE_CONN_TTL: Duration = Duration::from_secs(10 * 60);

/// The pool was closed while a connection was being opened.
#[derive(Debug, thiserror::Error)]
#[error("imap: connection pool closed")]
struct PoolClosed;

struct Pooled {
    id: u64,
    c: imapc::Client,
    used: Instant,
}

#[derive(Default)]
struct Inner {
    idle: Vec<Pooled>,
    closed: bool,
    /// Every open connection, so close reaches the ones in use too.
    all: HashMap<u64, imapc::Closer>,
    next_id: u64,
}

/// Hands out at most n work connections.
pub(super) struct Pool {
    sem: Arc<Semaphore>,
    inner: Mutex<Inner>,
}

/// A connection taken from the pool; [`Lease::release`] returns it. Dropped
/// without release (the work was cancelled), the connection is closed.
pub(super) struct Lease<'a> {
    pool: &'a Pool,
    id: u64,
    c: Option<imapc::Client>,
    reused: bool,
    _permit: OwnedSemaphorePermit,
}

impl Pool {
    pub(super) fn new(n: usize) -> Self {
        Self {
            sem: Arc::new(Semaphore::new(n)),
            inner: Mutex::new(Inner::default()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for a free slot and returns a connection, reusing an idle one or
    /// opening one with `dial`.
    pub(super) async fn get(
        &self,
        background: &CancellationToken,
        dial: impl Future<Output = Result<imapc::Client, Error>>,
    ) -> Result<Lease<'_>, Error> {
        let permit = Arc::clone(&self.sem)
            .acquire_owned()
            .await
            .map_err(|e| Error::new(ErrorKind::Unreachable, "pool", e))?;
        let mut reuse = None;
        {
            let mut g = self.lock();
            while let Some(last) = g.idle.pop() {
                if last.c.is_closed() {
                    g.all.remove(&last.id);
                    continue;
                }
                if last.used.elapsed() > IDLE_CONN_TTL {
                    g.all.remove(&last.id);
                    let mut c = last.c;
                    let stop = background.clone();
                    tokio::spawn(async move {
                        tokio::select! {
                            () = stop.cancelled() => c.close(),
                            () = c.logout() => {}
                        }
                    });
                    continue;
                }
                reuse = Some((last.id, last.c));
                break;
            }
        }
        if let Some((id, c)) = reuse {
            return Ok(Lease {
                pool: self,
                id,
                c: Some(c),
                reused: true,
                _permit: permit,
            });
        }
        let mut c = dial.await?;
        let id = {
            let mut g = self.lock();
            if g.closed {
                drop(g);
                c.close();
                return Err(Error::new(ErrorKind::Unreachable, "pool", PoolClosed));
            }
            g.next_id += 1;
            let id = g.next_id;
            g.all.insert(id, c.closer());
            id
        };
        Ok(Lease {
            pool: self,
            id,
            c: Some(c),
            reused: false,
            _permit: permit,
        })
    }

    /// Closes every connection; later gets still dial, then fail.
    pub(super) fn close(&self) {
        let mut g = self.lock();
        g.closed = true;
        for (_, c) in g.all.drain() {
            c.close();
        }
        for p in g.idle.drain(..) {
            p.c.closer().close();
        }
    }
}

impl Lease<'_> {
    /// The connection; present until release.
    pub(super) fn client(&mut self) -> Option<&mut imapc::Client> {
        self.c.as_mut()
    }

    pub(super) fn reused(&self) -> bool {
        self.reused
    }

    /// Returns the connection; `broken` closes it instead.
    pub(super) fn release(mut self, broken: bool) {
        self.give_back(broken);
    }

    fn give_back(&mut self, broken: bool) {
        let Some(mut c) = self.c.take() else {
            return;
        };
        let mut g = self.pool.lock();
        if broken || g.closed || c.is_closed() {
            g.all.remove(&self.id);
            drop(g);
            c.close();
        } else {
            g.idle.push(Pooled {
                id: self.id,
                c,
                used: Instant::now(),
            });
        }
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        self.give_back(true);
    }
}

/// A token bucket for new connections: providers lock out clients that
/// reconnect in a tight loop.
pub(super) struct Bucket {
    inner: Mutex<BucketState>,
    max: f64,
    every: Duration,
}

struct BucketState {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    pub(super) fn new(burst: u32, every: Duration) -> Self {
        Self {
            inner: Mutex::new(BucketState {
                tokens: f64::from(burst),
                last: Instant::now(),
            }),
            max: f64::from(burst),
            every,
        }
    }

    pub(super) async fn wait(&self) {
        loop {
            let wait = {
                let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                let now = Instant::now();
                let gained = (now - g.last).as_secs_f64() / self.every.as_secs_f64();
                g.tokens = self.max.min(g.tokens + gained);
                g.last = now;
                if g.tokens >= 1.0 {
                    g.tokens -= 1.0;
                    return;
                }
                self.every.mul_f64(1.0 - g.tokens)
            };
            tokio::time::sleep(wait).await;
        }
    }
}
