//! The HTTP/1.1 server loop with Go's `net/http` timeouts: 10 s to read a request's
//! header (from the connection's start, then from the first byte of each next
//! request), 120 s idle between requests on a kept-alive connection, and no read or
//! write timeout while a request is being served, so EventSource streams stay open
//! for hours.

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use bytes::Bytes;
use http_body::{Frame, SizeHint};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, Sleep};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tower::{Service, ServiceExt};

use super::{Error, SHUTDOWN_GRACE};

/// How long a client may take to send a request's header, and to start the next
/// request on a kept-alive connection.
#[derive(Debug, Clone, Copy)]
pub(super) struct Timeouts {
    pub(super) read_header: Duration,
    pub(super) idle: Duration,
}

/// `http.Server{ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}`.
pub(super) const GO_TIMEOUTS: Timeouts = Timeouts {
    read_header: Duration::from_secs(10),
    idle: Duration::from_secs(120),
};

/// Serves `router` on `listener` until `shutdown` is cancelled. Then it stops
/// accepting, runs `on_shutdown` (which must end streams that never go idle and may
/// wait for detached request work), lets in-flight requests finish and closes idle
/// connections; whatever is still busy after [`SHUTDOWN_GRACE`] is dropped and the
/// result is [`Error::ShutdownTimeout`].
pub(super) async fn serve<F>(
    listener: TcpListener,
    router: Router,
    timeouts: Timeouts,
    shutdown: CancellationToken,
    on_shutdown: F,
) -> Result<(), Error>
where
    F: Future<Output = ()>,
{
    let mut make = router.into_make_service_with_connect_info::<SocketAddr>();
    let conns = TaskTracker::new();
    let closing = CancellationToken::new();
    let mut backoff = Duration::ZERO;
    loop {
        let (stream, remote) = tokio::select! {
            () = shutdown.cancelled() => break,
            res = listener.accept() => match res {
                Ok(c) => c,
                Err(e) => {
                    // Out of file descriptors and the like: retry like Go's Serve,
                    // backing off up to a second.
                    backoff = (backoff * 2).clamp(Duration::from_millis(5), Duration::from_secs(1));
                    tracing::error!(err = %e, "http: accept error; retrying");
                    tokio::time::sleep(backoff).await;
                    continue;
                }
            },
        };
        backoff = Duration::ZERO;
        let svc = match make.call(remote).await {
            Ok(s) => s,
            Err(never) => match never {},
        };
        conns.spawn(serve_conn(stream, svc, timeouts, closing.clone()));
    }
    drop(listener);
    tracing::info!("shutting down");
    closing.cancel();
    conns.close();
    // `on_shutdown` also waits for requests whose client hung up, so it shares the grace.
    let drain = async {
        on_shutdown.await;
        conns.wait().await;
    };
    match tokio::time::timeout(SHUTDOWN_GRACE, drain).await {
        Ok(()) => Ok(()),
        Err(_) => Err(Error::ShutdownTimeout),
    }
}

async fn serve_conn<S>(stream: TcpStream, svc: S, timeouts: Timeouts, closing: CancellationToken)
where
    S: Service<http::Request<Incoming>, Response = axum::response::Response, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    let _ = stream.set_nodelay(true);
    let state = Arc::new(ConnState::new(timeouts));
    let io = TokioIo::new(TimeoutIo::new(stream, Arc::clone(&state)));
    let handler = hyper::service::service_fn(move |req: http::Request<Incoming>| {
        let guard = RequestGuard::begin(&state);
        let svc = svc.clone();
        async move {
            let resp = svc.oneshot(req).await?;
            Ok::<_, Infallible>(resp.map(|inner| {
                Body::new(TrackedBody {
                    inner,
                    _guard: guard,
                })
            }))
        }
    });
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        // TimeoutIo applies Go's header and idle timeouts; hyper's own header timer
        // also runs while a kept-alive connection waits, which would cut it at 10 s.
        .header_read_timeout(None)
        .keep_alive(true);
    let conn = builder.serve_connection(io, handler);
    tokio::pin!(conn);
    tokio::select! {
        // Errors are clients going away or timing out; Go does not log them either.
        _ = conn.as_mut() => {}
        () = closing.cancelled() => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}

struct Times {
    /// Requests being served, until their response body ends.
    in_flight: usize,
    /// When the connection last became idle (accepted, or a response ended).
    idle_since: Instant,
    /// No request has been served yet: the header timeout runs from the accept.
    first: bool,
    /// When the first byte of the next request arrived, while idle.
    header_since: Option<Instant>,
    /// The reader waiting without a deadline while a request was served; woken when
    /// the connection turns idle, so the idle deadline starts.
    reader: Option<Waker>,
}

struct ConnState {
    timeouts: Timeouts,
    times: Mutex<Times>,
}

impl ConnState {
    fn new(timeouts: Timeouts) -> Self {
        Self {
            timeouts,
            times: Mutex::new(Times {
                in_flight: 0,
                idle_since: Instant::now(),
                first: true,
                header_since: None,
                reader: None,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Times> {
        // Every critical section leaves the times consistent.
        self.times.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// When reading must have made progress, or `None` while a request is served
    /// (then `reader` is woken once the connection is idle again).
    fn deadline(&self, reader: &Waker) -> Option<Instant> {
        let mut t = self.lock();
        if t.in_flight > 0 {
            t.reader = Some(reader.clone());
            return None;
        }
        let to = self.timeouts;
        Some(match (t.first, t.header_since) {
            (true, _) => t.idle_since + to.read_header,
            (false, Some(h)) => h + to.read_header,
            (false, None) => t.idle_since + to.idle,
        })
    }

    fn bytes_read(&self) {
        let mut t = self.lock();
        if t.in_flight == 0 && t.header_since.is_none() {
            t.header_since = Some(Instant::now());
        }
    }
}

/// Counts a request as in flight until its response body is dropped.
struct RequestGuard(Arc<ConnState>);

impl RequestGuard {
    fn begin(state: &Arc<ConnState>) -> Self {
        let mut t = state.lock();
        t.in_flight += 1;
        t.header_since = None;
        drop(t);
        Self(Arc::clone(state))
    }
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        let mut t = self.0.lock();
        t.in_flight = t.in_flight.saturating_sub(1);
        let mut reader = None;
        if t.in_flight == 0 {
            t.idle_since = Instant::now();
            t.first = false;
            t.header_since = None;
            reader = t.reader.take();
        }
        drop(t);
        if let Some(w) = reader {
            w.wake();
        }
    }
}

struct TrackedBody {
    inner: Body,
    _guard: RequestGuard,
}

impl http_body::Body for TrackedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// A connection whose reads fail with `TimedOut` once the deadline of
/// [`ConnState::deadline`] passes without data.
struct TimeoutIo {
    io: TcpStream,
    state: Arc<ConnState>,
    sleep: Pin<Box<Sleep>>,
}

impl TimeoutIo {
    fn new(io: TcpStream, state: Arc<ConnState>) -> Self {
        // Reset to the real deadline on the first read.
        let first = Instant::now() + state.timeouts.read_header;
        Self {
            io,
            state,
            sleep: Box::pin(tokio::time::sleep_until(first)),
        }
    }
}

impl AsyncRead for TimeoutIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.io).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    this.state.bytes_read();
                }
                return Poll::Ready(Ok(()));
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {}
        }
        if let Some(deadline) = this.state.deadline(cx.waker()) {
            if this.sleep.deadline() != deadline {
                this.sleep.as_mut().reset(deadline);
            }
            if this.sleep.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "http: read timeout",
                )));
            }
        }
        Poll::Pending
    }
}

impl AsyncWrite for TimeoutIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const TEST_TIMEOUTS: Timeouts = Timeouts {
        read_header: Duration::from_millis(300),
        idle: Duration::from_millis(1200),
    };
    const MARGIN: Duration = Duration::from_millis(200);

    async fn start() -> (SocketAddr, CancellationToken, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new().route("/", axum::routing::get(|| async { "ok" }));
        let stop = CancellationToken::new();
        let s = stop.clone();
        let task = tokio::spawn(async move {
            serve(listener, router, TEST_TIMEOUTS, s, async {})
                .await
                .unwrap();
        });
        (addr, stop, task)
    }

    #[tokio::test]
    async fn header_and_idle_timeouts() {
        let (addr, stop, task) = start().await;

        // Nothing sent: closed after the header timeout.
        let mut c = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(TEST_TIMEOUTS.read_header + MARGIN).await;
        let mut buf = [0u8; 256];
        assert_eq!(c.read(&mut buf).await.unwrap(), 0);

        // A request, then idle: open for longer than the header timeout, closed after
        // the idle timeout.
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let n = c.read(&mut buf).await.unwrap();
        assert!(
            std::str::from_utf8(&buf[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );
        tokio::time::sleep(TEST_TIMEOUTS.idle / 2).await;
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let n = c.read(&mut buf).await.unwrap();
        assert!(
            std::str::from_utf8(&buf[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );
        tokio::time::sleep(TEST_TIMEOUTS.idle + MARGIN).await;
        assert_eq!(c.read(&mut buf).await.unwrap(), 0);

        // A started header must complete within the header timeout.
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let _ = c.read(&mut buf).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        tokio::time::sleep(TEST_TIMEOUTS.read_header + MARGIN).await;
        assert_eq!(c.read(&mut buf).await.unwrap(), 0);

        stop.cancel();
        task.await.unwrap();
    }
}
