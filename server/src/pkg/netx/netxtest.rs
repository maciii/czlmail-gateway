//! A minimal SOCKS5 server for tests (RFC 1928 CONNECT with no-auth or
//! username/password, RFC 1929). Test code only.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

/// A running proxy on a loopback port. It stops when dropped.
pub struct Socks5 {
    addr: SocketAddr,
    shared: Arc<Shared>,
    stop: CancellationToken,
    task: Option<JoinHandle<()>>,
}

struct Shared {
    user: String,
    password: String,
    /// Successful CONNECTs.
    connects: AtomicU64,
    /// The addresses clients asked to connect to, as sent (names unresolved).
    targets: Mutex<Vec<String>>,
}

/// Runs a proxy; `user` "" accepts clients without authentication.
pub async fn start(user: &str, password: &str) -> io::Result<Socks5> {
    let ln = TcpListener::bind("127.0.0.1:0").await?;
    let addr = ln.local_addr()?;
    let shared = Arc::new(Shared {
        user: user.to_owned(),
        password: password.to_owned(),
        connects: AtomicU64::new(0),
        targets: Mutex::new(Vec::new()),
    });
    let stop = CancellationToken::new();
    let task = tokio::spawn(accept(ln, Arc::clone(&shared), stop.clone()));
    Ok(Socks5 {
        addr,
        shared,
        stop,
        task: Some(task),
    })
}

impl Socks5 {
    /// `host:port` of the proxy.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn host(&self) -> String {
        self.addr.ip().to_string()
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// The number of successful CONNECTs.
    pub fn connects(&self) -> u64 {
        self.shared.connects.load(Ordering::Relaxed)
    }

    /// The addresses clients asked to connect to, as sent (names unresolved).
    pub fn targets(&self) -> Vec<String> {
        self.shared
            .targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Closes the listener and every relayed connection, like a proxy going down.
    pub async fn stop(&mut self) {
        self.stop.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for Socks5 {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn accept(ln: TcpListener, shared: Arc<Shared>, stop: CancellationToken) {
    // Dropping the set when the loop ends aborts every relayed connection.
    let mut conns = JoinSet::new();
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            res = ln.accept() => match res {
                Ok((c, _)) => {
                    conns.spawn(serve(c, Arc::clone(&shared)));
                }
                Err(_) => return,
            },
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    }
}

async fn serve(mut c: TcpStream, shared: Arc<Shared>) {
    let Ok(target) = handshake(&mut c, &shared).await else {
        return;
    };
    let Ok(mut up) = TcpStream::connect(&target).await else {
        let _ = c.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await; // connection refused
        return;
    };
    if c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.is_err() {
        return;
    }
    shared.connects.fetch_add(1, Ordering::Relaxed);
    let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
}

fn handshake_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "socks5 handshake")
}

async fn handshake(c: &mut TcpStream, shared: &Shared) -> io::Result<String> {
    let mut hdr = [0u8; 2];
    c.read_exact(&mut hdr).await?;
    let [version, n] = hdr;
    if version != 5 {
        return Err(handshake_error());
    }
    let mut methods = vec![0u8; usize::from(n)];
    c.read_exact(&mut methods).await?;
    let want = if shared.user.is_empty() { 0 } else { 2 };
    if !methods.contains(&want) {
        c.write_all(&[5, 0xff]).await?;
        return Err(handshake_error());
    }
    c.write_all(&[5, want]).await?;
    if want == 2 {
        authenticate(c, shared).await?;
    }
    let mut req = [0u8; 4];
    c.read_exact(&mut req).await?;
    let [_, cmd, _, atyp] = req;
    if cmd != 1 {
        return Err(handshake_error());
    }
    let host = match atyp {
        1 => {
            let mut b = [0u8; 4];
            c.read_exact(&mut b).await?;
            std::net::Ipv4Addr::from(b).to_string()
        }
        3 => {
            let n = c.read_u8().await?;
            let mut b = vec![0u8; usize::from(n)];
            c.read_exact(&mut b).await?;
            String::from_utf8_lossy(&b).into_owned()
        }
        4 => {
            let mut b = [0u8; 16];
            c.read_exact(&mut b).await?;
            std::net::Ipv6Addr::from(b).to_string()
        }
        _ => return Err(handshake_error()),
    };
    let port = c.read_u16().await?;
    let target = super::join_host_port(&host, &port.to_string());
    shared
        .targets
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(target.clone());
    Ok(target)
}

async fn authenticate(c: &mut TcpStream, shared: &Shared) -> io::Result<()> {
    let mut ver = [0u8; 2];
    c.read_exact(&mut ver).await?;
    let mut user = vec![0u8; usize::from(ver[1])];
    c.read_exact(&mut user).await?;
    let n = c.read_u8().await?;
    let mut pass = vec![0u8; usize::from(n)];
    c.read_exact(&mut pass).await?;
    if user != shared.user.as_bytes() || pass != shared.password.as_bytes() {
        c.write_all(&[1, 1]).await?;
        return Err(handshake_error());
    }
    c.write_all(&[1, 0]).await
}
