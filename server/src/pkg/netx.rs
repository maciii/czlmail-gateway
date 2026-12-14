//! The outbound dialer of one upstream: direct with a private-network guard, or
//! through a SOCKS5 proxy with remote name resolution. IMAP, SMTP and HTTP
//! clients of that upstream all dial through it.

mod socks;
pub mod tls;

#[cfg(any(test, feature = "test-support"))]
pub mod netxtest;

#[cfg(test)]
mod tests;

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// A byte stream to an upstream (TCP, TLS over TCP, or a test pipe).
pub trait AsyncConn: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T> AsyncConn for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

/// An open connection.
pub type Conn = Box<dyn AsyncConn>;

/// The future returned by [`Dial::dial_context`].
pub type DialFuture<'a> = Pin<Box<dyn Future<Output = Result<Conn, Error>> + Send + 'a>>;

/// Opens TCP connections for one upstream. [`Dialer`] is the real one; tests
/// hand protocol clients a fake that returns an in-memory pipe.
pub trait Dial: Send + Sync {
    /// Connects to `addr` (`host:port`).
    fn dial_context<'a>(&'a self, addr: &'a str) -> DialFuture<'a>;
}

/// A dial failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A host resolves to a loopback, private, link-local or otherwise internal
    /// address while private networks are not allowed.
    #[error("netx: address is in a private network: {0}")]
    PrivateAddress(String),
    /// Reaching or using the SOCKS5 proxy failed, so callers can tell "the proxy
    /// is down" from "the mail server is down".
    #[error("proxy: {0}")]
    Proxy(#[source] ProxyError),
    #[error("netx: invalid address {0:?}")]
    InvalidAddress(String),
    #[error("netx: lookup {host}: {source}")]
    Resolve {
        host: String,
        #[source]
        source: io::Error,
    },
    #[error("netx: {0} has no address")]
    NoAddress(String),
    #[error("netx: dial {addr}: {source}")]
    Connect {
        addr: SocketAddr,
        #[source]
        source: io::Error,
    },
    #[error("netx: dial {0}: i/o timeout")]
    Timeout(String),
}

impl Error {
    /// Reports [`Error::PrivateAddress`] (Go `errors.Is(err, ErrPrivateAddress)`).
    pub fn is_private_address(&self) -> bool {
        matches!(self, Self::PrivateAddress(_))
    }

    /// Reports a proxy failure (Go `errors.As(err, &*ProxyError)`).
    pub fn is_proxy(&self) -> bool {
        matches!(self, Self::Proxy(_))
    }

    /// Reports a timeout, of the proxy handshake too.
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout(_) | Self::Proxy(ProxyError::Timeout))
    }
}

/// What went wrong with the SOCKS5 proxy.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("dial proxy: {0}")]
    Dial(#[source] Box<Error>),
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("i/o timeout")]
    Timeout,
    #[error("no acceptable authentication methods")]
    NoAcceptableMethods,
    #[error("username/password authentication failed")]
    AuthFailed,
    #[error("invalid username/password")]
    InvalidCredentials,
    #[error("FQDN too long")]
    HostTooLong,
    /// The proxy's reply code to CONNECT, e.g. "connection refused".
    #[error("unknown error {0}")]
    Reply(&'static str),
    #[error("unexpected protocol version {0}")]
    Version(u8),
    #[error("unknown address type {0}")]
    AddressType(u8),
}

/// A SOCKS5 proxy. `username` and `password` are optional.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Proxy {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

/// Configure a [`Dialer`].
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Routes every connection through SOCKS5; `None` dials directly.
    pub proxy: Option<Proxy>,
    /// Lets hosts resolve to internal addresses (setting
    /// `security.allow_private_networks`).
    pub allow_private: bool,
    /// Bounds connection setup, including the SOCKS5 handshake. Zero means 20 s.
    pub timeout: Duration,
}

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);
const KEEP_ALIVE: Duration = Duration::from_secs(30);

/// Opens TCP connections for one upstream.
#[derive(Clone, Debug)]
pub struct Dialer {
    direct: Direct,
    proxy: Option<Proxy>,
    timeout: Duration,
}

/// Returns a dialer for `opts` (Go `netx.New`).
pub fn new(opts: Options) -> Dialer {
    Dialer::new(opts)
}

impl Dialer {
    pub fn new(opts: Options) -> Self {
        let timeout = if opts.timeout.is_zero() {
            DEFAULT_TIMEOUT
        } else {
            opts.timeout
        };
        Self {
            direct: Direct {
                allow_private: opts.allow_private,
                timeout,
            },
            proxy: opts.proxy,
            timeout,
        }
    }

    /// Connects to `addr` (`host:port`), directly or through the proxy.
    pub async fn dial_context(&self, addr: &str) -> Result<Conn, Error> {
        match &self.proxy {
            None => Ok(Box::new(self.direct.dial(addr).await?)),
            Some(proxy) => self.dial_socks(proxy, addr).await,
        }
    }

    /// Connects to the proxy through the guarded direct dialer and asks it to
    /// connect to `addr` by name, so the proxy resolves it. An IP literal target
    /// is still checked against the guard.
    async fn dial_socks(&self, proxy: &Proxy, addr: &str) -> Result<Conn, Error> {
        let (host, port) = split_host_port(addr)?;
        let port: u16 = port
            .parse()
            .map_err(|_| Error::InvalidAddress(addr.to_owned()))?;
        if let Ok(ip) = host.parse::<IpAddr>()
            && !self.direct.allow_private
            && is_private(ip)
        {
            return Err(Error::PrivateAddress(host));
        }
        let proxy_addr = join_host_port(&proxy.host, &proxy.port.to_string());
        let auth = (!proxy.username.is_empty() || !proxy.password.is_empty())
            .then_some((proxy.username.as_str(), proxy.password.as_str()));
        let setup = async {
            let mut conn = self.direct.dial(&proxy_addr).await.map_err(classify)?;
            socks::connect(&mut conn, &host, port, auth)
                .await
                .map_err(Error::Proxy)?;
            Ok::<Conn, Error>(Box::new(conn))
        };
        match tokio::time::timeout(self.timeout, setup).await {
            Ok(res) => res,
            Err(_) => Err(Error::Proxy(ProxyError::Timeout)),
        }
    }
}

impl Dial for Dialer {
    fn dial_context<'a>(&'a self, addr: &'a str) -> DialFuture<'a> {
        Box::pin(Dialer::dial_context(self, addr))
    }
}

/// Keeps "the proxy host is private" apart from "the proxy is unusable".
fn classify(err: Error) -> Error {
    match err {
        Error::PrivateAddress(_) => err,
        other => Error::Proxy(ProxyError::Dial(Box::new(other))),
    }
}

#[derive(Clone, Debug)]
struct Direct {
    allow_private: bool,
    timeout: Duration,
}

impl Direct {
    /// Resolves `addr`, checks every address, and dials the checked ones, so a
    /// DNS answer cannot change between the check and the connection.
    async fn dial(&self, addr: &str) -> Result<TcpStream, Error> {
        let (ips, port) = self.resolve(addr).await?;
        let mut first_err = None;
        for ip in ips {
            let target = SocketAddr::new(ip, port);
            match tokio::time::timeout(self.timeout, TcpStream::connect(target)).await {
                Ok(Ok(stream)) => {
                    tune(&stream);
                    return Ok(stream);
                }
                Ok(Err(source)) => {
                    first_err.get_or_insert(Error::Connect {
                        addr: target,
                        source,
                    });
                }
                Err(_) => {
                    first_err.get_or_insert(Error::Timeout(target.to_string()));
                }
            }
        }
        Err(first_err.unwrap_or_else(|| Error::NoAddress(addr.to_owned())))
    }

    async fn resolve(&self, addr: &str) -> Result<(Vec<IpAddr>, u16), Error> {
        let (host, port) = split_host_port(addr)?;
        let port: u16 = port
            .parse()
            .map_err(|_| Error::InvalidAddress(addr.to_owned()))?;
        let ips = match host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => {
                let found = tokio::net::lookup_host((host.as_str(), port))
                    .await
                    .map_err(|source| Error::Resolve {
                        host: host.clone(),
                        source,
                    })?;
                let mut ips: Vec<IpAddr> = Vec::new();
                for sa in found {
                    if !ips.contains(&sa.ip()) {
                        ips.push(sa.ip());
                    }
                }
                ips
            }
        };
        if ips.is_empty() {
            return Err(Error::NoAddress(host));
        }
        if !self.allow_private && ips.iter().any(|ip| is_private(*ip)) {
            return Err(Error::PrivateAddress(host));
        }
        Ok((ips, port))
    }
}

/// Go's dialer turns on TCP keep-alive (30 s) and TCP_NODELAY.
fn tune(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(KEEP_ALIVE)
        .with_interval(KEEP_ALIVE);
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive);
}

/// Reports whether `ip` is an address the guard refuses: loopback, RFC 1918 /
/// ULA private, link-local (cloud metadata), CGNAT, unspecified, multicast,
/// benchmarking, or an IPv4-mapped form of one of them.
pub fn is_private(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    match ip {
        IpAddr::V4(a) => {
            a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_unspecified()
                || in_prefix(a, Ipv4Addr::new(100, 64, 0, 0), 10)
                || in_prefix(a, Ipv4Addr::new(198, 18, 0, 0), 15)
        }
        IpAddr::V6(a) => {
            a.is_loopback()
                || a.is_unique_local()
                || a.is_unicast_link_local()
                || a.is_multicast()
                || a.is_unspecified()
        }
    }
}

fn in_prefix(a: Ipv4Addr, net: Ipv4Addr, bits: u32) -> bool {
    let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
    u32::from(a) & mask == u32::from(net) & mask
}

/// A proxy URL [`parse_proxy_url`] refuses.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProxyUrlError {
    #[error("proxy must look like socks5://[user@]host:port")]
    Format,
    #[error("proxy password belongs in its own field")]
    PasswordInUrl,
    #[error("proxy must have a port")]
    NoPort,
    #[error("invalid proxy port")]
    InvalidPort,
}

/// Parses `socks5://[user@]host:port`. A password in the URL is rejected: it is
/// stored encrypted, apart from the URL.
pub fn parse_proxy_url(s: &str) -> Result<Proxy, ProxyUrlError> {
    let (scheme, rest) = s.split_once("://").ok_or(ProxyUrlError::Format)?;
    if !scheme.eq_ignore_ascii_case("socks5") {
        return Err(ProxyUrlError::Format);
    }
    let rest = rest.split_once('#').map_or(rest, |(before, _)| before);
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    if authority.is_empty() || !(path.is_empty() || path == "/") || !query.is_empty() {
        return Err(ProxyUrlError::Format);
    }
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((info, hostport)) => (Some(info), hostport),
        None => (None, authority),
    };
    let mut username = String::new();
    if let Some(info) = userinfo {
        if info.contains(':') {
            return Err(ProxyUrlError::PasswordInUrl);
        }
        username = percent_decode(info).ok_or(ProxyUrlError::Format)?;
    }
    let (host, port) = split_host_port(hostport).map_err(|_| ProxyUrlError::NoPort)?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProxyUrlError::InvalidPort);
    }
    let port: u16 = match port.parse() {
        Ok(p) if p >= 1 => p,
        _ => return Err(ProxyUrlError::InvalidPort),
    };
    if host.is_empty() {
        return Err(ProxyUrlError::InvalidPort);
    }
    Ok(Proxy {
        host,
        port,
        username,
        password: String::new(),
    })
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Resolves `host` with the system resolver and returns
/// [`Error::PrivateAddress`] when any of its addresses is internal. Resolution
/// errors are returned as is.
pub async fn check_host(host: &str) -> Result<(), Error> {
    let d = Direct {
        allow_private: false,
        timeout: DEFAULT_TIMEOUT,
    };
    d.resolve(&join_host_port(host, "0")).await.map(|_| ())
}

/// Splits `host:port` or `[v6]:port` like Go's `net.SplitHostPort`.
pub fn split_host_port(addr: &str) -> Result<(String, String), Error> {
    let bad = || Error::InvalidAddress(addr.to_owned());
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(bad)?;
        let port = after.strip_prefix(':').ok_or_else(bad)?;
        if port.contains([':', '[', ']']) {
            return Err(bad());
        }
        return Ok((host.to_owned(), port.to_owned()));
    }
    let (host, port) = addr.rsplit_once(':').ok_or_else(bad)?;
    if host.contains([':', '[', ']']) || port.contains(['[', ']']) {
        return Err(bad());
    }
    Ok((host.to_owned(), port.to_owned()))
}

/// Joins host and port, bracketing IPv6 literals, like Go's `net.JoinHostPort`.
pub fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
