//! Push URLs come from clients, so the gateway must not become a way to reach
//! the network it runs in: a push URL must be HTTPS and, unless private
//! networks are allowed, every address it connects to must be public. The check
//! runs on the resolved address at connect time, so DNS rebinding cannot get
//! around it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use rustls::pki_types::CertificateDer;

use super::Error;
use super::push::AllowPrivateFn;

const MAX_PUSH_URL_LENGTH: usize = 2048;

pub(crate) const ERR_PRIVATE_ADDRESS: &str = "push URL resolves to a non-public address";

#[derive(Debug, thiserror::Error)]
#[error("{}", ERR_PRIVATE_ADDRESS)]
pub(crate) struct PrivateAddressError;

fn v4_in(ip: Ipv4Addr, net: [u8; 4], bits: u32) -> bool {
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    (u32::from(ip) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
}

fn v6_in(ip: Ipv6Addr, net: [u16; 8], bits: u32) -> bool {
    let mask = if bits == 0 {
        0
    } else {
        u128::MAX << (128 - bits)
    };
    let n = Ipv6Addr::new(
        net[0], net[1], net[2], net[3], net[4], net[5], net[6], net[7],
    );
    (u128::from(ip) & mask) == (u128::from(n) & mask)
}

/// Reports whether ip is a globally routable unicast address.
pub(crate) fn public_addr(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            let special: &[([u8; 4], u32)] = &[
                ([127, 0, 0, 0], 8), // loopback
                ([10, 0, 0, 0], 8),  // private
                ([172, 16, 0, 0], 12),
                ([192, 168, 0, 0], 16),
                ([0, 0, 0, 0], 8),      // unspecified and "this network"
                ([224, 0, 0, 0], 4),    // multicast
                ([169, 254, 0, 0], 16), // link-local
                ([100, 64, 0, 0], 10),  // carrier-grade NAT
                ([192, 0, 0, 0], 24),
                ([192, 0, 2, 0], 24),
                ([198, 18, 0, 0], 15),
                ([198, 51, 100, 0], 24),
                ([203, 0, 113, 0], 24),
                ([240, 0, 0, 0], 4),
            ];
            !special.iter().any(|(net, bits)| v4_in(v4, *net, *bits))
        }
        IpAddr::V6(v6) => {
            let special: &[([u16; 8], u32)] = &[
                ([0, 0, 0, 0, 0, 0, 0, 1], 128),        // loopback
                ([0, 0, 0, 0, 0, 0, 0, 0], 128),        // unspecified
                ([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),     // private
                ([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),     // multicast
                ([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),    // link-local
                ([0x64, 0xff9b, 0, 0, 0, 0, 0, 0], 96), // NAT64 can embed any IPv4 address
                ([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32),
                ([0x2002, 0, 0, 0, 0, 0, 0, 0], 16), // 6to4 embeds an IPv4 address
                ([0x2001, 0, 0, 0, 0, 0, 0, 0], 32), // Teredo embeds an IPv4 address
            ];
            !special.iter().any(|(net, bits)| v6_in(v6, *net, *bits))
        }
    }
}

/// The parts of a URL the push checks need, split as Go's net/url does.
struct UrlParts<'a> {
    scheme: String,
    opaque: bool,
    user: bool,
    host: &'a str,
    fragment: &'a str,
}

fn parse_url(raw: &str) -> Option<UrlParts<'_>> {
    let (rest, fragment) = match raw.split_once('#') {
        Some((r, f)) => (r, f),
        None => (raw, ""),
    };
    // getScheme: a letter, then letters, digits, + - .; a URL without one is relative.
    let colon = rest.find(':')?;
    let scheme = &rest[..colon];
    let mut chars = scheme.chars();
    if !chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let rest = &rest[colon + 1..];
    let rest = rest.split_once('?').map_or(rest, |(r, _)| r);
    let Some(after) = rest.strip_prefix("//") else {
        return Some(UrlParts {
            scheme: scheme.to_ascii_lowercase(),
            opaque: !rest.starts_with('/'),
            user: false,
            host: "",
            fragment,
        });
    };
    let authority = &after[..after.find('/').unwrap_or(after.len())];
    let (user, host) = match authority.rfind('@') {
        Some(i) => (true, &authority[i + 1..]),
        None => (false, authority),
    };
    // Port and brackets as net/url validates them.
    if let Some(inner) = host.strip_prefix('[') {
        let end = inner.find(']')?;
        let port = &inner[end + 1..];
        if !port.is_empty() && !valid_port(port) {
            return None;
        }
    } else if let Some((_, port)) = host.rsplit_once(':')
        && !valid_port(&format!(":{port}"))
    {
        return None;
    }
    Some(UrlParts {
        scheme: scheme.to_ascii_lowercase(),
        opaque: false,
        user,
        host,
        fragment,
    })
}

fn valid_port(p: &str) -> bool {
    p.strip_prefix(':')
        .is_some_and(|d| d.bytes().all(|c| c.is_ascii_digit()))
}

/// The host without port and brackets, as url.URL.Hostname.
fn hostname(host: &str) -> &str {
    if let Some(inner) = host.strip_prefix('[') {
        return inner.find(']').map_or(inner, |i| &inner[..i]);
    }
    host.rsplit_once(':').map_or(host, |(h, _)| h)
}

/// Validates a client-supplied push URL before it is stored.
pub(crate) fn check_push_url(raw: &str, allow_private: bool) -> Result<(), String> {
    if raw.is_empty() || raw.len() > MAX_PUSH_URL_LENGTH {
        return Err("url must be 1 to 2048 characters".to_string());
    }
    let u = match parse_url(raw) {
        Some(u) if u.scheme == "https" && !u.host.is_empty() && !u.opaque => u,
        _ => return Err("url must be an absolute https URL".to_string()),
    };
    if u.user {
        return Err("url must not contain credentials".to_string());
    }
    if !u.fragment.is_empty() {
        return Err("url must not contain a fragment".to_string());
    }
    if allow_private {
        return Ok(());
    }
    let host = hostname(u.host).to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".localhost") {
        return Err(ERR_PRIVATE_ADDRESS.to_string());
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && !public_addr(ip)
    {
        return Err(ERR_PRIVATE_ADDRESS.to_string());
    }
    Ok(())
}

/// The connect-time check for a URL whose host is an address literal, which
/// the client connects to without resolving.
pub(crate) fn connect_allowed(raw: &str, allow_private: &AllowPrivateFn) -> bool {
    if allow_private() {
        return true;
    }
    let Some(u) = parse_url(raw) else {
        return true; // the client refuses it itself
    };
    match hostname(u.host).parse::<IpAddr>() {
        Ok(ip) => public_addr(ip),
        Err(_) => true,
    }
}

/// Resolves names and keeps only the addresses push may connect to.
struct GuardedResolver {
    allow_private: AllowPrivateFn,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow = (self.allow_private)();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| allow || public_addr(a.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(
                    Box::new(PrivateAddressError) as Box<dyn std::error::Error + Send + Sync>
                );
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// The HTTP client used for push delivery: system roots plus extra_roots, no
/// proxy (a proxy would connect on our behalf and bypass the address check),
/// no redirects (a redirect would lead to a URL nobody validated).
pub(crate) fn new_push_client(
    extra_roots: &[CertificateDer<'static>],
    allow_private: AllowPrivateFn,
) -> Result<reqwest::Client, Error> {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for e in &native.errors {
        tracing::warn!(err = %e, "push: load system certificates");
    }
    roots.add_parsable_certificates(native.certs);
    for c in extra_roots {
        roots.add(c.clone()).map_err(Error::PushTls)?;
    }
    // ring is the only crypto provider the image may carry; it has no
    // post-quantum key exchange, which is what the deprecation is about.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(Error::PushTls)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(GuardedResolver { allow_private }))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(20))
        .pool_max_idle_per_host(4)
        .build()
        .map_err(Error::PushClient)
}
