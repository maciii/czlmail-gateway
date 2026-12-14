//! SOCKS5 CONNECT (RFC 1928) with optional username/password (RFC 1929), the
//! subset `golang.org/x/net/proxy` speaks.

use std::net::IpAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::ProxyError;

const VERSION: u8 = 5;
const AUTH_NONE: u8 = 0;
const AUTH_PASSWORD: u8 = 2;
const AUTH_PASSWORD_VERSION: u8 = 1;
const CMD_CONNECT: u8 = 1;
const ATYP_IPV4: u8 = 1;
const ATYP_FQDN: u8 = 3;
const ATYP_IPV6: u8 = 4;

/// Asks the proxy on `conn` to connect to `host:port`. A name is sent as is,
/// so the proxy resolves it.
pub(super) async fn connect<S>(
    conn: &mut S,
    host: &str,
    port: u16,
    auth: Option<(&str, &str)>,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut greeting = vec![VERSION, 1, AUTH_NONE];
    if auth.is_some() {
        greeting = vec![VERSION, 2, AUTH_NONE, AUTH_PASSWORD];
    }
    conn.write_all(&greeting).await?;
    let mut reply = [0u8; 2];
    conn.read_exact(&mut reply).await?;
    let [version, method] = reply;
    if version != VERSION {
        return Err(ProxyError::Version(version));
    }
    match method {
        AUTH_NONE => {}
        AUTH_PASSWORD => authenticate(conn, auth).await?,
        _ => return Err(ProxyError::NoAcceptableMethods),
    }

    let mut req = vec![VERSION, CMD_CONNECT, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            req.push(ATYP_IPV4);
            req.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            req.push(ATYP_IPV6);
            req.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let len = u8::try_from(host.len()).map_err(|_| ProxyError::HostTooLong)?;
            req.push(ATYP_FQDN);
            req.push(len);
            req.extend_from_slice(host.as_bytes());
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    conn.write_all(&req).await?;

    let mut head = [0u8; 4];
    conn.read_exact(&mut head).await?;
    let [version, code, _, atyp] = head;
    if version != VERSION {
        return Err(ProxyError::Version(version));
    }
    if code != 0 {
        return Err(ProxyError::Reply(reply_text(code)));
    }
    let addr_len = match atyp {
        ATYP_IPV4 => 4,
        ATYP_IPV6 => 16,
        ATYP_FQDN => usize::from(conn.read_u8().await?),
        other => return Err(ProxyError::AddressType(other)),
    };
    let mut bound = vec![0u8; addr_len + 2];
    conn.read_exact(&mut bound).await?;
    Ok(())
}

async fn authenticate<S>(conn: &mut S, auth: Option<(&str, &str)>) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (user, pass) = auth.ok_or(ProxyError::NoAcceptableMethods)?;
    let user_len = u8::try_from(user.len()).map_err(|_| ProxyError::InvalidCredentials)?;
    let pass_len = u8::try_from(pass.len()).map_err(|_| ProxyError::InvalidCredentials)?;
    if user_len == 0 {
        return Err(ProxyError::InvalidCredentials);
    }
    let mut req = vec![AUTH_PASSWORD_VERSION, user_len];
    req.extend_from_slice(user.as_bytes());
    req.push(pass_len);
    req.extend_from_slice(pass.as_bytes());
    conn.write_all(&req).await?;
    let mut reply = [0u8; 2];
    conn.read_exact(&mut reply).await?;
    if reply[1] != 0 {
        return Err(ProxyError::AuthFailed);
    }
    Ok(())
}

fn reply_text(code: u8) -> &'static str {
    match code {
        1 => "general SOCKS server failure",
        2 => "connection not allowed by ruleset",
        3 => "network unreachable",
        4 => "host unreachable",
        5 => "connection refused",
        6 => "TTL expired",
        7 => "command not supported",
        8 => "address type not supported",
        _ => "unknown code",
    }
}
