//! TLS client side for upstream connections. Like Go's `crypto/tls`, the
//! default configuration trusts the system CA store; when the system store is
//! empty (minimal containers) the Mozilla roots from `webpki-roots` are used.

use std::io;
use std::sync::{Arc, OnceLock};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};

use super::Conn;

/// The shared default client configuration (ring provider, system roots).
pub fn default_client_config() -> Result<Arc<ClientConfig>, rustls::Error> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, rustls::Error>> = OnceLock::new();
    CONFIG.get_or_init(build_default).clone()
}

#[expect(
    deprecated,
    reason = "ring is the only crypto backend the image may link; its provider has no PQ key exchange"
)]
fn build_default() -> Result<Arc<ClientConfig>, rustls::Error> {
    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store())
            .with_no_client_auth();
    Ok(Arc::new(config))
}

/// The system CA store, or the bundled Mozilla roots when it is empty.
pub fn root_store() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    roots.add_parsable_certificates(native.certs);
    if roots.is_empty() {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    roots
}

/// Runs the TLS handshake over `conn` for `server_name` (a host name or an IP
/// literal). `config` `None` uses [`default_client_config`].
pub async fn connect(
    conn: Conn,
    server_name: &str,
    config: Option<Arc<ClientConfig>>,
) -> io::Result<Conn> {
    let config = match config {
        Some(c) => c,
        None => default_client_config().map_err(io::Error::other)?,
    };
    let name = ServerName::try_from(server_name.to_owned())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let stream = tokio_rustls::TlsConnector::from(config)
        .connect(name, conn)
        .await?;
    Ok(Box::new(stream))
}
