//! Assembles the gateway: config, database, keyring, HTTP server.

mod app;
mod auth;
mod http;
pub mod logger;
mod newmail;

#[cfg(test)]
mod app_test;
#[cfg(test)]
mod overview_test;
#[cfg(test)]
mod push_test;
#[cfg(test)]
mod router_test;
#[cfg(test)]
mod testutil;

use std::time::Duration;

use sqlx::SqlitePool;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

pub use app::{App, Options, new_app, new_app_with};
pub use auth::Auth;

use crate::config::{self, Config};
use crate::handler::admin_web::ADMIN_WEB_PREFIX;
use crate::pkg::jmapserver;
use crate::service::accounts::Accounts;
use crate::service::accounts_setup::SETUP_TOKEN_TTL;
use crate::{database, service};

/// Carries the previous master key during `gateway rotate-key`.
pub const ENV_OLD_MASTER_KEY: &str = "GATEWAY_OLD_MASTER_KEY";

/// How long in-flight requests may run after a shutdown signal.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(15);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Config(#[from] config::Error),
    #[error(transparent)]
    Database(#[from] database::Error),
    #[error(transparent)]
    Service(#[from] service::errors::Error),
    #[error(transparent)]
    Jmap(#[from] jmapserver::Error),
    #[error("mail cache: {0}")]
    MailCache(#[source] std::io::Error),
    #[error("rotate master key: {0}")]
    RotateKey(#[source] service::errors::Error),
    #[error("listen {addr}: {source}")]
    Listen {
        addr: String,
        source: std::io::Error,
    },
    #[error("shutdown: requests still running after {SHUTDOWN_GRACE:?}")]
    ShutdownTimeout,
}

/// Makes ring the process-wide rustls crypto provider. Every TLS client (IMAP, SMTP,
/// OAuth, Gmail API, push) builds its configuration from it; call it before the first
/// one is built. Later calls do nothing.
pub fn install_crypto_provider() {
    crate::pkg::netx::tls::install_default_provider();
}

/// Runs the gateway until `shutdown` is cancelled, then shuts down gracefully: open
/// EventSource streams end, in-flight requests get up to 15 s, then the background
/// jobs and upstreams stop. `db` must be open; the caller closes it afterwards.
pub async fn serve(
    cfg: &Config,
    db: SqlitePool,
    version: &str,
    shutdown: CancellationToken,
) -> Result<(), Error> {
    let app = new_app(cfg, db, version).await?;
    let res = async {
        print_setup_link(&app.auth.accounts, &cfg.base_url).await?;
        let listener = bind(&cfg.listen).await?;
        tracing::info!(
            version,
            listen = %cfg.listen,
            base_url = %cfg.base_url,
            data_dir = %cfg.data_dir,
            "gateway started"
        );
        app.serve(listener, shutdown).await
    }
    .await;
    app.close().await;
    res
}

/// Binds a Go-style listen address: `:8080` means every interface (IPv6 and IPv4 where
/// the system allows dual-stack, IPv4 otherwise).
pub async fn bind(listen: &str) -> Result<TcpListener, Error> {
    let err = |source| Error::Listen {
        addr: listen.to_owned(),
        source,
    };
    match listen.strip_prefix(':') {
        Some(port) => match TcpListener::bind(format!("[::]:{port}")).await {
            Ok(l) => Ok(l),
            Err(_) => TcpListener::bind(format!("0.0.0.0:{port}"))
                .await
                .map_err(err),
        },
        None => TcpListener::bind(listen).await.map_err(err),
    }
}

/// Logs the one-time owner setup link while the gateway has no user. The link is valid
/// for 30 minutes and only once; restart the gateway for a new one.
pub async fn print_setup_link(accounts: &Accounts, base_url: &str) -> Result<(), Error> {
    let token = accounts.issue_setup_token().await?;
    if token.is_empty() {
        return Ok(());
    }
    let link = setup_link(base_url, &token);
    tracing::warn!(
        setup_url = %link,
        expires_in = %go_duration(SETUP_TOKEN_TTL),
        "no user yet: open the setup link to create the owner account (valid 30 minutes, once; restart for a new link)"
    );
    Ok(())
}

fn setup_link(base_url: &str, token: &str) -> String {
    let token: String = form_urlencoded::byte_serialize(token.as_bytes()).collect();
    format!("{base_url}{ADMIN_WEB_PREFIX}/setup/?token={token}")
}

/// A whole-second duration as Go's `time.Duration.String` writes it ("30m0s").
fn go_duration(d: Duration) -> String {
    let s = d.as_secs();
    match (s / 3600, s / 60 % 60, s % 60) {
        (0, 0, s) => format!("{s}s"),
        (0, m, s) => format!("{m}m{s}s"),
        (h, m, s) => format!("{h}h{m}m{s}s"),
    }
}

/// Re-encrypts all stored secrets from GATEWAY_OLD_MASTER_KEY to GATEWAY_MASTER_KEY.
/// Run it with the gateway stopped, then start the gateway with the new key only.
pub async fn rotate_key() -> Result<(), Error> {
    let cfg = Config::load()?;
    let old_key = config::parse_master_key(
        ENV_OLD_MASTER_KEY,
        &std::env::var(ENV_OLD_MASTER_KEY).unwrap_or_default(),
    )?;
    let db = database::open(&cfg.data_dir).await?;
    let res = service::masterkey::rotate_master_key(&db, &old_key, &cfg.master_key).await;
    db.close().await;
    let n = res.map_err(Error::RotateKey)?;
    tracing::info!(values = n, "master key rotated");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(go_duration(SETUP_TOKEN_TTL), "30m0s");
        assert_eq!(go_duration(Duration::from_secs(5)), "5s");
        assert_eq!(go_duration(Duration::from_secs(7322)), "2h2m2s");
    }

    #[test]
    fn setup_links() {
        assert_eq!(
            setup_link("https://gw.example.com", "a+b/c"),
            "https://gw.example.com/admin/setup/?token=a%2Bb%2Fc"
        );
    }
}
