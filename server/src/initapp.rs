//! Assembles the gateway: config, database, keyring, HTTP server.

pub mod logger;

use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use rust_web_utils::resputil;
use serde::Serialize;
use sqlx::SqlitePool;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::config::{self, Config};
use crate::handler::admin_errors::ApiError;
use crate::{database, service};

/// Carries the previous master key during `gateway rotate-key`.
pub const ENV_OLD_MASTER_KEY: &str = "GATEWAY_OLD_MASTER_KEY";

/// How long in-flight requests may run after a shutdown signal.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(15);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Config(#[from] config::Error),
    #[error(transparent)]
    Database(#[from] database::Error),
    #[error("rotate master key: {0}")]
    RotateKey(service::errors::Error),
    #[error("listen {addr}: {source}")]
    Listen {
        addr: String,
        source: std::io::Error,
    },
    #[error("serve: {0}")]
    Serve(std::io::Error),
    #[error("shutdown: requests still running after {SHUTDOWN_GRACE:?}")]
    ShutdownTimeout,
}

/// Runs the gateway until `shutdown` is cancelled, then drains in-flight requests for up
/// to 15 s.
pub async fn serve(
    cfg: &Config,
    db: SqlitePool,
    version: &'static str,
    shutdown: CancellationToken,
) -> Result<(), Error> {
    let app = router(db, version);
    let listener = bind(&cfg.listen).await?;
    tracing::info!(
        version,
        listen = %cfg.listen,
        base_url = %cfg.base_url,
        data_dir = %cfg.data_dir,
        "gateway started"
    );

    let stop = CancellationToken::new();
    let server = axum::serve(listener, app).with_graceful_shutdown(stop.clone().cancelled_owned());
    let mut task = tokio::spawn(async move { server.await });
    tokio::select! {
        res = &mut task => return join_result(res),
        () = shutdown.cancelled() => {}
    }
    tracing::info!("shutting down");
    stop.cancel();
    match tokio::time::timeout(SHUTDOWN_GRACE, &mut task).await {
        Ok(res) => join_result(res),
        Err(_) => {
            task.abort();
            Err(Error::ShutdownTimeout)
        }
    }
}

fn join_result(res: Result<std::io::Result<()>, tokio::task::JoinError>) -> Result<(), Error> {
    match res {
        Ok(r) => r.map_err(Error::Serve),
        Err(e) => Err(Error::Serve(std::io::Error::other(e))),
    }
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

fn router(db: SqlitePool, version: &'static str) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .with_state(Health { db, version })
}

#[derive(Clone)]
struct Health {
    db: SqlitePool,
    version: &'static str,
}

#[derive(Serialize)]
struct HealthView {
    status: &'static str,
    version: &'static str,
}

/// Answers /healthz for Docker and reverse proxies.
async fn health(State(h): State<Health>) -> Response {
    if let Err(e) = sqlx::query("SELECT 1").execute(&h.db).await {
        tracing::error!(err = %e, "health check failed");
        return ApiError::DATABASE_UNAVAILABLE.into_response();
    }
    resputil::ok(HealthView {
        status: "ok",
        version: h.version,
    })
    .into_response()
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
    use axum::body::{Body, to_bytes};
    use http::Request;
    use tower::ServiceExt;

    use super::*;

    fn config(listen: &str) -> Config {
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let listen = listen.to_owned();
        Config::load_from(move |k| match k {
            config::ENV_MASTER_KEY => Some(key.to_owned()),
            config::ENV_BASE_URL => Some("https://gw.example.com".to_owned()),
            config::ENV_LISTEN => Some(listen.clone()),
            _ => None,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn healthz() {
        let dir = tempfile::tempdir().unwrap();
        let db = database::open(dir.path()).await.unwrap();
        let resp = router(db.clone(), "test")
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(
            &body[..],
            br#"{"code":200,"data":{"status":"ok","version":"test"},"msg":"success"}"#
        );

        db.close().await;
        let resp = router(db, "test")
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), 503);
        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(
            &body[..],
            br#"{"code":50300,"data":{},"msg":"database_unavailable"}"#
        );
    }

    #[tokio::test]
    async fn serve_stops_on_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let db = database::open(dir.path()).await.unwrap();
        let token = CancellationToken::new();
        let stop = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            stop.cancel();
        });
        serve(&config("127.0.0.1:0"), db, "test", token)
            .await
            .unwrap();
    }
}
