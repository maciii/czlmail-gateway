use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use http::Request;
use serde_json::Value;
use sqlx::SqlitePool;
use tower::ServiceExt;

use super::app::{Routes, new_router};
use crate::database;
use crate::handler::health::Health;
use crate::handler::wellknown::CzlmailConfig;
use crate::middleware::ClientIpFn;
use crate::pkg::jmapserver::{self, GatewayInfo, Server};
use crate::service::basic_auth::BasicAuthenticator;
use crate::service::invalidation::Invalidations;
use crate::service::jmap_accounts::UpstreamAccounts;
use crate::service::ratelimit::RateLimiter;
use crate::service::settings::Settings;
use crate::service::upstream::Timing;
use crate::service::upstream_manager::UpstreamManager;

fn client_ip() -> ClientIpFn {
    Arc::new(|_| "192.0.2.10".to_owned())
}

fn routes(db: &SqlitePool) -> Routes {
    Routes {
        client_ip: client_ip(),
        health: Health {
            db: db.clone(),
            version: "2026.12.0".to_owned(),
        },
        admin: None,
        jmap: None,
        czlmail: None,
        web: None,
    }
}

async fn send(app: &Router, method: &str, path: &str) -> (u16, http::HeaderMap, String) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let headers = res.headers().clone();
    let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (status, headers, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn health_and_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let db = database::open(dir.path()).await.unwrap();
    let h = new_router(routes(&db));

    let (status, headers, body) = send(&h, "GET", "/healthz").await;
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(status, 200, "{body}");
    assert_eq!(v["data"]["status"], "ok");
    assert_eq!(v["data"]["version"], "2026.12.0");
    assert!(headers.contains_key("x-request-id"));

    let (status, _, body) = send(&h, "GET", "/nope").await;
    assert_eq!(status, 404);
    assert_eq!(body, r#"{"code":40400,"data":{},"msg":"not_found"}"#);

    db.close().await;
    let (status, _, body) = send(&h, "GET", "/healthz").await;
    assert_eq!(status, 503);
    assert_eq!(
        body,
        r#"{"code":50300,"data":{},"msg":"database_unavailable"}"#
    );
}

#[tokio::test]
async fn jmap_mounted() {
    let dir = tempfile::tempdir().unwrap();
    let db = database::open(dir.path()).await.unwrap();
    let inval = Invalidations::new();
    let basic = Arc::new(BasicAuthenticator::new(
        db.clone(),
        Arc::new(RateLimiter::new()),
        &inval,
        client_ip(),
    ));
    let sets = Arc::new(Settings::load(db.clone(), None).await.unwrap());
    let ring = Arc::new(
        crate::service::masterkey::load_keyring(&db, &[7; 32])
            .await
            .unwrap(),
    );
    let mgr = UpstreamManager::new(db.clone(), ring, sets, dir.path(), Timing::default());
    let j = Server::new(jmapserver::Options {
        base_url: "https://gw.example.com".into(),
        data_dir: dir.path().to_owned(),
        auth: basic,
        accounts: Arc::new(UpstreamAccounts::new(
            db.clone(),
            mgr,
            "https://gw.example.com/admin/",
        )),
        trace_id: None,
        push_debounce: std::time::Duration::ZERO,
    })
    .unwrap();
    let info = GatewayInfo {
        version: "2026.12.0".into(),
        protocol_version: 1,
        admin_url: "https://gw.example.com/admin/".into(),
    };
    let h = new_router(Routes {
        jmap: Some(j),
        czlmail: Some(CzlmailConfig { gateway: info }),
        ..routes(&db)
    });

    let (status, headers, _) = send(&h, "GET", "/.well-known/jmap").await;
    assert_eq!(status, 302);
    assert_eq!(headers["location"], "https://gw.example.com/jmap/session");
    for (method, path) in [
        ("GET", "/jmap/session"),
        ("POST", "/jmap/api"),
        ("POST", "/jmap/upload/a1/"),
        ("GET", "/jmap/download/a1/u1/x"),
        ("GET", "/jmap/eventsource"),
    ] {
        let (status, _, _) = send(&h, method, path).await;
        assert_eq!(status, 401, "{method} {path}");
    }

    let (status, _, body) = send(&h, "GET", "/.well-known/czlmail.json").await;
    assert_eq!(status, 200);
    assert_eq!(
        body,
        "{\"version\":1,\"gateway\":{\"name\":\"czlmail 网关\",\"adminUrl\":\"https://gw.example.com/admin/\",\"protocolVersion\":1,\"version\":\"2026.12.0\"}}\n"
    );
    db.close().await;
}
