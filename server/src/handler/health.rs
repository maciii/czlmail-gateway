use axum::extract::State;
use axum::response::{IntoResponse, Response};
use rust_web_utils::resputil;
use serde::Serialize;
use sqlx::SqlitePool;

use super::admin_errors::ApiError;

/// Answers /healthz for Docker and reverse proxies.
#[derive(Clone)]
pub struct Health {
    pub db: SqlitePool,
    pub version: &'static str,
}

#[derive(Serialize)]
struct HealthView {
    status: &'static str,
    version: &'static str,
}

/// GET (and HEAD) /healthz.
pub async fn health(State(h): State<Health>) -> Response {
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
