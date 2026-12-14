//! The overview page: upstream cards, online clients, to-dos and the hourly trend.

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::response::Response;
use axum::routing::get;

use super::admin::{Ctx, ok};
use crate::service::overview::Overview;

/// The overview route (full path, state applied), for `router::admin_routes`.
pub fn routes(svc: Arc<Overview>) -> Router {
    Router::new()
        .route("/api/admin/overview", get(overview))
        .with_state(svc)
}

/// GET /api/admin/overview?scope=mine|all&range=24h|7d|30d. Admins default to all
/// upstreams.
pub async fn overview(State(svc): State<Arc<Overview>>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            let v = svc
                .get(ctx.actor()?, &ctx.query("scope"), &ctx.query("range"))
                .await?;
            ok(v)
        }
        .await,
    )
}
