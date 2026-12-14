//! Settings and the audit log (admins).

use std::sync::Arc;

use axum::extract::State;
use axum::response::Response;
use serde::Serialize;
use serde_json::{Map, Value};

use super::admin::{Admin, Ctx, Error, ok};
use super::admin_views::AuditView;
use crate::service::errors::Error as ServiceError;

/// GET /api/admin/settings. Admins only.
pub async fn list_settings(State(h): State<Arc<Admin>>, ctx: Ctx) -> Response {
    ctx.reply((|| {
        if !ctx.actor()?.is_admin() {
            return Err(ServiceError::Forbidden.into());
        }
        ok(h.settings.list())
    })())
}

/// PATCH /api/admin/settings with {"key": value, ...}.
pub async fn update_settings(State(h): State<Arc<Admin>>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            let in_: Map<String, Value> = ctx.json()?;
            h.settings.update(Some(ctx.actor()?), &in_).await?;
            ok(h.settings.list())
        }
        .await,
    )
}

const DEFAULT_AUDIT_PAGE: u32 = 50;
const MAX_AUDIT_PAGE: u32 = 200;

#[derive(Serialize)]
struct AuditPageView {
    items: Vec<AuditView>,
    #[serde(rename = "nextCursor")]
    next_cursor: String,
}

/// GET /api/admin/audit-logs?cursor=&limit= — newest first. Admins only.
pub async fn list_audit(State(h): State<Arc<Admin>>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            let mut limit = DEFAULT_AUDIT_PAGE;
            let s = ctx.query("limit");
            if !s.is_empty() {
                limit = s
                    .parse::<i64>()
                    .ok()
                    .filter(|n| (1..=i64::from(MAX_AUDIT_PAGE)).contains(n))
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or(Error::InvalidRequest)?;
            }
            let cursor = ctx.query("cursor");
            if !cursor.is_empty() && cursor.len() != 36 {
                return Err(ServiceError::InvalidCursor.into());
            }
            let (rows, next) = h.audit.list(Some(ctx.actor()?), &cursor, limit).await?;
            ok(AuditPageView {
                items: rows.iter().map(AuditView::from).collect(),
                next_cursor: next,
            })
        }
        .await,
    )
}
