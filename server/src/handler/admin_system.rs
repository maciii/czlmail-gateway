//! The system page and the task center (admins).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::response::Response;
use chrono::{DateTime, Utc};
use serde::Serialize;

use super::admin::{Admin, Ctx, ok};
use crate::service::errors::Error as ServiceError;
use crate::service::system::go_time_json;

/// GET /api/admin/system — version, database, master key and environment. Admins only.
pub async fn system(State(h): State<Arc<Admin>>, ctx: Ctx) -> Response {
    ctx.reply(async { ok(h.system.info(ctx.actor()?).await?) }.await)
}

#[derive(Serialize)]
struct BackupConfirmedView {
    #[serde(rename = "backupConfirmedAt", serialize_with = "go_time_json")]
    backup_confirmed_at: DateTime<Utc>,
}

/// POST /api/admin/system/master-key-backup with {} — the admin confirms
/// GATEWAY_MASTER_KEY is stored somewhere safe.
pub async fn confirm_master_key_backup(State(h): State<Arc<Admin>>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            let at = h.system.confirm_master_key_backup(ctx.actor()?).await?;
            ok(BackupConfirmedView {
                backup_confirmed_at: at,
            })
        }
        .await,
    )
}

/// GET /api/admin/system/tasks — background jobs and their recent runs. Admins only.
pub async fn list_tasks(State(h): State<Arc<Admin>>, ctx: Ctx) -> Response {
    ctx.reply((|| {
        if !ctx.actor()?.is_admin() {
            return Err(ServiceError::Forbidden.into());
        }
        ok(h.tasks.list())
    })())
}

/// POST /api/admin/system/tasks/{name}/run — run a job now and wait for it.
pub async fn run_task(State(h): State<Arc<Admin>>, Path(name): Path<String>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            if !ctx.actor()?.is_admin() {
                return Err(ServiceError::Forbidden.into());
            }
            ok(h.tasks.run_now(&name).await?)
        }
        .await,
    )
}
