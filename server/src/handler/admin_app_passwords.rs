//! The signed-in user's app passwords.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::HeaderValue;
use http::header::CACHE_CONTROL;
use rust_web_utils::resputil;
use serde::Deserialize;

use super::admin::{Admin, Ctx, Empty, null_default, ok};
use super::admin_validate::valid_name;
use super::admin_views::{AppPasswordView, CreatedAppPasswordView};

/// GET /api/admin/app-passwords — the signed-in user's devices.
pub async fn list_app_passwords(State(h): State<Arc<Admin>>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            let list = h.accounts.list_app_passwords(ctx.principal()?).await?;
            ok(list.iter().map(AppPasswordView::from).collect::<Vec<_>>())
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateAppPasswordInput {
    #[serde(default, deserialize_with = "null_default")]
    name: String,
}

/// POST /api/admin/app-passwords — the response is the only time the full password is
/// shown.
pub async fn create_app_password(State(h): State<Arc<Admin>>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            let in_: CreateAppPasswordInput = ctx.json()?;
            let name = valid_name(&in_.name, "")?;
            let (ap, plain) = h
                .accounts
                .create_app_password(ctx.principal()?, &name)
                .await?;
            let mut resp = resputil::ok(CreatedAppPasswordView {
                view: AppPasswordView::from(&ap),
                password: plain,
            })
            .into_response();
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            Ok(resp)
        }
        .await,
    )
}

/// DELETE /api/admin/app-passwords/{id}.
pub async fn revoke_app_password(
    State(h): State<Arc<Admin>>,
    Path(id): Path<String>,
    ctx: Ctx,
) -> Response {
    ctx.reply(
        async {
            h.accounts
                .revoke_app_password(ctx.principal()?, &id)
                .await?;
            ok(Empty {})
        }
        .await,
    )
}
