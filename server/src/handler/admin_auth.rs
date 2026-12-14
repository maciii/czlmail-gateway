//! Setup, sign-in, registration, sign-out and the signed-in user.

use std::sync::Arc;

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use rust_web_utils::resputil;
use serde::{Deserialize, Serialize};

use super::admin::{Admin, Ctx, Empty, Error, Reply, null_default, ok};
use super::admin_validate::{MAX_PASSWORD_LEN, valid_email, valid_password, validate_signup};
use super::admin_views::UserView;
use crate::middleware::set_audit_actor;
use crate::model::User;
use crate::service::settings::SETTING_REGISTRATION_OPEN;

#[derive(Serialize)]
struct SetupStatusView {
    required: bool,
    /// The sign-in page links to sign-up.
    #[serde(rename = "registrationOpen")]
    registration_open: bool,
}

/// GET /api/admin/setup — whether the first-run setup is still open, and whether
/// self-service registration is.
pub async fn setup_status(State(h): State<Arc<Admin>>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            let required = h.accounts.setup_required().await?;
            ok(SetupStatusView {
                required,
                registration_open: h.settings.bool(SETTING_REGISTRATION_OPEN),
            })
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupInput {
    #[serde(default, deserialize_with = "null_default")]
    token: String,
    #[serde(default, deserialize_with = "null_default")]
    email: String,
    #[serde(default, deserialize_with = "null_default")]
    name: String,
    #[serde(default, deserialize_with = "null_default")]
    password: String,
}

/// Answers a sign-in with the user, the session cookie and a CSRF token.
fn signed_in(h: &Admin, ctx: &Ctx, u: &User, token: &str) -> Reply {
    set_audit_actor(&ctx.parts.extensions, u);
    let mut resp = resputil::ok(UserView::from(u)).into_response();
    h.sign_in(resp.headers_mut(), token)?;
    Ok(resp)
}

/// POST /api/admin/setup — create the owner with the one-time link token.
pub async fn setup(State(h): State<Arc<Admin>>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            let in_: SetupInput = ctx.json()?;
            let nu = validate_signup(&in_.email, &in_.name, &in_.password, "")?;
            let (u, token) = h
                .accounts
                .complete_setup(&in_.token, &nu, &h.client_ip(&ctx), ctx.user_agent())
                .await?;
            signed_in(&h, &ctx, &u, &token)
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginInput {
    #[serde(default, deserialize_with = "null_default")]
    email: String,
    #[serde(default, deserialize_with = "null_default")]
    password: String,
}

/// POST /api/admin/login — email + admin password.
pub async fn login(State(h): State<Arc<Admin>>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            let in_: LoginInput = ctx.json()?;
            let email = valid_email(&in_.email);
            let Ok(email) = email else {
                return Err(Error::InvalidRequest);
            };
            if in_.password.is_empty() || in_.password.len() > 4 * MAX_PASSWORD_LEN {
                return Err(Error::InvalidRequest);
            }
            let (u, token) = h
                .accounts
                .login(&email, &in_.password, &h.client_ip(&ctx), ctx.user_agent())
                .await?;
            signed_in(&h, &ctx, &u, &token)
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterInput {
    #[serde(default, deserialize_with = "null_default")]
    email: String,
    #[serde(default, deserialize_with = "null_default")]
    name: String,
    #[serde(default, deserialize_with = "null_default")]
    password: String,
}

/// POST /api/admin/register — self-service sign-up while registration is open.
pub async fn register(State(h): State<Arc<Admin>>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            let in_: RegisterInput = ctx.json()?;
            let nu = validate_signup(&in_.email, &in_.name, &in_.password, "")?;
            let (u, token) = h
                .accounts
                .register(&nu, &h.client_ip(&ctx), ctx.user_agent())
                .await?;
            signed_in(&h, &ctx, &u, &token)
        }
        .await,
    )
}

/// POST /api/admin/logout — end this session.
pub async fn logout(State(h): State<Arc<Admin>>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            h.accounts.logout(ctx.principal()?).await?;
            let mut resp = resputil::ok(Empty {}).into_response();
            h.sign_out(resp.headers_mut())?;
            Ok(resp)
        }
        .await,
    )
}

/// GET /api/admin/me — the signed-in user.
pub async fn me(State(h): State<Arc<Admin>>, ctx: Ctx) -> Response {
    ctx.reply((|| {
        let mut resp = resputil::ok(UserView::from(ctx.actor()?)).into_response();
        h.ensure_csrf(&ctx.parts.headers, resp.headers_mut());
        Ok(resp)
    })())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangePasswordInput {
    #[serde(rename = "currentPassword", default, deserialize_with = "null_default")]
    current_password: String,
    #[serde(rename = "newPassword", default, deserialize_with = "null_default")]
    new_password: String,
}

/// PUT /api/admin/me/password — signs out the user's other sessions.
pub async fn change_password(State(h): State<Arc<Admin>>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            let in_: ChangePasswordInput = ctx.json()?;
            let next = valid_password(&in_.new_password)?;
            h.accounts
                .change_own_password(ctx.principal()?, &in_.current_password, &next)
                .await?;
            ok(Empty {})
        }
        .await,
    )
}
