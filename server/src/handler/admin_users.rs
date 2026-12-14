//! User management (admins).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::response::Response;
use serde::Deserialize;

use super::admin::{Admin, Ctx, Empty, Error, null_default, ok};
use super::admin_validate::{valid_email, valid_name, valid_password, valid_role, validate_signup};
use super::admin_views::UserView;
use crate::model::ROLE_USER;
use crate::service::accounts_users::UserPatch;

/// GET /api/admin/users.
pub async fn list_users(State(h): State<Arc<Admin>>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            let users = h.accounts.list_users(ctx.actor()?).await?;
            ok(users.iter().map(UserView::from).collect::<Vec<_>>())
        }
        .await,
    )
}

/// GET /api/admin/users/{id}.
pub async fn get_user(State(h): State<Arc<Admin>>, Path(id): Path<String>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            let u = h.accounts.get_user(ctx.actor()?, &id).await?;
            ok(UserView::from(&u))
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateUserInput {
    #[serde(default, deserialize_with = "null_default")]
    email: String,
    #[serde(default, deserialize_with = "null_default")]
    name: String,
    #[serde(default, deserialize_with = "null_default")]
    password: String,
    #[serde(default, deserialize_with = "null_default")]
    role: String,
}

/// POST /api/admin/users.
pub async fn create_user(State(h): State<Arc<Admin>>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            let in_: CreateUserInput = ctx.json()?;
            let role = if in_.role.is_empty() {
                ROLE_USER
            } else {
                in_.role.as_str()
            };
            let role = valid_role(role)?;
            let nu = validate_signup(&in_.email, &in_.name, &in_.password, &role)?;
            let u = h.accounts.create_user(ctx.actor()?, &nu).await?;
            ok(UserView::from(&u))
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateUserInput {
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    disabled: Option<bool>,
    #[serde(default)]
    password: Option<String>,
}

impl UpdateUserInput {
    fn validate(&self) -> Result<UserPatch, Error> {
        Ok(UserPatch {
            email: self.email.as_deref().map(valid_email).transpose()?,
            name: self
                .name
                .as_deref()
                .map(|n| valid_name(n, ""))
                .transpose()?,
            role: self.role.as_deref().map(valid_role).transpose()?,
            disabled: self.disabled,
            password: self.password.as_deref().map(valid_password).transpose()?,
        })
    }
}

/// PATCH /api/admin/users/{id}. Disabling signs the user out everywhere.
pub async fn update_user(
    State(h): State<Arc<Admin>>,
    Path(id): Path<String>,
    ctx: Ctx,
) -> Response {
    ctx.reply(
        async {
            let in_: UpdateUserInput = ctx.json()?;
            let patch = in_.validate()?;
            let u = h.accounts.update_user(ctx.actor()?, &id, &patch).await?;
            ok(UserView::from(&u))
        }
        .await,
    )
}

/// DELETE /api/admin/users/{id}.
pub async fn delete_user(
    State(h): State<Arc<Admin>>,
    Path(id): Path<String>,
    ctx: Ctx,
) -> Response {
    ctx.reply(
        async {
            h.accounts.delete_user(ctx.actor()?, &id).await?;
            ok(Empty {})
        }
        .await,
    )
}
