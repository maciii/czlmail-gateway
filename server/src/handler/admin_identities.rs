//! Sending identities of an upstream and its test send.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::response::Response;
use serde::{Deserialize, Serialize};

use super::admin::{Admin, Ctx, Empty, Error, ok, rfc3339};
use crate::model::{GoTime, IDENTITY_ALIAS, Identity};
use crate::service::errors::Error as ServiceError;
use crate::service::submission::{self, Address, IdentityInput, decode_addresses};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityBody {
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "replyTo", default)]
    reply_to: Option<Vec<Address>>,
    #[serde(default)]
    bcc: Option<Vec<Address>>,
    #[serde(rename = "textSignature", default)]
    text_signature: Option<String>,
    #[serde(rename = "htmlSignature", default)]
    html_signature: Option<String>,
}

impl From<IdentityBody> for IdentityInput {
    fn from(b: IdentityBody) -> Self {
        Self {
            email: b.email,
            name: b.name,
            reply_to: b.reply_to,
            bcc: b.bcc,
            text_signature: b.text_signature,
            html_signature: b.html_signature,
        }
    }
}

#[derive(Serialize)]
struct IdentityView {
    id: String,
    /// primary, alias, provider.
    source: String,
    email: String,
    name: String,
    #[serde(rename = "replyTo")]
    reply_to: Vec<Address>,
    bcc: Vec<Address>,
    #[serde(rename = "textSignature")]
    text_signature: String,
    #[serde(rename = "htmlSignature")]
    html_signature: String,
    #[serde(rename = "mayDelete")]
    may_delete: bool,
    #[serde(rename = "updatedAt")]
    updated_at: String,
}

impl From<&Identity> for IdentityView {
    fn from(r: &Identity) -> Self {
        Self {
            id: r.public_id.clone(),
            source: r.source.clone(),
            email: r.email.clone(),
            name: r.name.clone().unwrap_or_default(),
            reply_to: decode_addresses(r.reply_to.as_deref().unwrap_or_default()),
            bcc: decode_addresses(r.bcc.as_deref().unwrap_or_default()),
            text_signature: r.text_signature.clone().unwrap_or_default(),
            html_signature: r.html_signature.clone().unwrap_or_default(),
            may_delete: r.source == IDENTITY_ALIAS,
            updated_at: rfc3339(&r.updated_at.unwrap_or_else(GoTime::zero).0),
        }
    }
}

/// The submission service and the upstream in the path, which the actor must be
/// allowed to manage.
async fn upstream<'a>(
    h: &'a Admin,
    ctx: &Ctx,
    id: &str,
) -> Result<(&'a submission::Service, String), Error> {
    let (Some(sub), Some(ups)) = (h.submission.as_deref(), h.upstreams.as_deref()) else {
        // The routes are mounted only with both services.
        return Err(ServiceError::UpstreamNotFound.into());
    };
    let up = ups.get(ctx.actor()?, id).await?;
    Ok((sub, up.public_id))
}

/// GET /api/admin/upstreams/{id}/identities.
pub async fn list_identities(
    State(h): State<Arc<Admin>>,
    Path(id): Path<String>,
    ctx: Ctx,
) -> Response {
    ctx.reply(
        async {
            let (sub, id) = upstream(&h, &ctx, &id).await?;
            let rows = sub.identities.list(&id).await?;
            ok(rows.iter().map(IdentityView::from).collect::<Vec<_>>())
        }
        .await,
    )
}

/// POST /api/admin/upstreams/{id}/identities — an alias the mailbox may send as
/// ("*@domain" for a whole domain).
pub async fn create_identity(
    State(h): State<Arc<Admin>>,
    Path(id): Path<String>,
    ctx: Ctx,
) -> Response {
    ctx.reply(
        async {
            let (sub, id) = upstream(&h, &ctx, &id).await?;
            let in_: IdentityBody = ctx.json()?;
            let row = sub.identities.create(&id, &in_.into(), true).await?;
            ok(IdentityView::from(&row))
        }
        .await,
    )
}

/// PATCH /api/admin/upstreams/{id}/identities/{identityId}.
pub async fn update_identity(
    State(h): State<Arc<Admin>>,
    Path((id, identity_id)): Path<(String, String)>,
    ctx: Ctx,
) -> Response {
    ctx.reply(
        async {
            let (sub, id) = upstream(&h, &ctx, &id).await?;
            let in_: IdentityBody = ctx.json()?;
            let row = sub
                .identities
                .update(&id, &identity_id, &in_.into())
                .await?;
            ok(IdentityView::from(&row))
        }
        .await,
    )
}

/// DELETE /api/admin/upstreams/{id}/identities/{identityId}.
pub async fn delete_identity(
    State(h): State<Arc<Admin>>,
    Path((id, identity_id)): Path<(String, String)>,
    ctx: Ctx,
) -> Response {
    ctx.reply(
        async {
            let (sub, id) = upstream(&h, &ctx, &id).await?;
            sub.identities.delete(&id, &identity_id).await?;
            ok(Empty {})
        }
        .await,
    )
}

/// POST /api/admin/upstreams/{id}/send-test — sends a message to the mailbox itself,
/// sees whether the server keeps a Sent copy and stores the matching sentCopy strategy.
pub async fn send_test(State(h): State<Arc<Admin>>, Path(id): Path<String>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            let (sub, id) = upstream(&h, &ctx, &id).await?;
            ok(sub.test_sent_copy(&id).await?)
        }
        .await,
    )
}
