//! The user's upstream mailboxes: list, add (IMAP + SMTP), test, change, pause,
//! resume, make default and delete.

use std::net::IpAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::Response;
use axum::routing::{get, post};
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};

use super::admin::{Ctx, Empty, Error, UpstreamAccess, null_default, ok, rfc3339};
use super::admin_validate::{
    MAX_SECRET_LEN, ProxyBody, empty_is_keep, valid_email, valid_name, valid_proxy,
};
use crate::model::{GoTime, Upstream, User};
use crate::pkg::imapc::{TLS_IMPLICIT, TLS_NONE, TLS_STARTTLS};
use crate::service::errors::Error as ServiceError;
use crate::service::upstream::{Capabilities, SENT_COPY_AUTO, SENT_COPY_GATEWAY, SENT_COPY_SERVER};
use crate::service::upstreams::{Endpoint, UpstreamDetail, UpstreamInput, Upstreams};

/// The upstream routes (full paths, state applied), for `router::admin_routes`.
pub fn routes(ups: Arc<Upstreams>) -> Router {
    Router::new()
        .route(
            "/api/admin/upstreams",
            get(list_upstreams).post(create_upstream),
        )
        .route("/api/admin/upstreams/test", post(test_upstream))
        .route(
            "/api/admin/upstreams/{id}",
            get(get_upstream)
                .patch(update_upstream)
                .delete(delete_upstream),
        )
        .route("/api/admin/upstreams/{id}/test", post(test_stored_upstream))
        .route("/api/admin/upstreams/{id}/pause", post(pause_upstream))
        .route("/api/admin/upstreams/{id}/resume", post(resume_upstream))
        .route("/api/admin/upstreams/{id}/default", post(default_upstream))
        .with_state(ups)
}

/// Identities, send-test and re-authorisation find `{id}` the way the upstream
/// routes do.
impl UpstreamAccess for Upstreams {
    fn get<'a>(
        &'a self,
        actor: &'a User,
        public_id: &'a str,
    ) -> BoxFuture<'a, Result<Upstream, ServiceError>> {
        Box::pin(self.find_row(actor, public_id))
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EndpointBody {
    #[serde(default, deserialize_with = "null_default")]
    host: String,
    #[serde(default, deserialize_with = "null_default")]
    port: i64,
    #[serde(default, deserialize_with = "null_default")]
    tls: String,
    #[serde(default, deserialize_with = "null_default")]
    username: String,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpstreamBody {
    /// Admins: whose upstream; default the signed-in user.
    #[serde(default, deserialize_with = "null_default")]
    user: String,
    #[serde(default, deserialize_with = "null_default")]
    name: String,
    #[serde(default, deserialize_with = "null_default")]
    email: String,
    #[serde(default)]
    imap: Option<EndpointBody>,
    #[serde(default)]
    smtp: Option<EndpointBody>,
    #[serde(default)]
    proxy: Option<ProxyBody>,
    /// auto, gateway or server (see README "Sending").
    #[serde(rename = "sentCopy", default, deserialize_with = "null_default")]
    sent_copy: String,
}

impl UpstreamBody {
    /// Validates the input. `creating` requires every IMAP field and a password.
    fn to_service(&self, creating: bool) -> Result<UpstreamInput, Error> {
        let mut out = UpstreamInput::default();
        if creating || !self.email.is_empty() {
            out.email = valid_email(&self.email)?;
        }
        if creating || !self.name.is_empty() {
            out.name = valid_name(&self.name, &out.email)?;
        }
        if creating && self.imap.is_none() {
            return Err(Error::InvalidHost);
        }
        if let Some(imap) = &self.imap {
            let ep = valid_endpoint(imap, &out.email)?;
            if creating && ep.password.is_none() {
                return Err(Error::MissingPassword);
            }
            out.imap = Some(ep);
        }
        if let Some(smtp) = &self.smtp {
            out.smtp = Some(valid_endpoint(smtp, "")?);
        }
        if let Some(p) = &self.proxy {
            out.proxy = Some(valid_proxy(p)?);
        }
        match self.sent_copy.as_str() {
            "" | SENT_COPY_AUTO | SENT_COPY_GATEWAY | SENT_COPY_SERVER => {
                out.sent_copy.clone_from(&self.sent_copy);
            }
            _ => return Err(Error::InvalidSentCopy),
        }
        Ok(out)
    }
}

fn valid_endpoint(e: &EndpointBody, default_user: &str) -> Result<Endpoint, Error> {
    let host = e.host.trim().to_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    if host.is_empty()
        || host.len() > 253
        || host.contains([' ', '/', '\\', '@', ':']) && host.parse::<IpAddr>().is_err()
    {
        return Err(Error::InvalidHost);
    }
    if !(1..=65535).contains(&e.port) {
        return Err(Error::InvalidPort);
    }
    if ![TLS_IMPLICIT, TLS_STARTTLS, TLS_NONE].contains(&e.tls.as_str()) {
        return Err(Error::InvalidTlsMode);
    }
    let mut user = e.username.trim();
    if user.is_empty() {
        user = default_user;
    }
    if user.len() > 254 {
        return Err(Error::InvalidName);
    }
    if e.password
        .as_ref()
        .is_some_and(|p| p.len() > MAX_SECRET_LEN)
    {
        return Err(Error::InvalidPassword);
    }
    Ok(Endpoint {
        host: host.to_owned(),
        port: e.port,
        tls: e.tls.clone(),
        username: user.to_owned(),
        password: empty_is_keep(e.password.as_deref()),
    })
}

#[derive(Serialize)]
struct EndpointView {
    host: String,
    port: i64,
    tls: String,
    username: String,
    #[serde(rename = "hasPassword")]
    has_password: bool,
}

#[derive(Serialize)]
struct ProxyView {
    mode: String,
    url: String,
    #[serde(rename = "hasPassword")]
    has_password: bool,
}

#[derive(Serialize)]
struct InitialSyncView {
    done: i64,
    total: i64,
}

#[derive(Serialize)]
struct UpstreamStatusView {
    state: String,
    code: Option<i64>,
    since: Option<String>,
    /// The mail server's own last error text.
    detail: String,
    #[serde(rename = "initialSync")]
    initial_sync: Option<InitialSyncView>,
}

/// `{}` until the server's capabilities are known.
#[derive(Serialize)]
#[serde(untagged)]
enum CapabilitiesView {
    Known(Capabilities),
    Unknown(Empty),
}

#[derive(Serialize)]
struct UpstreamView {
    /// The JMAP accountId.
    id: String,
    #[serde(rename = "userId")]
    user_id: String,
    kind: String,
    name: String,
    email: String,
    imap: EndpointView,
    smtp: EndpointView,
    proxy: ProxyView,
    paused: bool,
    #[serde(rename = "isDefault")]
    is_default: bool,
    #[serde(rename = "sentCopy")]
    sent_copy: String,
    /// `email` is only the sign-in name; the mailbox's own address (the From of sent
    /// mail) is not known yet. PATCH email to set it.
    #[serde(rename = "addressPending")]
    address_pending: bool,
    status: UpstreamStatusView,
    capabilities: CapabilitiesView,
    /// Folders (Gmail: labels); null until the first sync is done.
    mailboxes: Option<i64>,
    #[serde(rename = "createdAt")]
    created_at: String,
}

fn has(v: &Option<String>) -> bool {
    v.as_deref().is_some_and(|s| !s.is_empty())
}

fn text(v: &Option<String>) -> String {
    v.clone().unwrap_or_default()
}

impl From<&UpstreamDetail> for UpstreamView {
    fn from(d: &UpstreamDetail) -> Self {
        let u = &d.row;
        let live = &d.live;
        let status = UpstreamStatusView {
            state: live.state.clone(),
            code: (live.code != 0).then_some(live.code),
            since: live.since.as_ref().map(rfc3339),
            detail: live.error.clone(),
            initial_sync: live.progress.as_ref().map(|p| InitialSyncView {
                done: p.done,
                total: p.total,
            }),
        };
        Self {
            id: u.public_id.clone(),
            user_id: d.owner_public_id.clone(),
            kind: u.kind.clone(),
            name: u.name.clone(),
            email: u.email.clone(),
            imap: EndpointView {
                host: text(&u.imap_host),
                port: u.imap_port.unwrap_or_default(),
                tls: text(&u.imap_tls),
                username: text(&u.imap_username),
                has_password: has(&u.password_sealed),
            },
            smtp: EndpointView {
                host: text(&u.smtp_host),
                port: u.smtp_port.unwrap_or_default(),
                tls: text(&u.smtp_tls),
                username: text(&u.smtp_username),
                has_password: has(&u.smtp_password_sealed) || has(&u.password_sealed),
            },
            proxy: ProxyView {
                mode: u.proxy_mode.clone(),
                url: text(&u.proxy_url),
                has_password: has(&u.proxy_password_sealed),
            },
            paused: u.paused,
            is_default: u.is_default,
            sent_copy: u.sent_copy.clone(),
            address_pending: u.address_pending,
            status,
            capabilities: match d.capabilities {
                Some(c) => CapabilitiesView::Known(c),
                None => CapabilitiesView::Unknown(Empty {}),
            },
            mailboxes: d.mailboxes,
            created_at: rfc3339(&u.created_at.unwrap_or_else(GoTime::zero).0),
        }
    }
}

/// GET /api/admin/upstreams[?user=<publicId>].
pub async fn list_upstreams(State(ups): State<Arc<Upstreams>>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            let list = ups.list(ctx.actor()?, &ctx.query("user")).await?;
            ok(list.iter().map(UpstreamView::from).collect::<Vec<_>>())
        }
        .await,
    )
}

/// POST /api/admin/upstreams — an IMAP + SMTP mailbox.
pub async fn create_upstream(State(ups): State<Arc<Upstreams>>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            let in_: UpstreamBody = ctx.json()?;
            let svc = in_.to_service(true)?;
            let d = ups.create_imap(ctx.actor()?, &in_.user, svc).await?;
            ok(UpstreamView::from(&d))
        }
        .await,
    )
}

/// POST /api/admin/upstreams/test — tries settings without saving them.
pub async fn test_upstream(State(ups): State<Arc<Upstreams>>, ctx: Ctx) -> Response {
    ctx.reply(
        async {
            let in_: UpstreamBody = ctx.json()?;
            let svc = in_.to_service(true)?;
            ok(ups.test(ctx.actor()?, "", svc).await?)
        }
        .await,
    )
}

/// GET /api/admin/upstreams/{id}.
pub async fn get_upstream(
    State(ups): State<Arc<Upstreams>>,
    Path(id): Path<String>,
    ctx: Ctx,
) -> Response {
    ctx.reply(
        async {
            let d = ups.get(ctx.actor()?, &id).await?;
            ok(UpstreamView::from(&d))
        }
        .await,
    )
}

/// PATCH /api/admin/upstreams/{id} — sections left out stay; empty passwords keep
/// the stored ones.
pub async fn update_upstream(
    State(ups): State<Arc<Upstreams>>,
    Path(id): Path<String>,
    ctx: Ctx,
) -> Response {
    ctx.reply(
        async {
            let in_: UpstreamBody = ctx.json()?;
            let svc = in_.to_service(false)?;
            let d = ups.update(ctx.actor()?, &id, svc).await?;
            ok(UpstreamView::from(&d))
        }
        .await,
    )
}

/// POST /api/admin/upstreams/{id}/test — with optional changes on top of the saved
/// settings (not saved).
pub async fn test_stored_upstream(
    State(ups): State<Arc<Upstreams>>,
    Path(id): Path<String>,
    ctx: Ctx,
) -> Response {
    ctx.reply(
        async {
            let in_: UpstreamBody = if ctx.has_body() {
                ctx.json()?
            } else {
                UpstreamBody::default()
            };
            let svc = in_.to_service(false)?;
            ok(ups.test(ctx.actor()?, &id, svc).await?)
        }
        .await,
    )
}

/// POST /api/admin/upstreams/{id}/pause.
pub async fn pause_upstream(
    State(ups): State<Arc<Upstreams>>,
    Path(id): Path<String>,
    ctx: Ctx,
) -> Response {
    set_paused(&ups, &id, &ctx, true).await
}

/// POST /api/admin/upstreams/{id}/resume.
pub async fn resume_upstream(
    State(ups): State<Arc<Upstreams>>,
    Path(id): Path<String>,
    ctx: Ctx,
) -> Response {
    set_paused(&ups, &id, &ctx, false).await
}

async fn set_paused(ups: &Upstreams, id: &str, ctx: &Ctx, paused: bool) -> Response {
    ctx.reply(
        async {
            let d = ups.set_paused(ctx.actor()?, id, paused).await?;
            ok(UpstreamView::from(&d))
        }
        .await,
    )
}

/// POST /api/admin/upstreams/{id}/default.
pub async fn default_upstream(
    State(ups): State<Arc<Upstreams>>,
    Path(id): Path<String>,
    ctx: Ctx,
) -> Response {
    ctx.reply(
        async {
            let d = ups.set_default(ctx.actor()?, &id).await?;
            ok(UpstreamView::from(&d))
        }
        .await,
    )
}

/// DELETE /api/admin/upstreams/{id}.
pub async fn delete_upstream(
    State(ups): State<Arc<Upstreams>>,
    Path(id): Path<String>,
    ctx: Ctx,
) -> Response {
    ctx.reply(
        async {
            ups.delete(ctx.actor()?, &id).await?;
            ok(Empty {})
        }
        .await,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(host: &str, port: i64, tls: &str) -> EndpointBody {
        EndpointBody {
            host: host.into(),
            port,
            tls: tls.into(),
            ..Default::default()
        }
    }

    #[test]
    fn endpoints() {
        let ep = valid_endpoint(&endpoint(" IMAP.Example.com. ", 993, "tls"), "me").unwrap();
        assert_eq!(
            (ep.host.as_str(), ep.username.as_str()),
            ("imap.example.com", "me")
        );
        assert!(valid_endpoint(&endpoint("::1", 143, "plain"), "").is_ok());
        for (host, port, tls) in [
            ("", 993, "tls"),
            ("a b", 993, "tls"),
            ("me@host", 993, "tls"),
            ("host:993", 993, "tls"),
        ] {
            assert!(matches!(
                valid_endpoint(&endpoint(host, port, tls), ""),
                Err(Error::InvalidHost)
            ));
        }
        assert!(matches!(
            valid_endpoint(&endpoint("h", 0, "tls"), ""),
            Err(Error::InvalidPort)
        ));
        assert!(matches!(
            valid_endpoint(&endpoint("h", 993, "ssl"), ""),
            Err(Error::InvalidTlsMode)
        ));
    }

    #[test]
    fn creating_needs_imap_and_password() {
        let mut b = UpstreamBody {
            name: "Work".into(),
            email: "me@example.com".into(),
            ..Default::default()
        };
        assert!(matches!(b.to_service(true), Err(Error::InvalidHost)));
        b.imap = Some(endpoint("imap.example.com", 993, "tls"));
        assert!(matches!(b.to_service(true), Err(Error::MissingPassword)));
        b.imap.as_mut().unwrap().password = Some("secret".into());
        let s = b.to_service(true).unwrap();
        assert_eq!(s.imap.unwrap().username, "me@example.com");
        b.sent_copy = "sometimes".into();
        assert!(matches!(b.to_service(true), Err(Error::InvalidSentCopy)));
        // Updates may leave everything out.
        assert_eq!(
            UpstreamBody::default().to_service(false).unwrap(),
            UpstreamInput::default()
        );
    }
}
