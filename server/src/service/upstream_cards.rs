//! Upstream mailboxes as overview cards.

use async_trait::async_trait;
use chrono::Utc;
use sqlx::{FromRow, Row};

use super::errors::Error;
use super::overview::{
    ProxyInfo, SyncProgress, UPSTREAM_AUTH_REQUIRED, UPSTREAM_SYNCING, UPSTREAM_UNREACHABLE,
    UpstreamCard, UpstreamFailure, UpstreamSource,
};
use super::settings::SETTING_PROXY_DEFAULT;
use super::upstream::Capabilities;
use super::upstreams::{Upstreams, text};
use crate::model::{PROXY_CUSTOM, PROXY_NONE, Upstream};
use crate::pkg::jmapserver::{
    CODE_UPSTREAM_AUTH_REQUIRED, CODE_UPSTREAM_RATE_LIMITED, CODE_UPSTREAM_UNREACHABLE,
};
use crate::pkg::netx;

/// The public identifier of an upstream status code; the upstream server's own
/// text stays in the admin's mailbox page and the logs.
fn upstream_error_msg(code: i64) -> Option<&'static str> {
    match code {
        CODE_UPSTREAM_AUTH_REQUIRED => Some("auth_required"),
        CODE_UPSTREAM_UNREACHABLE => Some("unreachable"),
        CODE_UPSTREAM_RATE_LIMITED => Some("rate_limited"),
        _ => None,
    }
}

#[async_trait]
impl UpstreamSource for Upstreams {
    /// `owner_public_id`'s upstreams, or every user's for "".
    async fn list_upstreams(&self, owner_public_id: &str) -> Result<Vec<UpstreamCard>, Error> {
        let mut sql = String::from(
            "SELECT upstreams.*, users.public_id AS owner_public_id, users.email AS owner_email \
             FROM upstreams JOIN users ON users.id = upstreams.user_id",
        );
        if !owner_public_id.is_empty() {
            sql.push_str(" WHERE users.public_id = ?");
        }
        sql.push_str(" ORDER BY users.id, upstreams.id");
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
        if !owner_public_id.is_empty() {
            q = q.bind(owner_public_id);
        }
        let rows = q.fetch_all(&self.db).await?;
        let mut cards = Vec::with_capacity(rows.len());
        for r in &rows {
            let up = Upstream::from_row(r)?;
            let owner_email: String = r.try_get("owner_email")?;
            cards.push(self.card(&up, owner_email));
        }
        Ok(cards)
    }
}

impl Upstreams {
    fn card(&self, up: &Upstream, owner_email: String) -> UpstreamCard {
        let live = self.mgr.status(up);
        let mut c = UpstreamCard {
            id: up.public_id.clone(),
            kind: up.kind.clone(),
            name: up.name.clone(),
            email: up.email.clone(),
            owner_email,
            status: live.state.clone(),
            status_since: live.since.filter(|t| *t != crate::model::GoTime::zero().0),
            code: live.code,
            watch_mode: watch_mode(up).to_owned(),
            last_sync_at: live.last_sync,
            initial_sync: live.progress.map(|p| SyncProgress {
                done: p.done,
                total: p.total,
            }),
            last_error: None,
            proxy: self.proxy_info(up),
        };
        if c.status.is_empty() {
            c.status = UPSTREAM_SYNCING.to_owned();
        }
        if live.state == UPSTREAM_AUTH_REQUIRED || live.state == UPSTREAM_UNREACHABLE {
            c.last_error = Some(UpstreamFailure {
                code: live.code,
                msg: upstream_error_msg(live.code)
                    .map_or_else(|| live.state.clone(), str::to_owned),
                at: c.status_since.unwrap_or_else(Utc::now),
            });
        }
        c
    }

    /// The proxy an upstream connects through, `None` for direct; never with
    /// credentials.
    fn proxy_info(&self, up: &Upstream) -> Option<ProxyInfo> {
        let (mode, url) = match up.proxy_mode.as_str() {
            PROXY_NONE => return None,
            PROXY_CUSTOM => ("custom", text(&up.proxy_url).to_owned()),
            _ => {
                let def = self.settings.string(SETTING_PROXY_DEFAULT);
                if def.is_empty() {
                    return None;
                }
                ("default", def)
            }
        };
        let host = netx::parse_proxy_url(&url)
            .map(|p| netx::join_host_port(&p.host, &p.port.to_string()))
            .unwrap_or_default();
        Some(ProxyInfo {
            mode: mode.to_owned(),
            host,
        })
    }
}

/// How the gateway learns about changes, from the server's capabilities.
fn watch_mode(up: &Upstream) -> &'static str {
    let caps = text(&up.server_caps);
    if caps.is_empty() {
        return "";
    }
    match serde_json::from_str::<Capabilities>(caps) {
        Err(_) => "",
        Ok(c) if c.notify => "notify",
        Ok(c) if c.idle => "idle",
        Ok(_) => "poll",
    }
}
