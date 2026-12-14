//! The admin overview: upstream cards, online clients, to-dos and the trend.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};

use super::accounts::Clock;
use super::errors::Error;
use super::metrics::{self, Recorder, Trend};
use super::system::System;
use crate::model::User;

pub use crate::pkg::jmapserver::{
    UPSTREAM_AUTH_REQUIRED, UPSTREAM_OK, UPSTREAM_PAUSED, UPSTREAM_SYNCING, UPSTREAM_UNREACHABLE,
};

/// One upstream mailbox on the overview.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamCard {
    /// JMAP account id.
    pub id: String,
    /// imap, gmail, microsoft.
    pub kind: String,
    pub name: String,
    pub email: String,
    /// The gateway user it belongs to.
    #[serde(rename = "ownerEmail")]
    pub owner_email: String,
    pub status: String,
    #[serde(rename = "statusSince")]
    pub status_since: Option<DateTime<Utc>>,
    /// Upstream code (40110, 50210, …) or 0.
    pub code: i64,
    /// notify, idle, push, poll; "" while unknown.
    #[serde(rename = "watchMode")]
    pub watch_mode: String,
    /// Omitted when unknown (not running yet).
    #[serde(
        rename = "lastSyncAt",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub last_sync_at: Option<DateTime<Utc>>,
    /// Null once the first import is done.
    #[serde(rename = "initialSync")]
    pub initial_sync: Option<SyncProgress>,
    #[serde(rename = "lastError")]
    pub last_error: Option<UpstreamFailure>,
    /// Null: direct connection.
    pub proxy: Option<ProxyInfo>,
}

/// The first import's progress in messages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncProgress {
    pub done: i64,
    pub total: i64,
}

/// The last failure talking to an upstream (Go `UpstreamError`). `msg` is the
/// gateway's own English identifier, never the upstream server's reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamFailure {
    pub code: i64,
    pub msg: String,
    pub at: DateTime<Utc>,
}

/// How an upstream connects. `host` never includes credentials.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyInfo {
    /// default (the gateway's default proxy) or custom.
    pub mode: String,
    pub host: String,
}

/// Lists upstream mailboxes for the overview. `owner_public_id` "" lists every
/// user's. `Upstreams` implements it.
#[async_trait]
pub trait UpstreamSource: Send + Sync {
    async fn list_upstreams(&self, owner_public_id: &str) -> Result<Vec<UpstreamCard>, Error>;
}

/// An OAuth client secret with an expiry date (Microsoft's expire).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthSecret {
    pub provider: String,
    #[serde(rename = "expiresAt")]
    pub expires_at: DateTime<Utc>,
}

/// Lists the OAuth client secrets that have an expiry date.
#[async_trait]
pub trait OAuthSecretSource: Send + Sync {
    async fn oauth_secrets(&self) -> Result<Vec<OAuthSecret>, Error>;
}

/// Overview scopes.
pub const SCOPE_MINE: &str = "mine";
pub const SCOPE_ALL: &str = "all";

/// How early an expiring OAuth secret becomes a to-do.
pub const SECRET_EXPIRY_WARNING: TimeDelta = TimeDelta::days(30);

/// How many upstreams get their own trend series; the rest merge.
const TREND_TOP: usize = 5;

/// To-do kinds.
pub const TODO_REAUTH: &str = "reauth";
pub const TODO_SECRET_EXPIRING: &str = "oauthSecretExpiring";
pub const TODO_MASTER_KEY_BACKUP: &str = "masterKeyBackup";

/// Something an admin or user should act on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Todo {
    pub kind: String,
    /// danger, warning.
    pub severity: String,
    #[serde(
        rename = "upstreamId",
        skip_serializing_if = "String::is_empty",
        default
    )]
    pub upstream_id: String,
    /// Upstream name or provider.
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub name: String,
    #[serde(rename = "dueAt", skip_serializing_if = "Option::is_none", default)]
    pub due_at: Option<DateTime<Utc>>,
}

/// The admin overview.
#[derive(Debug, Clone, Serialize)]
pub struct OverviewView {
    #[serde(rename = "generatedAt")]
    pub generated_at: DateTime<Utc>,
    pub scope: String,
    pub upstreams: Vec<UpstreamCard>,
    #[serde(rename = "statusCounts")]
    pub status_counts: BTreeMap<String, i64>,
    #[serde(rename = "onlineClients")]
    pub online_clients: usize,
    pub todos: Vec<Todo>,
    pub trend: Trend,
}

/// Assembles the overview page. `upstreams` and `secrets` may be `None`.
pub struct Overview {
    pub upstreams: Option<Arc<dyn UpstreamSource>>,
    pub secrets: Option<Arc<dyn OAuthSecretSource>>,
    pub metrics: Arc<Recorder>,
    pub system: Option<Arc<System>>,
    pub now: Option<Clock>,
}

impl Overview {
    /// The overview. Scope "" is "all" for admins and "mine" for users; only
    /// admins may ask for "all".
    pub async fn get(
        &self,
        actor: &User,
        scope: &str,
        range_name: &str,
    ) -> Result<OverviewView, Error> {
        let admin = actor.is_admin();
        let scope = match scope {
            "" if admin => SCOPE_ALL,
            "" | SCOPE_MINE => SCOPE_MINE,
            SCOPE_ALL if admin => SCOPE_ALL,
            SCOPE_ALL => return Err(Error::Forbidden),
            _ => return Err(Error::InvalidScope),
        };
        let range_name = if range_name.is_empty() {
            "24h"
        } else {
            range_name
        };
        if metrics::range(range_name).is_none() {
            return Err(Error::InvalidRange);
        }
        let owner = if scope == SCOPE_ALL {
            ""
        } else {
            actor.public_id.as_str()
        };
        let cards = match &self.upstreams {
            Some(src) => src.list_upstreams(owner).await?,
            None => Vec::new(),
        };
        let now = self.now.as_ref().map_or_else(Utc::now, |f| f());
        let mut ids = Vec::with_capacity(cards.len());
        let mut status_counts = BTreeMap::new();
        let mut todos = Vec::new();
        for c in &cards {
            ids.push(c.id.clone());
            *status_counts.entry(c.status.clone()).or_default() += 1;
            if c.status == UPSTREAM_AUTH_REQUIRED {
                todos.push(Todo {
                    kind: TODO_REAUTH.to_owned(),
                    severity: "danger".to_owned(),
                    upstream_id: c.id.clone(),
                    name: c.name.clone(),
                    due_at: None,
                });
            }
        }
        let online_clients = self.system.as_ref().map_or(0, |s| s.streams(owner));
        if admin {
            todos.extend(self.admin_todos(now).await?);
        }
        let trend = self
            .metrics
            .trend(&ids, range_name, TREND_TOP)
            .await
            .map_err(|e| match e {
                metrics::Error::UnknownRange => Error::InvalidRange,
                metrics::Error::Db(e) => Error::Db(e),
            })?;
        Ok(OverviewView {
            generated_at: now,
            scope: scope.to_owned(),
            upstreams: cards,
            status_counts,
            online_clients,
            todos,
            trend,
        })
    }

    async fn admin_todos(&self, now: DateTime<Utc>) -> Result<Vec<Todo>, Error> {
        let mut out = Vec::new();
        if let Some(src) = &self.secrets {
            for s in src.oauth_secrets().await? {
                if s.expires_at - now > SECRET_EXPIRY_WARNING {
                    continue;
                }
                let severity = if s.expires_at > now {
                    "warning"
                } else {
                    "danger"
                };
                out.push(Todo {
                    kind: TODO_SECRET_EXPIRING.to_owned(),
                    severity: severity.to_owned(),
                    upstream_id: String::new(),
                    name: s.provider,
                    due_at: Some(s.expires_at),
                });
            }
        }
        if let Some(sys) = &self.system
            && sys.master_key_backup_confirmed_at().await?.is_none()
        {
            out.push(Todo {
                kind: TODO_MASTER_KEY_BACKUP.to_owned(),
                severity: "warning".to_owned(),
                ..Todo::default()
            });
        }
        Ok(out)
    }
}
