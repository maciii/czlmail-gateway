use chrono::{DateTime, Utc};
use serde::Serialize;

use super::errors::Error;
use super::oauth::{self, SecretState};
use super::oauth_flow::{OAuth, lock};
use super::system::go_opt_time_json;
use crate::model::{GoTime, OAuthApp, User};
use crate::pkg::crypto::{Aad, PURPOSE_OAUTH_CLIENT};

fn oauth_app_aad(provider: &str) -> Aad<'_> {
    Aad {
        table: "oauth_apps",
        row_id: provider,
        column: "client_secret_sealed",
    }
}

/// A provider's app settings, for the admin.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthAppView {
    pub provider: String,
    pub configured: bool,
    pub client_id: String,
    pub has_secret: bool,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tenant: String,
    #[serde(serialize_with = "go_opt_time_json")]
    pub secret_expires_at: Option<DateTime<Utc>>,
    /// unknown / ok / expiring (within 30 days) / expired.
    pub secret_state: SecretState,
    /// The tenant-wide consent link (Microsoft), once a client id is stored.
    #[serde(rename = "adminConsentUrl", skip_serializing_if = "String::is_empty")]
    pub admin_consent_url: String,
    #[serde(serialize_with = "go_opt_time_json")]
    pub updated_at: Option<DateTime<Utc>>,
}

/// Changes a provider's app. A `None` or empty client secret keeps the stored one; a
/// `None` expiry clears it.
#[derive(Debug, Clone, Default)]
pub struct OAuthAppInput {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub tenant: String,
    pub secret_expires_at: Option<DateTime<Utc>>,
}

fn non_empty(s: Option<&str>) -> bool {
    s.is_some_and(|s| !s.is_empty())
}

impl OAuth {
    /// Every provider's app settings (site admins only).
    pub async fn list_apps(&self, actor: &User) -> Result<Vec<OAuthAppView>, Error> {
        if !actor.is_admin() {
            return Err(Error::Forbidden);
        }
        let rows: Vec<OAuthApp> = sqlx::query_as("SELECT * FROM oauth_apps")
            .fetch_all(&self.db)
            .await?;
        Ok(self
            .provider_names()
            .into_iter()
            .map(|name| {
                let row = rows.iter().find(|r| r.provider == name);
                self.app_view(&name, row)
            })
            .collect())
    }

    fn app_view(&self, name: &str, row: Option<&OAuthApp>) -> OAuthAppView {
        let p = self.provider(name);
        let mut v = OAuthAppView {
            provider: name.to_owned(),
            configured: false,
            client_id: String::new(),
            has_secret: false,
            redirect_uri: self.redirect_uri(name),
            scopes: p.as_ref().map(|p| p.scopes.clone()).unwrap_or_default(),
            tenant: String::new(),
            secret_expires_at: None,
            secret_state: SecretState::Unknown,
            admin_consent_url: String::new(),
            updated_at: None,
        };
        if let Some(row) = row {
            let has_secret = non_empty(row.client_secret_sealed.as_deref());
            v.client_id.clone_from(&row.client_id);
            v.has_secret = has_secret;
            v.tenant = row.tenant.clone().unwrap_or_default();
            v.secret_expires_at = row.secret_expires_at.map(|t| t.0);
            v.configured = !row.client_id.is_empty() && has_secret;
            v.updated_at = Some(row.updated_at.unwrap_or_else(GoTime::zero).0);
            if let Some(consent) = p.as_ref().and_then(|p| p.admin_consent_url)
                && !row.client_id.is_empty()
            {
                v.admin_consent_url = consent(&row.client_id, &v.redirect_uri, &v.tenant);
            }
        }
        v.secret_state = oauth::secret_state_at(v.secret_expires_at, self.now());
        v
    }

    /// Stores a provider's app settings (site admins only). The secret is required the
    /// first time.
    pub async fn put_app(
        &self,
        actor: &User,
        provider: &str,
        in_: &OAuthAppInput,
    ) -> Result<OAuthAppView, Error> {
        if !actor.is_admin() {
            return Err(Error::Forbidden);
        }
        if self.provider(provider).is_none() {
            return Err(Error::OAuthProviderNotFound);
        }
        let id = in_.client_id.trim();
        if id.is_empty() || id.len() > 256 || id.contains([' ', '\t', '\r', '\n']) {
            return Err(Error::InvalidClientId);
        }
        let existing: Option<OAuthApp> =
            sqlx::query_as("SELECT * FROM oauth_apps WHERE provider = ? LIMIT 1")
                .bind(provider)
                .fetch_optional(&self.db)
                .await?;
        let now = GoTime::now();
        let mut row = existing.unwrap_or_else(|| OAuthApp {
            provider: provider.to_owned(),
            client_id: String::new(),
            client_secret_sealed: Some(String::new()),
            tenant: Some(String::new()),
            secret_expires_at: None,
            updated_by: Some(String::new()),
            created_at: Some(now),
            updated_at: Some(now),
        });
        provider.clone_into(&mut row.provider);
        id.clone_into(&mut row.client_id);
        row.tenant = Some(in_.tenant.trim().to_owned());
        row.secret_expires_at = in_.secret_expires_at.map(GoTime);
        row.updated_by = Some(actor.public_id.clone());
        if let Some(secret) = in_.client_secret.as_deref().filter(|s| !s.is_empty()) {
            if secret.len() > 1024 {
                return Err(Error::MissingClientSecret);
            }
            row.client_secret_sealed = Some(self.ring.seal(
                PURPOSE_OAUTH_CLIENT,
                oauth_app_aad(provider),
                secret.as_bytes(),
            )?);
        }
        if !non_empty(row.client_secret_sealed.as_deref()) {
            return Err(Error::MissingClientSecret);
        }
        if row.created_at.is_none_or(|t| t.is_zero()) {
            row.created_at = Some(now);
        }
        row.updated_at = Some(now);
        // created_at is kept on conflict, as GORM's UpdateAll leaves it.
        sqlx::query(
            "INSERT INTO oauth_apps (provider, client_id, client_secret_sealed, tenant, secret_expires_at, updated_by, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (provider) DO UPDATE SET client_id = excluded.client_id, client_secret_sealed = excluded.client_secret_sealed, \
             tenant = excluded.tenant, secret_expires_at = excluded.secret_expires_at, updated_by = excluded.updated_by, \
             updated_at = excluded.updated_at",
        )
        .bind(&row.provider)
        .bind(&row.client_id)
        .bind(&row.client_secret_sealed)
        .bind(&row.tenant)
        .bind(row.secret_expires_at)
        .bind(&row.updated_by)
        .bind(row.created_at)
        .bind(row.updated_at)
        .execute(&self.db)
        .await?;
        self.app_changed(provider).await;
        Ok(self.app_view(provider, Some(&row)))
    }

    /// Removes a provider's app. Its upstreams stay but cannot refresh tokens until an
    /// app is configured again.
    pub async fn delete_app(&self, actor: &User, provider: &str) -> Result<(), Error> {
        if !actor.is_admin() {
            return Err(Error::Forbidden);
        }
        if self.provider(provider).is_none() {
            return Err(Error::OAuthProviderNotFound);
        }
        sqlx::query("DELETE FROM oauth_apps WHERE provider = ?")
            .bind(provider)
            .execute(&self.db)
            .await?;
        self.app_changed(provider).await;
        Ok(())
    }

    /// The provider with the stored app credentials.
    pub(super) async fn client(&self, provider: &str) -> Result<oauth::Client, Error> {
        let mut p = self
            .provider(provider)
            .ok_or(Error::OAuthProviderNotFound)?;
        let row: Option<OAuthApp> =
            sqlx::query_as("SELECT * FROM oauth_apps WHERE provider = ? LIMIT 1")
                .bind(provider)
                .fetch_optional(&self.db)
                .await?;
        let Some(row) =
            row.filter(|r| !r.client_id.is_empty() && non_empty(r.client_secret_sealed.as_deref()))
        else {
            return Err(Error::OAuthAppNotConfigured);
        };
        let secret = self.ring.open(
            PURPOSE_OAUTH_CLIENT,
            oauth_app_aad(provider),
            row.client_secret_sealed.as_deref().unwrap_or_default(),
        )?;
        if let Some(with_tenant) = p.with_tenant {
            p = with_tenant(p.clone(), row.tenant.as_deref().unwrap_or_default());
        }
        Ok(oauth::Client {
            provider: p,
            client_id: row.client_id,
            client_secret: String::from_utf8_lossy(&secret).into_owned(),
            redirect_url: self.redirect_uri(provider),
        })
    }

    /// Drops every cached token, so the next refresh uses the new app. Upstreams that
    /// stopped on the old app's invalid_client are restarted.
    async fn app_changed(&self, provider: &str) {
        let Some(p) = self.provider(provider) else {
            return;
        };
        lock(&self.tokens).clear();
        let rows: Result<Vec<crate::model::Upstream>, sqlx::Error> =
            sqlx::query_as("SELECT * FROM upstreams WHERE kind = ? AND status = ?")
                .bind(&p.kind)
                .bind("authRequired")
                .fetch_all(&self.db)
                .await;
        let Ok(rows) = rows else {
            return;
        };
        for row in rows {
            self.mgr.restart_in_background(row);
        }
    }
}
