use std::sync::Arc;

use super::errors::Error;
use super::oauth::{self, Token, TokenAccount};
use super::oauth_flow::{
    OAUTH_HTTP_TIMEOUT, OAUTH_REFRESH_EARLY, OAUTH_REVOKE_TIMEOUT, OAuth, lock,
};
use crate::model::{GoTime, Upstream};
use crate::pkg::crypto::{Aad, PURPOSE_UPSTREAM_SECRET};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Caches one upstream's token. Its mutex serialises refreshes, so concurrent
/// connections that find the token stale wait for one refresh.
#[derive(Default)]
pub(crate) struct TokenEntry {
    tok: tokio::sync::Mutex<Option<Token>>,
}

/// How an upstream treats a failed token lookup (`upstream::ErrorKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenErrorKind {
    /// Network, proxy, provider outage, database: retried with backoff.
    Unreachable,
    /// The provider refused the grant (invalid_grant, invalid_client, no app): the
    /// runner stops at authRequired.
    Auth,
}

/// A failed [`OAuth::access_token`], for the upstream to classify.
#[derive(Debug, thiserror::Error)]
#[error("{op}: {source}")]
pub struct TokenError {
    pub kind: TokenErrorKind,
    pub op: &'static str,
    #[source]
    pub source: BoxError,
}

impl TokenError {
    fn new(kind: TokenErrorKind, op: &'static str, source: impl Into<BoxError>) -> Self {
        Self {
            kind,
            op,
            source: source.into(),
        }
    }
}

fn token_aad(account_id: &str) -> Aad<'_> {
    Aad {
        table: "upstreams",
        row_id: account_id,
        column: "oauth_token_sealed",
    }
}

impl OAuth {
    pub(super) fn seal_token(&self, account_id: &str, tok: &Token) -> Result<String, Error> {
        let b = serde_json::to_vec(tok).map_err(|e| Error::Internal(e.to_string()))?;
        Ok(self
            .ring
            .seal(PURPOSE_UPSTREAM_SECRET, token_aad(account_id), &b)?)
    }

    pub(super) fn open_token(&self, account_id: &str, sealed: &str) -> Result<Token, BoxError> {
        if sealed.is_empty() {
            return Err(Box::new(oauth::Error::InvalidGrant(
                "no token stored".to_owned(),
            )));
        }
        let b = self
            .ring
            .open(PURPOSE_UPSTREAM_SECRET, token_aad(account_id), sealed)?;
        Ok(serde_json::from_slice(&b)?)
    }

    /// Stores a new token set for an existing upstream. It holds the cache entry's
    /// lock, so a refresh of the old grant running meanwhile cannot write its token
    /// over the new one afterwards.
    pub(super) async fn save_token(&self, row: &mut Upstream, tok: &Token) -> Result<(), Error> {
        let sealed = self.seal_token(&row.public_id, tok)?;
        let e = self.entry(&row.public_id);
        let mut cached = e.tok.lock().await;
        sqlx::query("UPDATE upstreams SET oauth_token_sealed = ?, updated_at = ? WHERE id = ?")
            .bind(&sealed)
            .bind(GoTime::now())
            .bind(row.id)
            .execute(&self.db)
            .await?;
        row.oauth_token_sealed = Some(sealed);
        *cached = Some(tok.clone());
        Ok(())
    }

    fn entry(&self, account_id: &str) -> Arc<TokenEntry> {
        lock(&self.tokens)
            .entry(account_id.to_owned())
            .or_default()
            .clone()
    }

    fn forget_token(&self, account_id: &str) {
        lock(&self.tokens).remove(account_id);
    }

    /// The access token of an OAuth upstream (`upstream::Config::access_token`): the
    /// cached one, refreshed through `hc` (the upstream's proxy) when it has less than
    /// five minutes left. A refused refresh (invalid_grant, invalid_client, no app) is
    /// a [`TokenErrorKind::Auth`] error, so the runner stops at authRequired; anything
    /// else is [`TokenErrorKind::Unreachable`] and retried.
    pub async fn access_token(
        &self,
        account_id: &str,
        hc: &reqwest::Client,
    ) -> Result<String, TokenError> {
        let e = self.entry(account_id);
        let mut cached = e.tok.lock().await;
        let tok = match cached.as_mut() {
            Some(tok) => tok,
            None => {
                let sealed: Option<Option<String>> = sqlx::query_scalar(
                    "SELECT oauth_token_sealed FROM upstreams WHERE public_id = ? ORDER BY id LIMIT 1",
                )
                .bind(account_id)
                .fetch_optional(&self.db)
                .await
                .map_err(|e| TokenError::new(TokenErrorKind::Unreachable, "oauth token", e))?;
                let Some(sealed) = sealed else {
                    return Err(TokenError::new(
                        TokenErrorKind::Unreachable,
                        "oauth token",
                        sqlx::Error::RowNotFound,
                    ));
                };
                let tok = self
                    .open_token(account_id, sealed.as_deref().unwrap_or_default())
                    .map_err(|e| TokenError::new(TokenErrorKind::Auth, "oauth token", e))?;
                cached.insert(tok)
            }
        };
        if !tok.access_token.is_empty() && self.now() + OAUTH_REFRESH_EARLY < tok.expiry {
            return Ok(tok.access_token.clone());
        }
        let fresh = self.refresh(account_id, tok, hc).await?;
        let access = fresh.access_token.clone();
        *tok = fresh;
        Ok(access)
    }

    /// The account of the grant cached for `account_id` (`upstream::Config::token_owner`),
    /// "-" when unknown (grants made before accounts were recorded).
    pub async fn token_owner(&self, account_id: &str) -> String {
        let e = self.entry(account_id);
        let cached = e.tok.lock().await;
        match cached.as_ref() {
            None => "-".to_owned(),
            Some(t) => TokenAccount::describe(t.account.as_ref()),
        }
    }

    /// Drops the cached access token when it is the one the server refused
    /// (`upstream::Config::token_rejected`), so the next call refreshes.
    pub async fn token_rejected(&self, account_id: &str, token: &str) {
        let e = self.entry(account_id);
        let mut cached = e.tok.lock().await;
        if let Some(t) = cached.as_mut().filter(|t| t.access_token == token) {
            t.access_token.clear();
        }
    }

    async fn refresh(
        &self,
        account_id: &str,
        old: &Token,
        hc: &reqwest::Client,
    ) -> Result<Token, TokenError> {
        use TokenErrorKind::{Auth, Unreachable};
        const OP: &str = "oauth refresh";
        let row: Option<Upstream> =
            sqlx::query_as("SELECT * FROM upstreams WHERE public_id = ? ORDER BY id LIMIT 1")
                .bind(account_id)
                .fetch_optional(&self.db)
                .await
                .map_err(|e| TokenError::new(Unreachable, OP, e))?;
        let row = row.ok_or_else(|| TokenError::new(Unreachable, OP, sqlx::Error::RowNotFound))?;
        let Some(p) = self.provider_for_kind(&row.kind) else {
            return Err(TokenError::new(Auth, OP, Error::OAuthProviderNotFound));
        };
        let client = match self.client(&p.name).await {
            Ok(c) => c,
            Err(err @ Error::OAuthAppNotConfigured) => return Err(TokenError::new(Auth, OP, err)),
            Err(err) => return Err(TokenError::new(Unreachable, OP, err)),
        };
        let mut tok = match client.refresh(hc, &old.refresh_token).await {
            Ok(t) => t,
            Err(err) => {
                let kind = if err.is_auth() { Auth } else { Unreachable };
                tracing::warn!(account = %account_id, err = %err, "oauth refresh");
                return Err(TokenError::new(kind, OP, err));
            }
        };
        tok.account = tok.account_from_id_token().or_else(|| old.account.clone());
        tracing::info!(
            account = %account_id,
            imap_user = %row.imap_username.as_deref().unwrap_or_default(),
            token_account = %TokenAccount::describe(tok.account.as_ref()),
            "oauth refreshed"
        );
        let sealed = self
            .seal_token(account_id, &tok)
            .map_err(|e| TokenError::new(Unreachable, OP, e))?;
        sqlx::query("UPDATE upstreams SET oauth_token_sealed = ?, updated_at = ? WHERE id = ?")
            .bind(sealed)
            .bind(GoTime::now())
            .bind(row.id)
            .execute(&self.db)
            .await
            .map_err(|e| TokenError::new(Unreachable, OP, e))?;
        Ok(tok)
    }

    /// Ends the grant of a deleted upstream, best effort and in the background.
    pub async fn revoke(&self, row: &Upstream) {
        self.forget_token(&row.public_id);
        let sealed = row.oauth_token_sealed.as_deref().unwrap_or_default();
        let Some(p) = self.provider_for_kind(&row.kind) else {
            return;
        };
        if sealed.is_empty() {
            return;
        }
        // Google revokes the whole grant of the Google account; another user's upstream
        // of the same address still lives on it.
        let others: Result<i64, sqlx::Error> = sqlx::query_scalar(
            "SELECT count(*) FROM upstreams WHERE kind = ? AND lower(email) = ? AND id <> ?",
        )
        .bind(&row.kind)
        .bind(row.email.to_lowercase())
        .bind(row.id)
        .fetch_one(&self.db)
        .await;
        if !matches!(others, Ok(0)) {
            return;
        }
        let Ok(tok) = self.open_token(&row.public_id, sealed) else {
            return;
        };
        let Ok(client) = self.client(&p.name).await else {
            return;
        };
        let Ok(hc) = self.mgr.http_client(row, OAUTH_REVOKE_TIMEOUT) else {
            return;
        };
        let account = row.public_id.clone();
        self.revokes.spawn(async move {
            let res = tokio::time::timeout(OAUTH_REVOKE_TIMEOUT, client.revoke(&hc, &tok)).await;
            match res {
                Ok(Ok(())) => {}
                Ok(Err(err)) => tracing::warn!(account = %account, err = %err, "oauth revoke"),
                Err(err) => tracing::warn!(account = %account, err = %err, "oauth revoke"),
            }
        });
    }

    /// Records which account an OAuth upstream's stored grant belongs to next to the
    /// name it signs in with, once per start.
    pub fn log_start(&self, row: &Upstream) {
        let imap_user = row.imap_username.as_deref().unwrap_or_default();
        match self.open_token(
            &row.public_id,
            row.oauth_token_sealed.as_deref().unwrap_or_default(),
        ) {
            Err(err) => tracing::warn!(
                account = %row.public_id, imap_user = %imap_user, err = %err,
                "oauth upstream start"
            ),
            Ok(tok) => tracing::info!(
                account = %row.public_id,
                kind = %row.kind,
                email = %row.email,
                imap_user = %imap_user,
                smtp_user = %row.smtp_username.as_deref().unwrap_or_default(),
                token_account = %TokenAccount::describe(tok.account.as_ref()),
                "oauth upstream start"
            ),
        }
    }
}

/// The per-request timeout of HTTP clients built for token requests.
pub const TOKEN_HTTP_TIMEOUT: std::time::Duration = OAUTH_HTTP_TIMEOUT;
