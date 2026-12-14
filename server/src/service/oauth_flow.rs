use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use futures_util::future::BoxFuture;
use sqlx::SqlitePool;
use tokio_util::task::TaskTracker;

use super::accounts::{Clock, system_clock};
use super::accounts_session::AdminPrincipal;
use super::app_passwords::random_b32;
use super::errors::{Error, RateLimitError};
use super::oauth::{self, Provider};
use super::oauth_tokens::TokenEntry;
use super::publicid::new_token;
use crate::model::{GoTime, PROXY_FOLLOW, Upstream, User};
use crate::pkg::crypto::Keyring;

// Flow limits.
const OAUTH_STATE_TTL: Duration = Duration::from_secs(10 * 60);
/// Per admin session.
const OAUTH_MAX_PENDING: usize = 20;
pub(super) const OAUTH_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const OAUTH_REFRESH_EARLY: TimeDelta = TimeDelta::minutes(5);
pub(super) const OAUTH_REVOKE_TIMEOUT: Duration = Duration::from_secs(30);
const OAUTH_CALLBACK_TIMEOUT: Duration = Duration::from_secs(60);

/// A proxy choice for a new upstream (`service::upstreams` validates and applies it).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyInput {
    /// `model::PROXY_FOLLOW`, `PROXY_NONE` or `PROXY_CUSTOM`.
    pub mode: String,
    /// Custom only.
    pub url: String,
    pub password: Option<String>,
}

/// What the flow needs from the upstream service (`service::upstreams`).
pub trait UpstreamWriter: Send + Sync {
    /// The upstream `public_id` that `actor` may manage, or `UpstreamNotFound`.
    fn find<'a>(
        &'a self,
        actor: &'a User,
        public_id: &'a str,
    ) -> BoxFuture<'a, Result<Upstream, Error>>;
    /// Whose upstream a new one becomes: `owner` (a user public id) when `actor` is an
    /// admin and names one, else `actor`.
    fn owner<'a>(&'a self, actor: &'a User, owner: &'a str) -> BoxFuture<'a, Result<User, Error>>;
    /// Validates the proxy and sets it on `row` (Go `Upstreams.apply` with only Proxy).
    fn apply_proxy(&self, row: &mut Upstream, proxy: &ProxyInput) -> Result<(), Error>;
    /// Refuses hosts (the proxy's included) in private networks unless allowed.
    fn check_hosts<'a>(&'a self, row: &'a Upstream) -> BoxFuture<'a, Result<(), Error>>;
    /// The account name of a new upstream of `owner_id` without one.
    fn default_name<'a>(
        &'a self,
        owner_id: i64,
        label: &'a str,
        address: &'a str,
        confirmed: bool,
    ) -> BoxFuture<'a, Result<String, Error>>;
    /// Stores a new upstream of `owner` (setting `row.id`).
    fn insert<'a>(
        &'a self,
        owner: &'a User,
        row: &'a mut Upstream,
    ) -> BoxFuture<'a, Result<(), Error>>;
}

/// What the flow needs from the upstream manager (`service::upstream_manager`).
pub trait UpstreamRunner: Send + Sync {
    /// An HTTP client that dials through the upstream's proxy (or directly, with the
    /// private-network guard), with `timeout` per request.
    fn http_client(&self, row: &Upstream, timeout: Duration) -> Result<reqwest::Client, Error>;
    /// Starts a new upstream's runner.
    fn start<'a>(&'a self, row: &'a Upstream) -> BoxFuture<'a, ()>;
    /// Restarts an upstream's runner from its stored row.
    fn restart<'a>(&'a self, row: &'a Upstream) -> BoxFuture<'a, ()>;
    /// Restarts an upstream's runner in a background task the manager owns.
    fn restart_in_background(&self, row: Upstream);
}

struct Pending {
    provider: String,
    session_id: i64,
    actor_id: i64,
    /// Whose upstream it becomes.
    owner_id: i64,
    /// Upstream public id, "" for a new one.
    reauth: String,
    name: String,
    proxy: Option<ProxyInput>,
    verifier: String,
    expires: DateTime<Utc>,
}

/// Adds and re-authorises OAuth upstreams (Gmail, Microsoft): app settings per
/// provider, the authorisation-code flow with PKCE, and the access tokens the upstreams
/// sign in with. Every request to the provider goes through the upstream's proxy.
pub struct OAuth {
    pub(super) db: SqlitePool,
    pub(super) ring: Arc<Keyring>,
    ups: Arc<dyn UpstreamWriter>,
    pub(super) mgr: Arc<dyn UpstreamRunner>,
    base_url: String,
    pub(super) now: Clock,
    providers: Mutex<HashMap<String, Provider>>,
    /// By state.
    pending: Mutex<HashMap<String, Pending>>,
    /// By accountId.
    pub(super) tokens: Mutex<HashMap<String, Arc<TokenEntry>>>,
    /// Background revocations of deleted upstreams.
    pub(super) revokes: TaskTracker,
}

/// Starts adding (or re-authorising) an OAuth upstream.
#[derive(Debug, Clone, Default)]
pub struct OAuthStart {
    /// Admins: whose upstream (user public id); default the actor.
    pub owner: String,
    /// Account name; default the address.
    pub name: String,
    /// The address, preselected on the provider's sign-in page.
    pub login_hint: String,
    pub proxy: Option<ProxyInput>,
    /// Upstream public id to re-authorise.
    pub reauth: String,
}

/// A finished flow: the upstream, and whether it is new.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthResult {
    pub account_id: String,
    pub created: bool,
}

pub(super) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every critical section leaves the map consistent.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A new JMAP accountId: "a" + 20 base32 characters.
pub fn new_account_id() -> String {
    format!("a{}", random_b32(20))
}

impl OAuth {
    /// The OAuth service with every registered provider. The upstream service and
    /// manager hold it too (tokens, revoke on delete); the assembly wires that.
    pub fn new(
        db: SqlitePool,
        ring: Arc<Keyring>,
        ups: Arc<dyn UpstreamWriter>,
        mgr: Arc<dyn UpstreamRunner>,
        base_url: &str,
    ) -> Self {
        Self {
            db,
            ring,
            ups,
            mgr,
            base_url: base_url.trim_end_matches('/').to_owned(),
            now: system_clock(),
            providers: Mutex::new(oauth::all()),
            pending: Mutex::new(HashMap::new()),
            tokens: Mutex::new(HashMap::new()),
            revokes: TaskTracker::new(),
        }
    }

    /// Reads time from `now` instead of the system clock.
    pub fn with_clock(mut self, now: Clock) -> Self {
        self.now = now;
        self
    }

    /// Waits for background revocations to finish (each is bounded by its timeout).
    pub async fn shutdown(&self) {
        self.revokes.close();
        self.revokes.wait().await;
    }

    pub(super) fn now(&self) -> DateTime<Utc> {
        (self.now)()
    }

    /// Replaces a provider's definition (tests point it at stand-ins). Upstreams
    /// started earlier keep the old one until restarted.
    pub fn set_provider(&self, p: Provider) {
        lock(&self.providers).insert(p.name.clone(), p);
    }

    pub(super) fn provider(&self, name: &str) -> Option<Provider> {
        lock(&self.providers).get(name).cloned()
    }

    pub(super) fn provider_names(&self) -> Vec<String> {
        let mut names: Vec<String> = lock(&self.providers).keys().cloned().collect();
        names.sort();
        names
    }

    /// The provider whose upstreams have `kind`.
    pub(super) fn provider_for_kind(&self, kind: &str) -> Option<Provider> {
        lock(&self.providers)
            .values()
            .find(|p| p.kind == kind)
            .cloned()
    }

    /// The name of the provider whose upstreams have `kind`.
    pub fn provider_of_kind(&self, kind: &str) -> Option<String> {
        self.provider_for_kind(kind).map(|p| p.name)
    }

    /// Whether upstreams of `kind` sign in with OAuth.
    pub fn is_oauth_kind(&self, kind: &str) -> bool {
        self.provider_for_kind(kind).is_some()
    }

    /// Where a provider sends the browser back: <BASE_URL>/oauth/<name>/callback.
    pub fn redirect_uri(&self, provider: &str) -> String {
        format!("{}/oauth/{provider}/callback", self.base_url)
    }

    /// The provider's authorisation URL. The state is bound to the admin session `p`,
    /// used once and valid for ten minutes.
    pub async fn start(
        &self,
        p: &AdminPrincipal,
        provider: &str,
        in_: OAuthStart,
    ) -> Result<String, Error> {
        let client = self.client(provider).await?;
        let mut pend = Pending {
            provider: provider.to_owned(),
            session_id: p.session_id,
            actor_id: p.user.id,
            owner_id: 0,
            reauth: String::new(),
            name: in_.name,
            proxy: in_.proxy,
            verifier: oauth::new_verifier(),
            expires: self.now() + ttl(OAUTH_STATE_TTL),
        };
        let mut hint = in_.login_hint;
        if !in_.reauth.is_empty() {
            let up = self.ups.find(&p.user, &in_.reauth).await?;
            if up.kind != client.provider.kind {
                return Err(Error::OAuthKindMismatch);
            }
            hint = sign_in_name(&up).to_owned();
            pend.reauth = up.public_id;
            pend.owner_id = up.user_id;
            pend.proxy = None;
        } else {
            let owner = self.ups.owner(&p.user, &in_.owner).await?;
            pend.owner_id = owner.id;
            if pend.proxy.is_some() {
                // Refuse a private proxy now rather than after the user signed in.
                let draft = self.draft_row(&pend)?;
                self.ups.check_hosts(&draft).await?;
            }
        }
        let state = new_token(32);
        {
            let mut pending = lock(&self.pending);
            let now = self.now();
            pending.retain(|_, v| now <= v.expires);
            let n = pending
                .values()
                .filter(|v| v.session_id == p.session_id)
                .count();
            if n >= OAUTH_MAX_PENDING {
                return Err(RateLimitError {
                    retry_after: OAUTH_STATE_TTL,
                }
                .into());
            }
            let url = client.auth_code_url(&state, &pend.verifier, &hint);
            pending.insert(state, pend);
            Ok(url)
        }
    }

    /// Removes and returns the pending flow of `state`, if it is still valid.
    fn take(&self, state: &str, provider: &str, session_id: i64) -> Result<Pending, Error> {
        let mut pending = lock(&self.pending);
        match pending.get(state) {
            Some(p) if p.provider == provider => {
                if p.session_id != session_id {
                    // Not deleted: another session must not be able to burn a
                    // victim's state.
                    return Err(Error::OAuthState);
                }
            }
            _ => return Err(Error::OAuthState),
        }
        let pend = pending.remove(state).ok_or(Error::OAuthState)?;
        if self.now() > pend.expires {
            return Err(Error::OAuthState);
        }
        Ok(pend)
    }

    /// Finishes the flow the provider redirected back with (query `q`). `p` is the
    /// admin session of the browser, `None` when it has none.
    pub async fn callback(
        &self,
        p: Option<&AdminPrincipal>,
        provider: &str,
        q: &[(String, String)],
    ) -> Result<OAuthResult, Error> {
        let Some(p) = p else {
            return Err(Error::OAuthState);
        };
        let mut pend = self.take(query_get(q, "state"), provider, p.session_id)?;
        if pend.actor_id != p.user.id {
            return Err(Error::OAuthState);
        }
        let e = query_get(q, "error");
        if !e.is_empty() {
            return Err(Error::OAuthDenied(e.to_owned()));
        }
        let client = self.client(provider).await?;
        let deadline = tokio::time::Instant::now() + OAUTH_CALLBACK_TIMEOUT;

        let mut row = if pend.reauth.is_empty() {
            self.draft_row(&pend)?
        } else {
            self.ups.find(&p.user, &pend.reauth).await?
        };
        let hc = self.mgr.http_client(&row, OAUTH_HTTP_TIMEOUT)?;
        let exchanged = tokio::time::timeout_at(
            deadline,
            client.exchange(&hc, query_get(q, "code"), &pend.verifier),
        )
        .await;
        let mut tok = match exchanged {
            Ok(Ok(tok)) => tok,
            Ok(Err(err)) => {
                tracing::warn!(provider, err = %err, "oauth code exchange");
                return Err(Error::OAuthExchange(Box::new(err)));
            }
            Err(elapsed) => {
                tracing::warn!(provider, err = %elapsed, "oauth code exchange");
                return Err(Error::OAuthExchange(Box::new(elapsed)));
            }
        };
        if !scopes_granted(&tok.scope, &client.provider.scopes) {
            // Google's granular consent lets the user untick the mail scope.
            return Err(Error::OAuthScopeDenied);
        }
        let pv = &client.provider;
        let login = match tokio::time::timeout_at(deadline, (pv.email)(&hc, pv, &tok)).await {
            Ok(Ok(login)) => login,
            Ok(Err(err)) => {
                tracing::warn!(provider, err = %err, "oauth mailbox address");
                return Err(Error::OAuthExchange(Box::new(err)));
            }
            Err(elapsed) => {
                tracing::warn!(provider, err = %elapsed, "oauth mailbox address");
                return Err(Error::OAuthExchange(Box::new(elapsed)));
            }
        };
        // login signs in (XOAUTH2, imap_username); address is the mailbox's own
        // address (email, the primary identity). They differ for a personal Microsoft
        // account registered with another provider's address.
        let login = login.to_lowercase();
        let (address, confirmed) = match pv.mailbox {
            Some(mailbox) => {
                let (a, c) = mailbox(&tok, &login);
                (a.to_lowercase(), c)
            }
            None => (login.clone(), true),
        };
        tok.account = tok.account_from_id_token();
        // Which account the grant belongs to, for comparing with the IMAP sign-in.
        tracing::info!(
            provider,
            upstream = %pend.reauth,
            login = %login,
            address = %address,
            address_confirmed = confirmed,
            scope = %tok.scope,
            token_account = %oauth::TokenAccount::describe(tok.account.as_ref()),
            "oauth account"
        );

        if pend.reauth.is_empty() {
            // The same account again only renews the token: accountId stays.
            let existing: Option<Upstream> = sqlx::query_as(
                "SELECT * FROM upstreams WHERE user_id = ? AND kind = ? AND lower(imap_username) = ? ORDER BY id LIMIT 1",
            )
            .bind(pend.owner_id)
            .bind(&pv.kind)
            .bind(&login)
            .fetch_optional(&self.db)
            .await?;
            if let Some(existing) = existing {
                pend.reauth.clone_from(&existing.public_id);
                row = existing;
            }
        }
        if !pend.reauth.is_empty() {
            if !sign_in_name(&row).eq_ignore_ascii_case(&login) {
                tracing::warn!(
                    provider,
                    upstream = %row.public_id,
                    want = %sign_in_name(&row),
                    got = %login,
                    "oauth account mismatch"
                );
                return Err(Error::OAuthAccountMismatch);
            }
            self.save_token(&mut row, &tok).await?;
            self.mgr.restart(&row).await;
            return Ok(OAuthResult {
                account_id: row.public_id,
                created: false,
            });
        }

        row.email = address.clone();
        row.name = pend.name;
        row.address_pending = !confirmed;
        if row.name.is_empty() {
            row.name = self
                .ups
                .default_name(pend.owner_id, &pv.label, &address, confirmed)
                .await?;
        }
        let (imap, smtp) = match pv.servers {
            Some(servers) => servers(pv, &tok),
            None => (pv.imap.clone(), pv.smtp.clone()),
        };
        row.imap_host = Some(imap.host);
        row.imap_port = Some(i64::from(imap.port));
        row.imap_tls = Some(imap.tls);
        row.imap_username = Some(login);
        row.smtp_host = Some(smtp.host);
        row.smtp_port = Some(i64::from(smtp.port));
        row.smtp_tls = Some(smtp.tls);
        if !pv.sent_copy.is_empty() {
            row.sent_copy.clone_from(&pv.sent_copy);
        }
        row.oauth_token_sealed = Some(self.seal_token(&row.public_id, &tok)?);
        let owner: User = sqlx::query_as("SELECT * FROM users WHERE id = ?")
            .bind(pend.owner_id)
            .fetch_optional(&self.db)
            .await?
            .ok_or(Error::UserNotFound)?;
        self.ups.insert(&owner, &mut row).await?;
        self.mgr.start(&row).await;
        Ok(OAuthResult {
            account_id: row.public_id,
            created: true,
        })
    }

    /// The upstream a pending flow would create, enough to dial its proxy.
    fn draft_row(&self, pend: &Pending) -> Result<Upstream, Error> {
        let p = self
            .provider(&pend.provider)
            .ok_or(Error::OAuthProviderNotFound)?;
        let mut row = blank_upstream(new_account_id(), pend.owner_id, p.kind);
        if let Some(proxy) = &pend.proxy {
            self.ups.apply_proxy(&mut row, proxy)?;
        }
        Ok(row)
    }
}

fn ttl(d: Duration) -> TimeDelta {
    TimeDelta::from_std(d).unwrap_or(TimeDelta::MAX)
}

/// The first value of `key` in a query, "" if none.
fn query_get<'a>(q: &'a [(String, String)], key: &str) -> &'a str {
    q.iter()
        .find(|(k, _)| k == key)
        .map_or("", |(_, v)| v.as_str())
}

/// A new upstream row with Go's zero values, and the column defaults GORM fills in
/// for the zero ones (status syncing, sent copy auto).
fn blank_upstream(public_id: String, user_id: i64, kind: String) -> Upstream {
    Upstream {
        id: 0,
        public_id,
        user_id,
        kind,
        name: String::new(),
        email: String::new(),
        imap_host: Some(String::new()),
        imap_port: Some(0),
        imap_tls: Some(String::new()),
        imap_username: Some(String::new()),
        smtp_host: Some(String::new()),
        smtp_port: Some(0),
        smtp_tls: Some(String::new()),
        smtp_username: Some(String::new()),
        password_sealed: Some(String::new()),
        smtp_password_sealed: Some(String::new()),
        oauth_token_sealed: Some(String::new()),
        proxy_mode: PROXY_FOLLOW.to_owned(),
        proxy_url: Some(String::new()),
        proxy_password_sealed: Some(String::new()),
        paused: false,
        is_default: false,
        address_pending: false,
        status: "syncing".to_owned(),
        status_code: Some(0),
        status_since: Some(GoTime::zero()),
        last_error: Some(String::new()),
        server_caps: Some(String::new()),
        sent_copy: "auto".to_owned(),
        created_at: None,
        updated_at: None,
    }
}

/// Reports whether `granted` (space-separated, as the token answer lists it; empty when
/// the provider does not say) covers every wanted scope.
pub(crate) fn scopes_granted(granted: &str, wanted: &[String]) -> bool {
    if granted.is_empty() {
        return true;
    }
    let have: Vec<&str> = granted.split_whitespace().collect();
    wanted.iter().all(|w| {
        // Not echoed back by every provider (Microsoft).
        matches!(
            w.as_str(),
            "openid" | "email" | "profile" | "offline_access"
        ) || have.iter().any(|h| scope_matches(h, w))
    })
}

/// Compares a granted scope with a requested one ignoring case, and accepts the bare
/// name for a resource scope: Microsoft may answer "IMAP.AccessAsUser.All" for
/// "https://outlook.office.com/IMAP.AccessAsUser.All".
fn scope_matches(granted: &str, wanted: &str) -> bool {
    if granted.eq_ignore_ascii_case(wanted) {
        return true;
    }
    match wanted.rfind('/') {
        Some(i) if wanted.starts_with("https://") && !granted.contains('/') => wanted
            .get(i + 1..)
            .is_some_and(|w| granted.eq_ignore_ascii_case(w)),
        _ => false,
    }
}

/// Reads a callback that answers an admin consent link (state
/// `oauth::ADMIN_CONSENT_STATE`): `None` for any other callback. It changes nothing in
/// the gateway; users of that tenant can now sign in.
pub fn admin_consent_answer(q: &[(String, String)]) -> Option<Result<(), Error>> {
    if query_get(q, "state") != oauth::ADMIN_CONSENT_STATE {
        return None;
    }
    if query_get(q, "admin_consent").eq_ignore_ascii_case("true") {
        return Some(Ok(()));
    }
    let mut e = query_get(q, "error");
    if e.is_empty() {
        e = "no admin_consent";
    }
    Some(Err(Error::OAuthDenied(format!("admin consent: {e}"))))
}

/// The OAuth account an upstream signs in as (rows from before the sign-in name was
/// stored apart have it in email only).
pub(crate) fn sign_in_name(row: &Upstream) -> &str {
    match row.imap_username.as_deref() {
        Some(u) if !u.is_empty() => u,
        _ => &row.email,
    }
}
