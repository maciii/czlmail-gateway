use std::collections::{BTreeMap, HashMap};
use std::sync::{LazyLock, PoisonError, RwLock};

use futures_util::future::BoxFuture;

use super::ms_identity::TokenError;
use super::token::Token;
use super::{google, microsoft};

/// Upstream kind of Gmail mailboxes (`upstream.KindGmail`).
pub const KIND_GMAIL: &str = "gmail";
/// Upstream kind of Microsoft 365 / Outlook.com mailboxes (`upstream.KindMicrosoft`).
pub const KIND_MICROSOFT: &str = "microsoft";
/// Sent-copy strategy of upstreams whose server files sent mail itself
/// (`upstream.SentCopyServer`).
pub const SENT_COPY_SERVER: &str = "server";

/// TLS modes of [`Endpoint::tls`] (`imapc.TLS*`).
pub const TLS_IMPLICIT: &str = "tls";
pub const TLS_STARTTLS: &str = "starttls";
pub const TLS_NONE: &str = "plain";

/// A mail server of an upstream (`upstream.Endpoint`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    /// [`TLS_IMPLICIT`], [`TLS_STARTTLS`] or [`TLS_NONE`].
    pub tls: String,
    pub username: String,
    pub password: String,
}

/// Picks the servers of a new upstream by its grant.
pub type ServersFn = fn(p: &Provider, tok: &Token) -> (Endpoint, Endpoint);
/// Maps a sign-in name to the mailbox's own address and whether it is confirmed.
pub type MailboxFn = fn(tok: &Token, login: &str) -> (String, bool);
/// Recognises the mailbox's own address among the addresses of its mail.
pub type OwnAddressFn = fn(addr: &str) -> bool;
/// Returns the address of the mailbox a token belongs to. The client goes
/// through the upstream's proxy.
pub type EmailFn = for<'a> fn(
    c: &'a reqwest::Client,
    p: &'a Provider,
    tok: &'a Token,
) -> BoxFuture<'a, Result<String, Error>>;
/// Adapts the endpoints to the app's tenant; it gets a clone.
pub type WithTenantFn = fn(p: Provider, tenant: &str) -> Provider;
/// Ends the grant behind a token.
pub type RevokeFn = for<'a> fn(
    c: &'a reqwest::Client,
    p: &'a Provider,
    tok: &'a Token,
) -> BoxFuture<'a, Result<(), Error>>;
/// Maps a token endpoint error answer (status, body) to an error.
pub type ClassifyErrorFn = fn(status: u16, body: &[u8]) -> Error;
/// The admin consent link for (client id, redirect URI, tenant).
pub type AdminConsentUrlFn = fn(client_id: &str, redirect_uri: &str, tenant: &str) -> String;

/// One OAuth mail provider. Every field is public so tests can point a clone at
/// stand-ins (the flow's `set_provider`).
#[derive(Clone, Debug)]
pub struct Provider {
    /// The provider's URL segment: /oauth/{name}/callback, /oauth-apps/{name}.
    pub name: String,
    /// The upstream kind its mailboxes get ([`KIND_GMAIL`], ...).
    pub kind: String,

    pub auth_url: String,
    pub token_url: String,
    /// Empty: the provider cannot revoke (see [`super::Client::revoke`]).
    pub revoke_url: String,
    pub scopes: Vec<String>,
    /// Extra authorization parameters (access_type=offline, prompt=consent).
    /// login_hint is added by the flow.
    pub auth_params: BTreeMap<String, String>,

    /// The mail servers new upstreams of this provider use (username and
    /// password are ignored). An empty SMTP host means mail is sent another way
    /// (the Gmail API).
    pub imap: Endpoint,
    pub smtp: Endpoint,
    /// Presets the sent-copy strategy of new upstreams ([`SENT_COPY_SERVER`]
    /// when the provider files sent mail itself); "" leaves the default, auto.
    /// Re-authorisation keeps what the upstream has.
    pub sent_copy: String,
    /// When set, picks the servers of a new upstream by its grant (Microsoft:
    /// Outlook.com accounts send through smtp-mail.outlook.com); the imap and
    /// smtp fields above are the default.
    pub servers: Option<ServersFn>,
    /// The provider's REST API root (https://gmail.googleapis.com), handed to
    /// the upstream as its API base.
    pub api_base: String,

    /// Tells this provider's mailboxes apart in default names ("Outlook",
    /// "Gmail"): "me@x.com (Outlook)" next to a Gmail mailbox of the same
    /// sign-in address.
    pub label: String,
    /// Maps the sign-in name `email` returned to the mailbox's own address.
    /// confirmed is false when the address is not known yet (a personal
    /// Microsoft account signed in with a Gmail address): the gateway then
    /// looks for it in the first synced mail and the admin may set it. None:
    /// the sign-in name is the address.
    pub mailbox: Option<MailboxFn>,
    /// Recognises the mailbox's own address among the addresses of its mail,
    /// for mailboxes whose address is pending. None: never looked for.
    pub own_address: Option<OwnAddressFn>,
    /// Returns the address of the mailbox a token belongs to (from an API with
    /// the access token, or from the token's id_token).
    pub email: EmailFn,
    /// Adapts the endpoints to the app's tenant (Microsoft:
    /// login.microsoftonline.com/{tenant}/...). None: no tenants.
    pub with_tenant: Option<WithTenantFn>,
    /// Ends the grant. None posts token=<refresh token> to revoke_url, or does
    /// nothing when revoke_url is empty.
    pub revoke: Option<RevokeFn>,
    /// Maps a token endpoint error answer to [`Error::InvalidGrant`] /
    /// [`Error::InvalidClient`] or returns it for a retry. None: by the
    /// standard error codes only.
    pub classify_error: Option<ClassifyErrorFn>,
    /// The link a tenant admin opens to approve the app for the whole
    /// organisation (Microsoft), for the app's tenant setting. None: none.
    pub admin_consent_url: Option<AdminConsentUrlFn>,
}

static PROVIDERS: LazyLock<RwLock<HashMap<String, Provider>>> = LazyLock::new(|| {
    let mut m = HashMap::new();
    for p in [google::provider(), microsoft::provider()] {
        m.insert(p.name.clone(), p);
    }
    RwLock::new(m)
});

/// Makes a provider available, replacing one of the same name.
pub fn register(p: Provider) {
    PROVIDERS
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(p.name.clone(), p);
}

/// Returns a copy of every registered provider, by name.
pub fn all() -> HashMap<String, Provider> {
    PROVIDERS
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// An error answer of a token endpoint (`oauth2.RetrieveError`).
#[derive(Clone, Debug, Default)]
pub struct RetrieveError {
    pub status: u16,
    pub body: Vec<u8>,
    pub error_code: String,
    pub error_description: String,
    pub error_uri: String,
}

impl std::fmt::Display for RetrieveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.error_code.is_empty() {
            return write!(
                f,
                "oauth2: cannot fetch token: {}\nResponse: {}",
                status_line(self.status),
                String::from_utf8_lossy(&self.body)
            );
        }
        write!(f, "oauth2: {:?}", self.error_code)?;
        if !self.error_description.is_empty() {
            write!(f, " {:?}", self.error_description)?;
        }
        if !self.error_uri.is_empty() {
            write!(f, " {:?}", self.error_uri)?;
        }
        Ok(())
    }
}

/// "403 Forbidden", like Go's `http.Response.Status`.
pub(crate) fn status_line(status: u16) -> String {
    let reason = http::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("");
    format!("{status} {reason}").trim_end().to_string()
}

/// Errors of token requests and provider lookups.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The provider refused the code or refresh token (invalid_grant) — the
    /// user revoked access, the token expired (Google apps in "Testing" status
    /// lose refresh tokens after 7 days) or the password changed. The upstream
    /// needs re-authorisation.
    #[error("oauth: invalid_grant: {0}")]
    InvalidGrant(String),
    /// The client id or secret is wrong (or the secret expired).
    #[error("oauth: invalid_client: {0}")]
    InvalidClient(String),
    /// The provider granted no refresh token.
    #[error("oauth: no refresh token granted")]
    NoRefreshToken,
    /// Another token endpoint error answer; retried by the caller.
    #[error("{0}")]
    Retrieve(RetrieveError),
    /// A Microsoft identity platform error answer the caller retries
    /// (outage, throttling, unknown request error).
    #[error(transparent)]
    Microsoft(TokenError),
    /// A refresh was asked for without a refresh token.
    #[error("oauth2: token expired and refresh token is not set")]
    RefreshTokenNotSet,
    /// The token endpoint answered 2xx without an access token.
    #[error("oauth2: server response missing access_token")]
    MissingAccessToken,
    /// The token endpoint answered 2xx with a body that does not parse.
    #[error("oauth2: cannot parse json: {0}")]
    Decode(String),
    /// The request did not get an answer (network, timeout, proxy).
    #[error("oauth2: {0}")]
    Http(#[from] reqwest::Error),
    /// The revocation endpoint refused the token.
    #[error("oauth: revoke: {status}: {body}")]
    Revoke { status: String, body: String },
    /// The mailbox address could not be read (Gmail profile, id_token).
    #[error("{0}")]
    Address(String),
}

impl Error {
    /// Whether only a new authorisation (or a fixed app) helps: the caller
    /// stops the upstream instead of retrying.
    pub fn is_auth(&self) -> bool {
        matches!(self, Error::InvalidGrant(_) | Error::InvalidClient(_))
    }
}
