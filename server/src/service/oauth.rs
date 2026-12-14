//! What the gateway knows about OAuth mail providers (Google, Microsoft): their
//! endpoints, scopes and mail servers, and the token requests (code exchange
//! with PKCE, refresh, revoke). The flow itself — app settings, state, creating
//! upstreams, caching tokens — is `service::oauth_flow`.
//!
//! The built-in providers are registered on first use of the registry
//! (google.rs, microsoft.rs); tests replace a definition with [`register`] or
//! hand a changed clone from [`all`] to the flow.

mod app;
mod google;
mod microsoft;
mod provider;
mod token;

pub use app::{ADMIN_CONSENT_STATE, SECRET_WARN_BEFORE, SecretState, secret_state_at};
pub use provider::{
    AdminConsentUrlFn, ClassifyErrorFn, EmailFn, Endpoint, Error, KIND_GMAIL, KIND_MICROSOFT,
    MailboxFn, OwnAddressFn, Provider, RetrieveError, RevokeFn, SENT_COPY_SERVER, ServersFn,
    TLS_IMPLICIT, TLS_NONE, TLS_STARTTLS, WithTenantFn, all, register,
};
pub use token::{Client, Token, TokenAccount, new_verifier, s256_challenge};
pub(crate) use token::{Values, path_escape};

#[cfg(feature = "test-support")]
pub(crate) use token::query_escape;
