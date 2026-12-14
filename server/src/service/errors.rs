//! Errors of the service package. Handlers map each to a public code in
//! `handler::admin_errors`; everything else becomes 50000.

use std::time::Duration;

use crate::{database, pkg::crypto};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("account disabled")]
    AccountDisabled,
    #[error("unauthenticated")]
    Unauthenticated,
    #[error("forbidden")]
    Forbidden,
    #[error("cannot change own role, status or account")]
    SelfModify,
    #[error("registration closed")]
    RegistrationClosed,
    #[error("setup already completed")]
    SetupCompleted,
    #[error("invalid or expired setup token")]
    InvalidSetupToken,
    #[error("email already registered")]
    EmailTaken,
    #[error("user not found")]
    UserNotFound,
    #[error("app password not found")]
    AppPasswordNotFound,
    #[error("current password is wrong")]
    WrongPassword,
    /// A settings update named a key that is not registered.
    #[error("{key}: unknown setting")]
    UnknownSetting { key: String },
    /// A settings update value failed validation.
    #[error("{key}: invalid setting value")]
    InvalidSetting { key: String },
    #[error("invalid cursor")]
    InvalidCursor,
    /// Too many failed attempts.
    #[error(transparent)]
    RateLimited(#[from] RateLimitError),

    /// GATEWAY_MASTER_KEY differs from the key the data was sealed with.
    #[error("GATEWAY_MASTER_KEY does not match the key this data directory was encrypted with")]
    WrongMasterKey,

    /// An overview scope other than mine / all.
    #[error("invalid scope")]
    InvalidScope,
    /// A trend range not in the known ranges.
    #[error("invalid range")]
    InvalidRange,

    #[error("upstream not found")]
    UpstreamNotFound,
    #[error("host is in a private network")]
    PrivateNetwork,
    #[error("this upstream kind is set up by its own flow")]
    UpstreamKindReadOnly,
    /// The server, port, TLS mode or username changed, so the stored password is not
    /// sent anywhere new without being entered again.
    #[error("password required for the changed server")]
    PasswordRequired,

    #[error("oauth provider not found")]
    OAuthProviderNotFound,
    #[error("oauth app not configured")]
    OAuthAppNotConfigured,
    #[error("invalid client id")]
    InvalidClientId,
    #[error("missing client secret")]
    MissingClientSecret,
    #[error("oauth state unknown, expired or from another session")]
    OAuthState,
    /// The provider's error text.
    #[error("oauth authorisation denied: {0}")]
    OAuthDenied(String),
    #[error("oauth code exchange failed: {0}")]
    OAuthExchange(#[source] BoxError),
    #[error("oauth account is not the upstream's address")]
    OAuthAccountMismatch,
    #[error("upstream is not of this provider")]
    OAuthKindMismatch,
    #[error("oauth scope not granted")]
    OAuthScopeDenied,

    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Database(#[from] database::Error),
    #[error(transparent)]
    Crypto(#[from] crypto::Error),
    /// Corrupt bookkeeping or another internal failure, with its description.
    #[error("{0}")]
    Internal(String),
}

/// Too many failed attempts; retry after `retry_after`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("rate limited")]
pub struct RateLimitError {
    pub retry_after: Duration,
}

impl RateLimitError {
    /// The Retry-After header value, at least 1.
    pub fn retry_after_seconds(&self) -> u64 {
        let s = self.retry_after.as_nanos().div_ceil(1_000_000_000);
        u64::try_from(s).unwrap_or(u64::MAX).max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_rounds_up() {
        let s = |d| RateLimitError { retry_after: d }.retry_after_seconds();
        assert_eq!(s(Duration::ZERO), 1);
        assert_eq!(s(Duration::from_millis(1)), 1);
        assert_eq!(s(Duration::from_secs(60)), 60);
        assert_eq!(s(Duration::from_millis(60_001)), 61);
    }
}
