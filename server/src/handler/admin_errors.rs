//! The admin API's public errors: HTTP status, five-digit code (status + sequence) and a
//! snake_case identifier, written as `{"code","data","msg"}`. The full table is in
//! README.md. Every admin error response goes through [`fail`].

use axum::response::{IntoResponse, Response};
use http::HeaderValue;
use http::header::RETRY_AFTER;
use rust_web_utils::resputil;

use crate::service::errors::Error as ServiceError;

/// One public error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiError {
    pub status: u16,
    pub code: i32,
    pub msg: &'static str,
}

const fn api(status: u16, code: i32, msg: &'static str) -> ApiError {
    ApiError { status, code, msg }
}

impl ApiError {
    pub const INVALID_REQUEST: Self = api(400, 40000, "invalid_request");
    pub const INVALID_EMAIL: Self = api(400, 40001, "invalid_email");
    pub const INVALID_PASSWORD: Self = api(400, 40002, "invalid_password");
    pub const INVALID_ROLE: Self = api(400, 40003, "invalid_role");
    pub const INVALID_NAME: Self = api(400, 40004, "invalid_name");
    pub const UNKNOWN_SETTING: Self = api(400, 40005, "unknown_setting");
    pub const INVALID_SETTING: Self = api(400, 40006, "invalid_setting");
    pub const WRONG_PASSWORD: Self = api(400, 40007, "wrong_password");
    pub const INVALID_CURSOR: Self = api(400, 40008, "invalid_cursor");
    pub const INVALID_SCOPE: Self = api(400, 40009, "invalid_scope");
    pub const INVALID_RANGE: Self = api(400, 40010, "invalid_range");
    pub const INVALID_HOST: Self = api(400, 40030, "invalid_host");
    pub const INVALID_PORT: Self = api(400, 40031, "invalid_port");
    pub const INVALID_TLS_MODE: Self = api(400, 40032, "invalid_tls_mode");
    pub const INVALID_PROXY: Self = api(400, 40033, "invalid_proxy");
    pub const MISSING_PASSWORD: Self = api(400, 40034, "missing_password");
    pub const PRIVATE_NETWORK_NOT_ALLOWED: Self = api(400, 40035, "private_network_not_allowed");
    pub const INVALID_SENT_COPY: Self = api(400, 40036, "invalid_sent_copy");
    pub const INVALID_IDENTITY: Self = api(400, 40037, "invalid_identity");
    pub const MISSING_CLIENT_SECRET: Self = api(400, 40038, "missing_client_secret");
    pub const INVALID_OAUTH_STATE: Self = api(400, 40039, "invalid_oauth_state");
    pub const INVALID_SECRET_EXPIRY: Self = api(400, 40040, "invalid_secret_expiry");
    pub const INVALID_CLIENT_ID: Self = api(400, 40041, "invalid_client_id");
    pub const UNAUTHENTICATED: Self = api(401, 40100, "unauthenticated");
    pub const INVALID_CREDENTIALS: Self = api(401, 40101, "invalid_credentials");
    pub const ACCOUNT_DISABLED: Self = api(401, 40102, "account_disabled");
    pub const INVALID_SETUP_TOKEN: Self = api(401, 40103, "invalid_setup_token");
    pub const CSRF_FAILED: Self = api(403, 40300, "csrf_failed");
    pub const FORBIDDEN: Self = api(403, 40301, "forbidden");
    pub const CANNOT_MODIFY_SELF: Self = api(403, 40302, "cannot_modify_self");
    pub const REGISTRATION_CLOSED: Self = api(403, 40303, "registration_closed");
    pub const OAUTH_DENIED: Self = api(403, 40330, "oauth_denied");
    pub const OAUTH_SCOPE_DENIED: Self = api(403, 40331, "oauth_scope_denied");
    pub const NOT_FOUND: Self = api(404, 40400, "not_found");
    pub const USER_NOT_FOUND: Self = api(404, 40401, "user_not_found");
    pub const APP_PASSWORD_NOT_FOUND: Self = api(404, 40402, "app_password_not_found");
    pub const TASK_NOT_FOUND: Self = api(404, 40403, "task_not_found");
    pub const UPSTREAM_NOT_FOUND: Self = api(404, 40430, "upstream_not_found");
    pub const IDENTITY_NOT_FOUND: Self = api(404, 40431, "identity_not_found");
    pub const OAUTH_PROVIDER_NOT_FOUND: Self = api(404, 40432, "oauth_provider_not_found");
    pub const EMAIL_TAKEN: Self = api(409, 40900, "email_taken");
    pub const SETUP_COMPLETED: Self = api(409, 40901, "setup_completed");
    pub const TASK_RUNNING: Self = api(409, 40902, "task_running");
    pub const UPSTREAM_KIND_MANAGED: Self = api(409, 40930, "upstream_kind_managed");
    pub const IDENTITY_MANAGED: Self = api(409, 40931, "identity_managed");
    pub const UPSTREAM_NOT_RUNNING: Self = api(409, 40932, "upstream_not_running");
    pub const SEND_TEST_UNSUPPORTED: Self = api(409, 40933, "send_test_unsupported");
    pub const OAUTH_APP_NOT_CONFIGURED: Self = api(409, 40934, "oauth_app_not_configured");
    pub const OAUTH_ACCOUNT_MISMATCH: Self = api(409, 40935, "oauth_account_mismatch");
    pub const OAUTH_KIND_MISMATCH: Self = api(409, 40936, "oauth_kind_mismatch");
    pub const UNSUPPORTED_MEDIA_TYPE: Self = api(415, 41500, "unsupported_media_type");
    pub const TOO_MANY_REQUESTS: Self = api(429, 42900, "too_many_requests");
    pub const INTERNAL_ERROR: Self = api(500, 50000, "internal_error");
    pub const OAUTH_EXCHANGE_FAILED: Self = api(502, 50230, "oauth_exchange_failed");
    pub const DATABASE_UNAVAILABLE: Self = api(503, 50300, "database_unavailable");
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        resputil::fail_status(self.status, self.code, self.msg).into_response()
    }
}

/// An error with a public form. Error enums of other packages (submission, cron, the
/// handlers' own validation errors) implement it to go through [`fail`].
pub trait PublicError: std::error::Error {
    /// The public error, or `None` for an internal failure (logged, answered 50000).
    fn api_error(&self) -> Option<ApiError>;

    /// Seconds for a Retry-After header, for rate limits.
    fn retry_after_seconds(&self) -> Option<u64> {
        None
    }
}

impl PublicError for ApiError {
    fn api_error(&self) -> Option<ApiError> {
        Some(*self)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.msg)
    }
}

impl std::error::Error for ApiError {}

impl PublicError for ServiceError {
    fn api_error(&self) -> Option<ApiError> {
        use ServiceError as E;
        Some(match self {
            E::UnknownSetting { .. } => ApiError::UNKNOWN_SETTING,
            E::InvalidSetting { .. } => ApiError::INVALID_SETTING,
            E::WrongPassword => ApiError::WRONG_PASSWORD,
            E::InvalidCursor => ApiError::INVALID_CURSOR,
            E::InvalidScope => ApiError::INVALID_SCOPE,
            E::InvalidRange => ApiError::INVALID_RANGE,
            E::PasswordRequired => ApiError::MISSING_PASSWORD,
            E::PrivateNetwork => ApiError::PRIVATE_NETWORK_NOT_ALLOWED,
            E::InvalidClientId => ApiError::INVALID_CLIENT_ID,
            E::MissingClientSecret => ApiError::MISSING_CLIENT_SECRET,
            E::OAuthState => ApiError::INVALID_OAUTH_STATE,
            E::Unauthenticated => ApiError::UNAUTHENTICATED,
            E::InvalidCredentials => ApiError::INVALID_CREDENTIALS,
            E::AccountDisabled => ApiError::ACCOUNT_DISABLED,
            E::InvalidSetupToken => ApiError::INVALID_SETUP_TOKEN,
            E::Forbidden => ApiError::FORBIDDEN,
            E::SelfModify => ApiError::CANNOT_MODIFY_SELF,
            E::RegistrationClosed => ApiError::REGISTRATION_CLOSED,
            E::OAuthDenied(_) => ApiError::OAUTH_DENIED,
            E::OAuthScopeDenied => ApiError::OAUTH_SCOPE_DENIED,
            E::UserNotFound => ApiError::USER_NOT_FOUND,
            E::AppPasswordNotFound => ApiError::APP_PASSWORD_NOT_FOUND,
            E::UpstreamNotFound => ApiError::UPSTREAM_NOT_FOUND,
            E::OAuthProviderNotFound => ApiError::OAUTH_PROVIDER_NOT_FOUND,
            E::EmailTaken => ApiError::EMAIL_TAKEN,
            E::SetupCompleted => ApiError::SETUP_COMPLETED,
            E::UpstreamKindReadOnly => ApiError::UPSTREAM_KIND_MANAGED,
            E::OAuthAppNotConfigured => ApiError::OAUTH_APP_NOT_CONFIGURED,
            E::OAuthAccountMismatch => ApiError::OAUTH_ACCOUNT_MISMATCH,
            E::OAuthKindMismatch => ApiError::OAUTH_KIND_MISMATCH,
            E::OAuthExchange(_) => ApiError::OAUTH_EXCHANGE_FAILED,
            E::RateLimited(_) => ApiError::TOO_MANY_REQUESTS,
            E::WrongMasterKey | E::Db(_) | E::Database(_) | E::Crypto(_) | E::Internal(_) => {
                return None;
            }
        })
    }

    fn retry_after_seconds(&self) -> Option<u64> {
        match self {
            ServiceError::RateLimited(rl) => Some(rl.retry_after_seconds()),
            _ => None,
        }
    }
}

/// Writes the public form of `err`; unknown errors are logged with the request's trace
/// id and path and become 50000.
pub fn fail(err: &dyn PublicError, path: &str, trace_id: &str) -> Response {
    let Some(api) = err.api_error() else {
        tracing::error!(trace_id, path, err = %err, "admin request failed");
        return ApiError::INTERNAL_ERROR.into_response();
    };
    let mut resp = api.into_response();
    if let Some(secs) = err.retry_after_seconds() {
        resp.headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from(secs));
    }
    resp
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::body::to_bytes;

    use super::*;
    use crate::service::errors::RateLimitError;

    async fn body(resp: Response) -> String {
        String::from_utf8(to_bytes(resp.into_body(), 1 << 16).await.unwrap().to_vec()).unwrap()
    }

    #[tokio::test]
    async fn maps_service_errors() {
        let resp = fail(&ServiceError::UserNotFound, "/api/admin/users/x", "t");
        assert_eq!(resp.status(), 404);
        assert_eq!(
            body(resp).await,
            r#"{"code":40401,"data":{},"msg":"user_not_found"}"#
        );

        let resp = fail(
            &ServiceError::InvalidSetting { key: "k".into() },
            "/api/admin/settings",
            "t",
        );
        assert_eq!(resp.status(), 400);
        assert_eq!(
            body(resp).await,
            r#"{"code":40006,"data":{},"msg":"invalid_setting"}"#
        );
    }

    #[tokio::test]
    async fn rate_limit_sets_retry_after() {
        let err = ServiceError::from(RateLimitError {
            retry_after: Duration::from_millis(59_500),
        });
        let resp = fail(&err, "/api/admin/login", "t");
        assert_eq!(resp.status(), 429);
        assert_eq!(resp.headers()[RETRY_AFTER], "60");
        assert_eq!(
            body(resp).await,
            r#"{"code":42900,"data":{},"msg":"too_many_requests"}"#
        );
    }

    #[tokio::test]
    async fn internal_errors_hide_the_cause() {
        let resp = fail(&ServiceError::Internal("disk on fire".into()), "/x", "t");
        assert_eq!(resp.status(), 500);
        assert_eq!(
            body(resp).await,
            r#"{"code":50000,"data":{},"msg":"internal_error"}"#
        );
    }
}
