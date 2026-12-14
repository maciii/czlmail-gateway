//! Error answers of the Microsoft identity platform token endpoint and what
//! they mean for an upstream.

use serde::Deserialize;

/// An error answer of the Microsoft identity platform token endpoint.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct TokenError {
    /// HTTP status.
    #[serde(skip)]
    pub status: u16,
    #[serde(
        rename = "error",
        default,
        deserialize_with = "super::oauth::null_string"
    )]
    pub code: String,
    #[serde(
        rename = "error_description",
        default,
        deserialize_with = "super::oauth::null_string"
    )]
    pub description: String,
    /// AADSTS numbers.
    #[serde(default, deserialize_with = "null_codes")]
    pub error_codes: Vec<i64>,
    #[serde(
        rename = "suberror",
        default,
        deserialize_with = "super::oauth::null_string"
    )]
    pub sub_error: String,
}

fn null_codes<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<i64>, D::Error> {
    Ok(Option::<Vec<i64>>::deserialize(d)?.unwrap_or_default())
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Drop the Trace ID / Timestamp lines.
        let desc = self
            .description
            .split_once("\r\n")
            .map_or(self.description.as_str(), |(d, _)| d);
        if desc.is_empty() {
            write!(f, "token endpoint: HTTP {} {}", self.status, self.code)
        } else {
            write!(f, "token endpoint: {}: {desc}", self.code)
        }
    }
}

impl std::error::Error for TokenError {}

/// AADSTS numbers meaning the user must sign in again, whatever the error
/// string says: the refresh token expired or was revoked, the password changed,
/// MFA or a Conditional Access policy now requires interaction, consent was
/// withdrawn, the account was disabled or deleted.
const GRANT_GONE: [i64; 18] = [
    50034,  // user not found in the directory
    50053,  // account locked
    50055,  // password expired
    50057,  // account disabled
    50076,  // MFA required
    50079,  // MFA registration required
    50126,  // invalid credentials
    50133,  // session invalid after a password change
    50158,  // external security challenge not satisfied
    50173,  // grant revoked (password change or reset)
    53003,  // blocked by Conditional Access
    54005,  // authorization code already redeemed
    65001,  // consent missing or withdrawn
    70000,  // invalid grant
    70008,  // code or refresh token expired
    70043,  // refresh token expired by sign-in frequency
    700082, // refresh token expired after inactivity
    700084, // refresh token lifetime exceeded
];

/// Reads a non-200 token endpoint answer.
pub fn parse_token_error(status: u16, body: &[u8]) -> TokenError {
    let mut te: TokenError = serde_json::from_slice(body).unwrap_or_default();
    te.status = status;
    if te.code.is_empty() {
        te.code = http::StatusCode::from_u16(status)
            .ok()
            .and_then(|s| s.canonical_reason())
            .unwrap_or("")
            .to_string();
    }
    te
}

/// What a failed token request means for the upstream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenClass {
    /// An outage or an answer the gateway cannot act on; retried.
    Retry,
    /// Only a new sign-in by the user replaces the grant.
    GrantGone,
    /// The app's client id or secret is wrong or the secret expired
    /// (AADSTS7000215 / 7000222). Fixed in the gateway's OAuth app settings,
    /// which restarts the mailboxes it stopped.
    BadClient,
    /// HTTP 429.
    Throttled,
}

impl TokenError {
    /// The first AADSTS number of the answer, 0 if none.
    pub fn aadsts(&self) -> i64 {
        if let Some(n) = self.error_codes.first() {
            return *n;
        }
        let Some((_, rest)) = self.description.split_once("AADSTS") else {
            return 0;
        };
        // The first "AADSTS" followed by digits.
        let mut s = rest;
        loop {
            let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !digits.is_empty() {
                return digits.parse().unwrap_or(0);
            }
            match s.split_once("AADSTS") {
                Some((_, r)) => s = r,
                None => return 0,
            }
        }
    }

    /// Sorts the answer: the OAuth error string first, then the AADSTS number
    /// for answers whose string is generic.
    pub fn class(&self) -> TokenClass {
        if self.status == 429 {
            return TokenClass::Throttled;
        }
        if self.status >= 500 {
            return TokenClass::Retry;
        }
        match self.code.as_str() {
            "invalid_grant" | "interaction_required" | "consent_required" | "login_required" => {
                return TokenClass::GrantGone;
            }
            "invalid_client" | "unauthorized_client" => return TokenClass::BadClient,
            "temporarily_unavailable" | "server_error" => return TokenClass::Retry,
            _ => {}
        }
        if GRANT_GONE.contains(&self.aadsts()) {
            return TokenClass::GrantGone;
        }
        TokenClass::Retry
    }
}

#[cfg(all(test, feature = "test-support"))]
mod tests {
    use super::*;
    use crate::pkg::oauthtest;

    const MAILBOX: &str = "adele@contoso.test";

    #[test]
    fn test_classify_token_error() {
        let cases: [(&str, u16, &str, TokenClass); 10] = [
            (
                "refresh token expired",
                400,
                "{\"error\":\"invalid_grant\",\"error_description\":\"AADSTS700082: The refresh token has expired due to inactivity.\\r\\nTrace ID: x\",\"error_codes\":[700082]}",
                TokenClass::GrantGone,
            ),
            (
                "password changed",
                400,
                r#"{"error":"invalid_grant","error_codes":[50173]}"#,
                TokenClass::GrantGone,
            ),
            (
                "MFA now required",
                400,
                r#"{"error":"interaction_required","error_codes":[50076],"suberror":"basic_action"}"#,
                TokenClass::GrantGone,
            ),
            (
                "consent withdrawn",
                400,
                r#"{"error":"invalid_grant","error_description":"AADSTS65001: The user or administrator has not consented"}"#,
                TokenClass::GrantGone,
            ),
            (
                "grant code by number only",
                400,
                r#"{"error":"invalid_request","error_codes":[70008]}"#,
                TokenClass::GrantGone,
            ),
            (
                "client secret expired",
                401,
                r#"{"error":"invalid_client","error_codes":[7000222]}"#,
                TokenClass::BadClient,
            ),
            (
                "wrong client secret",
                401,
                r#"{"error":"invalid_client","error_codes":[7000215]}"#,
                TokenClass::BadClient,
            ),
            (
                "throttled",
                429,
                r#"{"error":"temporarily_unavailable"}"#,
                TokenClass::Throttled,
            ),
            (
                "server down",
                503,
                "<html>Service Unavailable</html>",
                TokenClass::Retry,
            ),
            (
                "unknown request error",
                400,
                r#"{"error":"invalid_request","error_codes":[90014]}"#,
                TokenClass::Retry,
            ),
        ];
        for (name, status, body, want) in cases {
            let err = parse_token_error(status, body.as_bytes());
            assert_eq!(err.class(), want, "{name}: {err}");
            assert!(
                !err.to_string().contains("Trace ID"),
                "{name}: error keeps the trace lines: {err}"
            );
        }
    }

    // Against the oauthtest stand-in answering the way login.microsoftonline.com does.
    #[tokio::test]
    async fn test_classify_token_error_from_endpoint() {
        let p = oauthtest::Server::start().await;
        let rt = p.add_refresh_token(MAILBOX);
        let hc = oauthtest::http_client();
        let refresh = || async {
            let res = hc
                .post(p.token_url())
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(format!("grant_type=refresh_token&refresh_token={rt}"))
                .send()
                .await
                .unwrap();
            let status = res.status().as_u16();
            (status, res.bytes().await.unwrap())
        };

        p.fail_next_with(oauthtest::Failure {
            code: "invalid_grant".into(),
            aadsts: 50173,
            ..Default::default()
        });
        let (s, b) = refresh().await;
        let te = parse_token_error(s, &b);
        assert!(
            te.class() == TokenClass::GrantGone && te.aadsts() == 50173,
            "revoked grant: {te} (AADSTS {})",
            te.aadsts()
        );

        p.fail_next_with(oauthtest::Failure {
            status: 503,
            code: "temporarily_unavailable".into(),
            aadsts: 90033,
        });
        let (s, b) = refresh().await;
        let te = parse_token_error(s, &b);
        assert_eq!(te.class(), TokenClass::Retry, "outage: {te}");

        p.revoke_refresh_token(&rt);
        let (s, b) = refresh().await;
        let te = parse_token_error(s, &b);
        assert_eq!(
            te.class(),
            TokenClass::GrantGone,
            "revoked refresh token: {te}"
        );
    }
}
