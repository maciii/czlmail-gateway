//! The Microsoft identity platform as the Microsoft 365 / Outlook.com upstream
//! sees it (Go `service/upstream/microsoft`, oauth.go and token_errors.go):
//! endpoints, scopes, id_token claims, mailbox addresses and token endpoint
//! errors, plus the Exchange Online servers.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

use super::token::{Values, path_escape};

/// IMAP server of Exchange Online, the same for work and personal accounts.
pub const IMAP_HOST: &str = "outlook.office365.com";
pub const IMAP_PORT: u16 = 993;
/// SMTP submission server of work and school accounts.
pub const SMTP_HOST: &str = "smtp.office365.com";
pub const SMTP_PORT: u16 = 587;
/// Outlook.com's submission server for personal Microsoft accounts (same port
/// and STARTTLS); work and school accounts use [`SMTP_HOST`].
pub const SMTP_HOST_PERSONAL: &str = "smtp-mail.outlook.com";

/// Microsoft identity platform v2.0 endpoints. The "common" authority accepts
/// work and school accounts of any tenant as well as personal Microsoft
/// accounts, which matches the app registration "any organizational directory
/// and personal Microsoft accounts".
pub const AUTHORITY_HOST: &str = "https://login.microsoftonline.com";
pub const AUTHORIZE_URL: &str = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize";
pub const TOKEN_URL: &str = "https://login.microsoftonline.com/common/oauth2/v2.0/token";
/// The tenant-wide consent endpoint. "organizations" lets the admin sign in to
/// their own tenant; personal accounts have no admin.
pub const ADMIN_CONSENT_URL: &str =
    "https://login.microsoftonline.com/organizations/v2.0/adminconsent";
/// The redirect URI path under the gateway's base URL; it must be registered on
/// the app as a Web platform redirect URI.
pub const CALLBACK_PATH: &str = "/oauth/microsoft/callback";

/// The delegated permissions the gateway asks for. The resource scopes all
/// belong to outlook.office.com: one access token serves IMAP and SMTP (Graph
/// scopes would need a second token and are not used).
pub const SCOPES: [&str; 6] = [
    "offline_access",
    "openid",
    "email",
    // profile adds oid and preferred_username to the id_token (the account's
    // stable id and sign-in name); without it a personal account's id_token
    // has only email.
    "profile",
    "https://outlook.office.com/IMAP.AccessAsUser.All",
    "https://outlook.office.com/SMTP.Send",
];

/// Resource scopes need tenant consent; the OpenID ones do not.
fn resource_scopes() -> &'static [&'static str] {
    SCOPES.get(4..).unwrap_or_default()
}

/// The URL a tenant admin opens to consent for the whole organisation, for
/// tenants where users may not consent to apps themselves (AADSTS65001 / 90094
/// "Need admin approval"). tenant is the app's tenant setting; for the
/// multi-tenant authorities the admin signs in to their own organisation.
pub fn admin_consent_link(
    client_id: &str,
    redirect_uri: &str,
    tenant: &str,
    state: &str,
) -> String {
    let endpoint = match tenant.to_lowercase().as_str() {
        "" | "common" | "organizations" | "consumers" => ADMIN_CONSENT_URL.to_string(),
        _ => format!("{AUTHORITY_HOST}/{}/v2.0/adminconsent", path_escape(tenant)),
    };
    let mut v = Values::default();
    v.set("client_id", client_id);
    v.set("redirect_uri", redirect_uri);
    v.set("scope", &resource_scopes().join(" "));
    if !state.is_empty() {
        v.set("state", state);
    }
    format!("{endpoint}?{}", v.encode())
}

/// The id_token claims the gateway reads.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct IdClaims {
    #[serde(default, deserialize_with = "null_string")]
    pub email: String,
    #[serde(default, deserialize_with = "null_string")]
    pub preferred_username: String,
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
    #[serde(rename = "tid", default, deserialize_with = "null_string")]
    pub tenant_id: String,
    #[serde(rename = "oid", default, deserialize_with = "null_string")]
    pub object_id: String,
}

fn null_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_default())
}

impl IdClaims {
    /// The address to sign in to IMAP / SMTP with: the email claim when
    /// present, else preferred_username (the UPN, which for nearly every work
    /// account is the primary address).
    pub fn mailbox(&self) -> String {
        if !self.email.is_empty() {
            return self.email.to_lowercase();
        }
        if self.preferred_username.contains('@') {
            return self.preferred_username.to_lowercase();
        }
        String::new()
    }

    /// Reports a personal Microsoft account (Outlook.com, Hotmail, Live).
    pub fn personal(&self) -> bool {
        self.tenant_id == PERSONAL_TENANT
    }
}

/// Domains hosting Outlook.com mailboxes: a personal account that signs in with
/// one of them has its mailbox at that address.
const CONSUMER_DOMAINS: [&str; 6] = [
    "outlook.",
    "hotmail.",
    "live.",
    "msn.com",
    "windowslive.com",
    "passport.com",
];

/// Reports an address at an Outlook.com domain (outlook.com, outlook.de,
/// hotmail.co.uk, live.cn, msn.com, ...).
pub fn consumer_address(addr: &str) -> bool {
    let addr = addr.to_lowercase();
    let Some((_, domain)) = addr.split_once('@') else {
        return false;
    };
    CONSUMER_DOMAINS.iter().any(|d| {
        domain == *d || (d.ends_with('.') && domain.strip_prefix(d).is_some_and(country_tld))
    })
}

/// "com", "de", "co.uk", "com.au" — at most two short labels.
fn country_tld(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    labels.len() <= 2 && labels.iter().all(|l| !l.is_empty() && l.len() <= 3)
}

/// Reports the address Outlook.com gives the mailbox of a personal account
/// registered with another provider's address (outlook_<hex>@outlook.com). It
/// is not an alias of the account, so neither the id_token nor Graph /me shows
/// it; sending From the sign-in address is refused (SendAsDenied).
pub fn generated_address(addr: &str) -> bool {
    let lower = addr.to_ascii_lowercase();
    let Some(hex) = lower
        .strip_prefix("outlook_")
        .and_then(|rest| rest.strip_suffix("@outlook.com"))
    else {
        return false;
    };
    (8..=32).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The mailbox's own address for a sign-in name. Work and school accounts and
/// personal accounts at an Outlook.com domain have their mailbox at the sign-in
/// address (the email claim is the primary SMTP address). A personal account
/// signed in with another provider's address has an outlook_<hex>@outlook.com
/// mailbox that only its mail shows: confirmed is false and the sign-in name
/// stands in until it is found.
pub fn mailbox_address(c: &IdClaims, login: &str) -> (String, bool) {
    if !c.personal() || consumer_address(login) {
        return (login.to_string(), true);
    }
    (login.to_string(), false)
}

/// The tenant id of personal Microsoft accounts.
pub const PERSONAL_TENANT: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";

/// A malformed id_token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdTokenError {
    #[error("microsoft: malformed id_token")]
    Malformed,
    #[error("microsoft: malformed id_token payload")]
    Payload,
    #[error("microsoft: malformed id_token claims")]
    Claims,
}

/// Reads the claims of an id_token received directly from the token endpoint
/// over TLS; per OpenID Connect Core 3.1.3.7 its signature need not be checked
/// then. It must not be used on tokens from anywhere else.
pub fn parse_id_token(id_token: &str) -> Result<IdClaims, IdTokenError> {
    let parts: Vec<&str> = id_token.split('.').collect();
    let [_, payload, _] = parts.as_slice() else {
        return Err(IdTokenError::Malformed);
    };
    let raw = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| IdTokenError::Payload)?;
    serde_json::from_slice(&raw).map_err(|_| IdTokenError::Claims)
}

/// The authorize and token URLs for the app's tenant setting: "" or "common"
/// for every account type, "organizations" for work accounts only, "consumers"
/// for personal ones, or one tenant (id or domain) for a single
/// organisation's app.
pub fn endpoints(tenant: &str) -> (String, String) {
    let tenant = if tenant.is_empty() { "common" } else { tenant };
    let base = format!("{AUTHORITY_HOST}/{}/oauth2/v2.0", path_escape(tenant));
    (format!("{base}/authorize"), format!("{base}/token"))
}

/// An error answer of the Microsoft identity platform token endpoint.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct TokenError {
    /// HTTP status.
    #[serde(skip)]
    pub status: u16,
    #[serde(rename = "error", default, deserialize_with = "null_string")]
    pub code: String,
    #[serde(
        rename = "error_description",
        default,
        deserialize_with = "null_string"
    )]
    pub description: String,
    /// AADSTS numbers.
    #[serde(default, deserialize_with = "null_codes")]
    pub error_codes: Vec<i64>,
    #[serde(rename = "suberror", default, deserialize_with = "null_string")]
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

    #[test]
    fn test_admin_consent_link() {
        let link = admin_consent_link(
            "11111111-2222-3333-4444-555555555555",
            "https://mail.example.test/oauth/microsoft/callback",
            "common",
            "st",
        );
        let u = url::Url::parse(&link).unwrap();
        assert_eq!(u.host_str(), Some("login.microsoftonline.com"), "{link}");
        assert_eq!(u.path(), "/organizations/v2.0/adminconsent", "{link}");
        let q: std::collections::HashMap<String, String> = u.query_pairs().into_owned().collect();
        assert_eq!(q["client_id"], "11111111-2222-3333-4444-555555555555");
        assert_eq!(q["state"], "st");
        assert_eq!(
            q["redirect_uri"],
            "https://mail.example.test/oauth/microsoft/callback"
        );
        assert_eq!(
            q["scope"],
            "https://outlook.office.com/IMAP.AccessAsUser.All https://outlook.office.com/SMTP.Send"
        );
        // A single-tenant app: the admin consents in that tenant.
        let link = admin_consent_link(
            "c",
            "https://mail.example.test/cb",
            "contoso.onmicrosoft.com",
            "",
        );
        assert!(
            link.starts_with(
                "https://login.microsoftonline.com/contoso.onmicrosoft.com/v2.0/adminconsent?"
            ),
            "tenant link {link}"
        );
    }

    #[test]
    fn test_endpoints() {
        let (a, tok) = endpoints("");
        assert_eq!(
            a,
            "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
        );
        assert_eq!(
            tok,
            "https://login.microsoftonline.com/common/oauth2/v2.0/token"
        );
        assert_eq!(a, AUTHORIZE_URL);
        assert_eq!(tok, TOKEN_URL);
        let (a, _) = endpoints("organizations");
        assert_eq!(
            a,
            "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize"
        );
    }

    fn id_token(claims: &str) -> String {
        format!(
            "{}.{}.sig",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256"}"#),
            URL_SAFE_NO_PAD.encode(claims)
        )
    }

    #[test]
    fn test_parse_id_token() {
        let c = parse_id_token(&id_token(
            r#"{"email":"Adele@Contoso.test","preferred_username":"adele@contoso.onmicrosoft.test","tid":"t1"}"#,
        ))
        .unwrap();
        assert!(
            c.mailbox() == "adele@contoso.test" && !c.personal(),
            "work account: {c:?}"
        );
        let c = parse_id_token(&id_token(
            r#"{"preferred_username":"adele@contoso.test","tid":"t1"}"#,
        ))
        .unwrap();
        assert_eq!(c.mailbox(), "adele@contoso.test", "UPN fallback");
        let c = parse_id_token(&id_token(&format!(
            r#"{{"email":"me@outlook.test","tid":"{PERSONAL_TENANT}"}}"#
        )))
        .unwrap();
        assert!(c.personal(), "personal account not recognised");
        let c = parse_id_token(&id_token(r#"{"preferred_username":"+15550100"}"#)).unwrap();
        assert_eq!(c.mailbox(), "", "phone sign-in name taken as mailbox");
        assert!(
            parse_id_token("not-a-jwt").is_err(),
            "malformed token accepted"
        );
    }

    #[test]
    fn test_mailbox_address() {
        let work = IdClaims {
            tenant_id: "t1".into(),
            ..Default::default()
        };
        let personal = IdClaims {
            tenant_id: PERSONAL_TENANT.into(),
            ..Default::default()
        };
        let cases = [
            (&work, "adele@contoso.test", true),
            (&work, "adele@gmail.com", true), // a work account's sign-in name is its address
            (&personal, "me@outlook.com", true),
            (&personal, "me@hotmail.co.uk", true),
            (&personal, "me@live.cn", true),
            (&personal, "me@msn.com", true),
            (&personal, "user@gmail.com", false),
            (&personal, "me@example.org", false),
            (&personal, "me@outlook.example.org", false),
            (&personal, "me@hotmail.com.au", true),
        ];
        for (claims, login, confirmed) in cases {
            let (addr, ok) = mailbox_address(claims, login);
            assert!(
                addr == login && ok == confirmed,
                "{login} (tid {}): {addr:?} {ok}",
                claims.tenant_id
            );
        }
    }

    #[test]
    fn test_generated_address() {
        for (addr, want) in [
            ("outlook_0123456789ABCDEF@outlook.com", true),
            ("outlook_a1b2c3d4e5f6a7b8@outlook.com", true),
            ("outlook_team@outlook.com", false),
            ("outlook_0123456789abcdef@hotmail.com", false),
            ("me@outlook.com", false),
        ] {
            assert_eq!(generated_address(addr), want, "{addr}");
        }
    }
}
