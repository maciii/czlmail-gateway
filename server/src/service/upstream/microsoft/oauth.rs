//! The Microsoft identity platform as the Microsoft 365 / Outlook.com upstream
//! sees it: endpoints, scopes, id_token claims and mailbox addresses.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

use crate::service::oauth::{Values, path_escape};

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

pub(super) fn null_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
