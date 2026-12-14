use std::collections::BTreeMap;

use futures_util::FutureExt as _;
use futures_util::future::BoxFuture;

use super::app::ADMIN_CONSENT_STATE;
use super::provider::{
    Endpoint, Error, KIND_MICROSOFT, Provider, SENT_COPY_SERVER, TLS_IMPLICIT, TLS_STARTTLS,
};
use super::token::Token;
use crate::service::upstream::microsoft as ms;

/// Microsoft 365 and Outlook.com: IMAP and SMTP with XOAUTH2 against Exchange
/// Online. The app is registered in Microsoft Entra for "any organizational
/// directory and personal Microsoft accounts" (tenant "common"); the
/// oauth_apps tenant narrows it. The address comes from the id_token; Microsoft
/// has no per-token revocation endpoint, so deleting an upstream only drops the
/// local token (the user removes the app at
/// https://account.live.com/consent/Manage or https://myapps.microsoft.com).
pub(super) fn provider() -> Provider {
    let (auth, token) = ms::endpoints("");
    Provider {
        name: "microsoft".into(),
        kind: KIND_MICROSOFT.into(),
        auth_url: auth,
        token_url: token,
        revoke_url: String::new(),
        scopes: ms::SCOPES.iter().map(|s| s.to_string()).collect(),
        // Let a browser signed in to several accounts pick the right one; the
        // flow's login_hint preselects it on re-authorisation.
        auth_params: BTreeMap::from([("prompt".into(), "select_account".into())]),
        imap: Endpoint {
            host: ms::IMAP_HOST.into(),
            port: ms::IMAP_PORT,
            tls: TLS_IMPLICIT.into(),
            ..Default::default()
        },
        smtp: Endpoint {
            host: ms::SMTP_HOST.into(),
            port: ms::SMTP_PORT,
            tls: TLS_STARTTLS.into(),
            ..Default::default()
        },
        servers: Some(microsoft_servers),
        // Exchange files every message submitted over SMTP in Sent Items.
        sent_copy: SENT_COPY_SERVER.into(),
        api_base: String::new(),
        email: microsoft_email,
        label: "Outlook".into(),
        own_address: Some(ms::generated_address),
        mailbox: Some(|tok, login| {
            let claims = ms::parse_id_token(&tok.id_token).unwrap_or_default();
            ms::mailbox_address(&claims, login)
        }),
        with_tenant: Some(microsoft_tenant),
        revoke: None,
        classify_error: Some(classify_error),
        admin_consent_url: Some(|client_id, redirect_uri, tenant| {
            ms::admin_consent_link(client_id, redirect_uri, tenant, ADMIN_CONSENT_STATE)
        }),
    }
}

fn classify_error(status: u16, body: &[u8]) -> Error {
    let te = ms::parse_token_error(status, body);
    match te.class() {
        ms::TokenClass::GrantGone => Error::InvalidGrant(te.to_string()),
        ms::TokenClass::BadClient => Error::InvalidClient(te.to_string()),
        _ => Error::Microsoft(te),
    }
}

/// Reads the address from the id_token of the code exchange. The access token
/// is for outlook.office.com and opaque to the gateway; Graph's userinfo would
/// need a second token for another audience.
fn microsoft_email<'a>(
    _c: &'a reqwest::Client,
    _p: &'a Provider,
    tok: &'a Token,
) -> BoxFuture<'a, Result<String, Error>> {
    async move {
        if tok.id_token.is_empty() {
            return Err(Error::Address(
                "microsoft: no id_token (openid scope missing)".into(),
            ));
        }
        let claims =
            ms::parse_id_token(&tok.id_token).map_err(|e| Error::Address(e.to_string()))?;
        let m = claims.mailbox();
        if !m.is_empty() {
            return Ok(m);
        }
        Err(Error::Address(
            "microsoft: id_token has no email address (the account signs in with a phone number)"
                .into(),
        ))
    }
    .boxed()
}

fn microsoft_tenant(mut p: Provider, tenant: &str) -> Provider {
    let tenant = tenant.trim();
    if tenant.is_empty() {
        return p;
    }
    (p.auth_url, p.token_url) = ms::endpoints(tenant);
    p
}

/// Sends personal accounts (Outlook.com, Hotmail, Live) through
/// smtp-mail.outlook.com, Microsoft's documented server for them; work and
/// school accounts keep smtp.office365.com. IMAP is outlook.office365.com for
/// both. Servers set by tests stay as they are.
fn microsoft_servers(p: &Provider, tok: &Token) -> (Endpoint, Endpoint) {
    let imap = p.imap.clone();
    let mut smtp = p.smtp.clone();
    if let Some(a) = tok.account_from_id_token()
        && a.tid == ms::PERSONAL_TENANT
        && smtp.host == ms::SMTP_HOST
    {
        smtp.host = ms::SMTP_HOST_PERSONAL.into();
    }
    (imap, smtp)
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use super::*;
    use crate::service::oauth::{TokenAccount, all};

    fn id_tok(claims: &str) -> Token {
        Token {
            id_token: format!(
                "{}.{}.",
                URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#),
                URL_SAFE_NO_PAD.encode(claims)
            ),
            ..Default::default()
        }
    }

    #[test]
    fn test_microsoft_servers() {
        let mut p = all().remove("microsoft").unwrap();
        let servers = p.servers.unwrap();
        let (_, smtp) = servers(
            &p,
            &id_tok(&format!(
                r#"{{"tid":"{}","oid":"o1"}}"#,
                ms::PERSONAL_TENANT
            )),
        );
        assert!(
            smtp.host == "smtp-mail.outlook.com" && smtp.port == 587 && smtp.tls == "starttls",
            "personal: {smtp:?}"
        );
        let (imap, smtp) = servers(
            &p,
            &id_tok(r#"{"tid":"72f988bf-0000-0000-0000-000000000000"}"#),
        );
        assert!(
            smtp.host == "smtp.office365.com" && imap.host == "outlook.office365.com",
            "work: {imap:?} {smtp:?}"
        );
        p.smtp = Endpoint {
            host: "127.0.0.1".into(),
            port: 2525,
            ..Default::default()
        };
        let (_, smtp) = servers(
            &p,
            &id_tok(&format!(r#"{{"tid":"{}"}}"#, ms::PERSONAL_TENANT)),
        );
        assert_eq!(smtp.host, "127.0.0.1", "explicit server replaced: {smtp:?}");
    }

    #[test]
    fn test_token_account() {
        let a = id_tok(r#"{"oid":"00000000-0000-0000-1234-56789abcdef0","tid":"t","email":"me@outlook.test","preferred_username":"me@outlook.test","sub":"s"}"#)
            .account_from_id_token();
        let a = a.unwrap();
        assert!(
            a.oid == "00000000-0000-0000-1234-56789abcdef0"
                && a.email == "me@outlook.test"
                && a.preferred_username == "me@outlook.test",
            "{a:?}"
        );
        assert!(
            Token::default().account_from_id_token().is_none(),
            "account without an id_token"
        );
        assert_eq!(TokenAccount::describe(None), "-");
    }

    #[test]
    fn tenant_endpoints() {
        let p = all().remove("microsoft").unwrap();
        let with_tenant = p.with_tenant.unwrap();
        let same = with_tenant(p.clone(), " ");
        assert_eq!(same.token_url, p.token_url);
        let t = with_tenant(p, "contoso.onmicrosoft.com");
        assert_eq!(
            t.token_url,
            "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/token"
        );
    }
}
