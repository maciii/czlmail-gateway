use std::collections::BTreeMap;

use futures_util::FutureExt as _;
use futures_util::future::BoxFuture;
use serde::Deserialize;

use super::provider::{Endpoint, Error, KIND_GMAIL, Provider, TLS_IMPLICIT, status_line};
use super::token::{Token, read_limited};

/// Google: IMAP with XOAUTH2 for reading, the Gmail API for sending. The one
/// scope https://mail.google.com/ covers IMAP, users.messages.send,
/// settings.sendAs.list and users.getProfile (the address); no openid scope.
/// prompt=consent makes Google return a refresh token on every authorisation,
/// also when the user granted access before.
pub(super) fn provider() -> Provider {
    Provider {
        name: "google".into(),
        kind: KIND_GMAIL.into(),
        auth_url: "https://accounts.google.com/o/oauth2/v2/auth".into(),
        token_url: "https://oauth2.googleapis.com/token".into(),
        revoke_url: "https://oauth2.googleapis.com/revoke".into(),
        scopes: vec!["https://mail.google.com/".into()],
        auth_params: BTreeMap::from([
            ("access_type".into(), "offline".into()),
            ("prompt".into(), "consent".into()),
        ]),
        imap: Endpoint {
            host: "imap.gmail.com".into(),
            port: 993,
            tls: TLS_IMPLICIT.into(),
            ..Default::default()
        },
        smtp: Endpoint::default(),
        sent_copy: String::new(),
        servers: None,
        api_base: "https://gmail.googleapis.com".into(),
        label: "Gmail".into(),
        mailbox: None,
        own_address: None,
        email: gmail_profile_email,
        with_tenant: None,
        revoke: None,
        classify_error: None,
        admin_consent_url: None,
    }
}

/// Profile answers are read up to this size.
const MAX_PROFILE_BODY: usize = 1 << 16;

/// Reads users.getProfile.
fn gmail_profile_email<'a>(
    c: &'a reqwest::Client,
    p: &'a Provider,
    tok: &'a Token,
) -> BoxFuture<'a, Result<String, Error>> {
    async move {
        let url = format!(
            "{}/gmail/v1/users/me/profile",
            p.api_base.trim_end_matches('/')
        );
        let mut res = c.get(url).bearer_auth(&tok.access_token).send().await?;
        let status = res.status();
        let body = read_limited(&mut res, MAX_PROFILE_BODY)
            .await
            .unwrap_or_default();
        let body_text = String::from_utf8_lossy(&body);
        if status != reqwest::StatusCode::OK {
            return Err(Error::Address(format!(
                "gmail profile: {}: {body_text}",
                status_line(status.as_u16())
            )));
        }
        #[derive(Deserialize)]
        struct Profile {
            #[serde(rename = "emailAddress", default)]
            email_address: Option<String>,
        }
        match serde_json::from_slice::<Profile>(&body) {
            Ok(Profile {
                email_address: Some(a),
            }) if !a.is_empty() => Ok(a.to_lowercase()),
            _ => Err(Error::Address(format!(
                "gmail profile: no address in {body_text}"
            ))),
        }
    }
    .boxed()
}
