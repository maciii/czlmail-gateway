//! OAuth upstreams (Gmail) against the fakes.

use std::collections::HashMap;
use std::time::Duration;

use serde_json::{Value, json};

use super::upstreams::split_addr;
use super::{Credentials, Gateway};
use crate::pkg::{gmailtest, oauthtest};
use crate::service::oauth::{self, Endpoint, TLS_NONE};

/// Credentials of the OAuth app [`Gateway::use_fake_google`] registers.
pub const TEST_CLIENT_ID: &str = "test-client.apps.googleusercontent.com";
pub const TEST_CLIENT_SECRET: &str = "test-client-secret";

impl Gateway {
    /// Points the gateway's Google provider at the fakes (OAuth endpoints, Gmail
    /// IMAP in plaintext, Gmail API), allows loopback hosts and stores the OAuth
    /// app as the owner would. The provider signs in mail's account.
    pub async fn use_fake_google(
        &self,
        mail: &gmailtest::Server,
        api: &gmailtest::Api,
        provider: &oauthtest::Server,
    ) {
        provider.set_client(TEST_CLIENT_ID, TEST_CLIENT_SECRET);
        provider.set_authorize_user(mail.account());
        let mut p = oauth::all()
            .remove("google")
            .expect("gatewaytest: google provider");
        p.auth_url = provider.auth_url();
        p.token_url = provider.token_url();
        p.revoke_url = provider.revoke_url();
        let (host, port) = split_addr(mail.addr());
        p.imap = Endpoint {
            host,
            port,
            tls: TLS_NONE.to_owned(),
            ..Endpoint::default()
        };
        p.api_base = api.url().to_owned();
        self.app.oauth.set_provider(p);
        self.allow_private_networks().await;
        self.owner()
            .await
            .must(
                "PUT",
                "/api/admin/oauth-apps/google",
                json!({"clientId": TEST_CLIENT_ID, "clientSecret": TEST_CLIENT_SECRET}),
            )
            .await;
    }

    /// Starts an OAuth flow for cred's user with `start` (the body of
    /// POST /upstreams/oauth/{provider}/start), follows the redirects as a browser
    /// would and returns the query the gateway sent the browser back to
    /// /admin/mailboxes/ with (added, reauthorized or oauthError + code).
    pub async fn authorize_oauth(
        &self,
        cred: &Credentials,
        provider: &str,
        start: Value,
    ) -> HashMap<String, String> {
        let a = self.user_admin(cred).await;
        let out = a
            .must(
                "POST",
                &format!("/api/admin/upstreams/oauth/{provider}/start"),
                start,
            )
            .await;
        a.browse(out["url"].as_str().unwrap_or_default()).await
    }

    /// Runs POST /upstreams/{id}/reauth and the browser redirects.
    pub async fn reauthorize_oauth(&self, cred: &Credentials, id: &str) -> HashMap<String, String> {
        let a = self.user_admin(cred).await;
        let out = a
            .must(
                "POST",
                &format!("/api/admin/upstreams/{id}/reauth"),
                Value::Null,
            )
            .await;
        a.browse(out["url"].as_str().unwrap_or_default()).await
    }

    /// Connects a fake Gmail account to the user through the OAuth flow, waits for
    /// its first sync and returns its accountId.
    pub async fn add_gmail_upstream(
        &self,
        cred: &Credentials,
        mail: &gmailtest::Server,
        api: &gmailtest::Api,
        provider: &oauthtest::Server,
    ) -> String {
        self.use_fake_google(mail, api, provider).await;
        let q = self
            .authorize_oauth(
                cred,
                "google",
                json!({"email": mail.account(), "proxy": {"mode": "none"}}),
            )
            .await;
        let id = q.get("added").cloned().unwrap_or_default();
        assert!(!id.is_empty(), "gatewaytest: Gmail OAuth flow: {q:?}");
        self.wait_upstream(cred, &id, "ok", Duration::from_secs(30))
            .await;
        id
    }
}
