//! Port of pkg/gatewaytest/microsoft_test.go: Microsoft 365 / Outlook.com
//! upstreams through the OAuth flow against an oauthtest identity platform and
//! fake IMAP servers. No Docker needed.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use czlmail_gateway::model::GoTime;
use czlmail_gateway::pkg::gatewaytest::{self, Admin, Credentials, Gateway, split_addr};
use czlmail_gateway::pkg::{gmailtest, oauthtest};
use czlmail_gateway::service::oauth::{self, ADMIN_CONSENT_STATE, Endpoint, TLS_NONE};
use czlmail_gateway::service::upstream::microsoft::PERSONAL_TENANT;
use serde_json::{Value, json};

/// A gateway whose Microsoft provider points at an oauthtest identity
/// platform. The mailboxes are fake IMAP servers that accept its tokens over
/// XOAUTH2 (gmailtest: the engine runs plain IMAP against it, as it does
/// against Exchange).
struct MicrosoftFixture {
    gw: Gateway,
    idp: Arc<oauthtest::Server>,
}

async fn new_microsoft_fixture() -> MicrosoftFixture {
    let gw = gatewaytest::start().await;
    gw.allow_private_networks().await;
    let idp = Arc::new(oauthtest::Server::start().await);
    idp.set_client("app-id", "app-secret");
    idp.set_tenant_id("tenant-1");
    // Shorter than the gateway's 5-minute refresh margin: every sign-in refreshes.
    idp.set_expires_in(Duration::from_secs(60));
    let expires = (chrono::Local::now() + chrono::Days::new(10))
        .format("%Y-%m-%d")
        .to_string();
    gw.owner()
        .await
        .must(
            "PUT",
            "/api/admin/oauth-apps/microsoft",
            json!({"clientId": "app-id", "clientSecret": "app-secret", "secretExpiresAt": expires}),
        )
        .await;
    MicrosoftFixture { gw, idp }
}

fn new_mail(account: &str, idp: &Arc<oauthtest::Server>) -> gmailtest::Options {
    gmailtest::Options {
        account: account.into(),
        tokens: Some(Arc::clone(idp) as _),
        ..Default::default()
    }
}

/// The query of a redirect Location, resolved against base.
fn location_query(base: &str, res: &reqwest::Response) -> (String, HashMap<String, String>) {
    let loc = res
        .headers()
        .get("location")
        .and_then(|l| l.to_str().ok())
        .unwrap_or_default();
    match url::Url::parse(base).and_then(|b| b.join(loc)) {
        Ok(u) => (u.path().to_owned(), gatewaytest::query_of(&u)),
        Err(_) => (String::new(), HashMap::new()),
    }
}

impl MicrosoftFixture {
    async fn close(self) {
        self.gw.close().await;
    }

    /// Makes new Microsoft upstreams use mail as their IMAP server. Upstreams
    /// keep the server they were created with.
    fn point(&self, mail: &gmailtest::Server) {
        let mut p = oauth::all()
            .remove("microsoft")
            .expect("microsoft provider");
        p.auth_url = self.idp.auth_url();
        p.token_url = self.idp.token_url();
        let (host, port) = split_addr(mail.addr());
        p.imap = Endpoint {
            host,
            port,
            tls: TLS_NONE.to_owned(),
            ..Endpoint::default()
        };
        // Never the real smtp.office365.com; nothing here sends.
        p.smtp = Endpoint {
            host: "127.0.0.1".into(),
            port: 1,
            tls: TLS_NONE.to_owned(),
            ..Endpoint::default()
        };
        self.gw.app.oauth.set_provider(p);
    }

    /// Runs the browser part: open the authorization URL (the fake signs in its
    /// authorize user), follow its redirect to the gateway's callback with the
    /// admin's cookies, and return the callback's redirect query.
    async fn authorize(&self, a: &Admin, auth_url: &str) -> HashMap<String, String> {
        let res = a.get_no_redirect(auth_url).await;
        let cb = res
            .headers()
            .get("location")
            .and_then(|l| l.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        assert!(
            cb.starts_with(&format!("{}/oauth/microsoft/callback?", self.gw.url)),
            "provider redirected to {cb:?}"
        );
        let res = a.get_no_redirect(&cb).await;
        let (path, q) = location_query(&self.gw.url, &res);
        assert!(
            res.status() == 302 && path == "/admin/mailboxes/",
            "callback answered {} {:?}",
            res.status(),
            res.headers().get("location")
        );
        q
    }

    /// Connects mail to cred's user through the OAuth flow and waits for the
    /// first sync.
    async fn add(&self, cred: &Credentials, mail: &gmailtest::Server) -> String {
        self.point(mail);
        self.idp.set_authorize_user(mail.account());
        let a = self.gw.user_admin(cred).await;
        let start = a
            .must(
                "POST",
                "/api/admin/upstreams/oauth/microsoft/start",
                json!({}),
            )
            .await;
        let q = self.authorize(&a, start["url"].as_str().unwrap()).await;
        let id = q.get("added").cloned().unwrap_or_default();
        assert!(!id.is_empty(), "callback query {q:?}");
        self.gw
            .wait_upstream(cred, &id, "ok", Duration::from_secs(30))
            .await;
        id
    }
}

fn query(u: &str) -> HashMap<String, String> {
    gatewaytest::query_of(&url::Url::parse(u).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn microsoft_oauth_upstream() {
    let f = new_microsoft_fixture().await;
    let gw = &f.gw;

    // App settings: the secret expires in 10 days, so the admin is reminded; the
    // admin consent link carries the app and the callback.
    let apps = gw
        .owner()
        .await
        .must("GET", "/api/admin/oauth-apps", Value::Null)
        .await;
    for app in apps.as_array().unwrap() {
        if app["provider"] != "microsoft" {
            continue;
        }
        assert!(
            app["configured"] == true
                && app["secretState"] == "expiring"
                && app["redirectUri"] == format!("{}/oauth/microsoft/callback", gw.url),
            "app {app}"
        );
        let consent = url::Url::parse(app["adminConsentUrl"].as_str().unwrap_or_default());
        let ok = consent.as_ref().is_ok_and(|u| {
            let q = gatewaytest::query_of(u);
            u.path() == "/organizations/v2.0/adminconsent"
                && q.get("client_id").map(String::as_str) == Some("app-id")
                && q.get("redirect_uri").map(String::as_str) == app["redirectUri"].as_str()
        });
        assert!(ok, "admin consent link {}", app["adminConsentUrl"]);
    }

    let mail_a = gmailtest::Server::new(new_mail("adele@contoso.test", &f.idp)).await;
    let mail_b = gmailtest::Server::new(new_mail("me@outlook.test", &f.idp)).await;
    mail_a
        .add(
            gmailtest::INBOX,
            b"From: a@b.test\r\nTo: adele@contoso.test\r\nSubject: hi\r\n\r\nbody\r\n",
            &[],
        )
        .unwrap();
    let (cred_a, cred_b) = (gw.new_user().await, gw.new_user().await);

    // The authorization request asks for the Exchange scopes with PKCE and lets
    // the user pick the account.
    f.point(&mail_a);
    let start = gw
        .user_admin(&cred_a)
        .await
        .must(
            "POST",
            "/api/admin/upstreams/oauth/microsoft/start",
            json!({}),
        )
        .await;
    let aq = query(start["url"].as_str().unwrap());
    let get = |k: &str| aq.get(k).map_or("", String::as_str);
    assert!(
        get("scope").contains("https://outlook.office.com/IMAP.AccessAsUser.All")
            && get("scope").contains("offline_access")
            && get("code_challenge_method") == "S256"
            && get("prompt") == "select_account",
        "authorization request {aq:?}"
    );

    let id_a = f.add(&cred_a, &mail_a).await;
    let id_b = f.add(&cred_b, &mail_b).await;
    let row = gw
        .user_admin(&cred_a)
        .await
        .must("GET", &format!("/api/admin/upstreams/{id_a}"), Value::Null)
        .await;
    // Exchange keeps its own Sent copy: preset, no test send needed.
    assert!(
        row["kind"] == "microsoft"
            && row["email"] == "adele@contoso.test"
            && row["imap"]["username"] == "adele@contoso.test"
            && row["sentCopy"] == "server",
        "upstream {row}"
    );

    // The user withdraws the grant: only that mailbox stops, at authRequired.
    f.idp.revoke_user(mail_a.account());
    mail_a.drop_connections();
    gw.wait_upstream(&cred_a, &id_a, "authRequired", Duration::from_secs(60))
        .await;
    mail_b.drop_connections();
    tokio::time::sleep(Duration::from_secs(2)).await;
    gw.wait_upstream(&cred_b, &id_b, "ok", Duration::from_secs(30))
        .await;

    // Re-authorisation with another account is refused and changes nothing.
    let a = gw.user_admin(&cred_a).await;
    let reauth = a
        .must(
            "POST",
            &format!("/api/admin/upstreams/{id_a}/reauth"),
            Value::Null,
        )
        .await;
    let reauth_url = reauth["url"].as_str().unwrap().to_owned();
    assert!(
        query(&reauth_url).get("login_hint").map(String::as_str) == Some("adele@contoso.test"),
        "reauth URL {reauth_url}"
    );
    f.idp.set_authorize_user("someone@contoso.test");
    let q = f.authorize(&a, &reauth_url).await;
    assert!(
        q.get("oauthError").map(String::as_str) == Some("oauth_account_mismatch"),
        "wrong account: {q:?}"
    );

    // The right account brings the mailbox back under the same accountId.
    let reauth = a
        .must(
            "POST",
            &format!("/api/admin/upstreams/{id_a}/reauth"),
            Value::Null,
        )
        .await;
    f.idp.set_authorize_user(mail_a.account());
    let q = f.authorize(&a, reauth["url"].as_str().unwrap()).await;
    assert!(q.get("reauthorized") == Some(&id_a), "reauth: {q:?}");
    gw.wait_upstream(&cred_a, &id_a, "ok", Duration::from_secs(60))
        .await;
    f.close().await;
}

// An expired client secret (AADSTS7000222) stops the mailboxes at authRequired;
// a new secret in the app settings restarts them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn microsoft_client_secret_expired() {
    let f = new_microsoft_fixture().await;
    let mail = gmailtest::Server::new(new_mail("adele@contoso.test", &f.idp)).await;
    let cred = f.gw.new_user().await;
    let id = f.add(&cred, &mail).await;

    f.idp.set_client("app-id", "rotated");
    mail.drop_connections();
    f.gw.wait_upstream(&cred, &id, "authRequired", Duration::from_secs(60))
        .await;

    f.gw.owner()
        .await
        .must(
            "PUT",
            "/api/admin/oauth-apps/microsoft",
            json!({"clientId": "app-id", "clientSecret": "rotated"}),
        )
        .await;
    f.gw.wait_upstream(&cred, &id, "ok", Duration::from_secs(60))
        .await;
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn microsoft_admin_consent_callback() {
    let gw = gatewaytest::start().await;
    let c = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let get = |q: String| {
        let (c, base) = (&c, gw.url.clone());
        async move {
            let res = c
                .get(format!("{base}/oauth/microsoft/callback?{q}"))
                .send()
                .await
                .unwrap();
            let (path, lq) = location_query(&base, &res);
            assert!(
                res.status() == 302 && path == "/admin/mailboxes/",
                "{q}: {} {:?}",
                res.status(),
                res.headers().get("location")
            );
            lq
        }
    };
    let q = get(format!(
        "admin_consent=True&tenant=t1&state={ADMIN_CONSENT_STATE}"
    ))
    .await;
    assert!(
        q.get("adminConsent").map(String::as_str) == Some("granted"),
        "granted: {q:?}"
    );
    let q = get(format!(
        "error=access_denied&error_description=AADSTS65004&state={ADMIN_CONSENT_STATE}"
    ))
    .await;
    assert!(
        q.get("oauthError").map(String::as_str) == Some("oauth_denied")
            && q.get("code").map(String::as_str) == Some("40330"),
        "declined: {q:?}"
    );
    // Without the admin consent state it is an ordinary callback: no session.
    let q = get("admin_consent=True&state=other".into()).await;
    assert!(
        q.get("oauthError").map(String::as_str) == Some("invalid_oauth_state"),
        "foreign state: {q:?}"
    );
    gw.close().await;
}

/// The email addresses of the account's identities.
async fn microsoft_identities(gw: &Gateway, cred: &Credentials, acct: &str) -> Vec<String> {
    let r = gw
        .client(cred)
        .await
        .request(
            &[
                "urn:ietf:params:jmap:core",
                "urn:ietf:params:jmap:submission",
            ],
            vec![("Identity/get", json!({"accountId": acct}), "0")],
        )
        .await;
    assert!(r.len() == 1, "Identity/get: {r:?}");
    let list = r[0].args["list"]
        .as_array()
        .unwrap_or_else(|| panic!("Identity/get: {r:?}"));
    list.iter()
        .map(|i| i["email"].as_str().unwrap_or_default().to_owned())
        .collect()
}

// A personal Microsoft account registered with a Gmail address: it signs in as
// that address, but its mailbox (and so its From) is outlook_<hex>@outlook.com,
// which only its mail shows. Until it is found the name says "(Outlook)", so it
// is not confused with the Gmail mailbox of the same address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn microsoft_external_address_account() {
    let f = new_microsoft_fixture().await;
    f.idp.set_tenant_id(PERSONAL_TENANT);
    let (login, own) = ("wood@gmail.test", "outlook_0123456789abcdef@outlook.com");
    let mail = gmailtest::Server::new(new_mail(login, &f.idp)).await;
    mail.add(
        gmailtest::INBOX,
        format!(
            "From: Outlook Team <no-reply@microsoft.test>\r\nTo: {own}\r\nSubject: Welcome\r\n\r\nhi\r\n"
        )
        .as_bytes(),
        &[],
    )
    .unwrap();
    let cred = f.gw.new_user().await;
    // The user's Gmail mailbox, named by its address.
    let user_id: i64 = sqlx::query_scalar("SELECT id FROM users WHERE email = ?")
        .bind(&cred.email)
        .fetch_one(&f.gw.db)
        .await
        .unwrap();
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).unwrap();
    sqlx::query(
        "INSERT INTO upstreams (public_id, user_id, kind, name, email, paused, created_at, updated_at) \
         VALUES (?, ?, 'gmail', ?, ?, ?, ?, ?)",
    )
    .bind(format!("gmailtwin{}", hex::encode(b)))
    .bind(user_id)
    .bind(login)
    .bind(login)
    .bind(true)
    .bind(GoTime::now())
    .bind(GoTime::now())
    .execute(&f.gw.db)
    .await
    .unwrap();

    let id = f.add(&cred, &mail).await;
    let a = f.gw.user_admin(&cred).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut row;
    loop {
        row = a
            .must("GET", &format!("/api/admin/upstreams/{id}"), Value::Null)
            .await;
        if row["addressPending"] != true || Instant::now() > deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        row["addressPending"] != true
            && row["email"] == own
            && row["name"] == own
            && row["imap"]["username"] == login,
        "after the first sync: {row}"
    );
    let ids = microsoft_identities(&f.gw, &cred, &id).await;
    assert!(ids == [own], "identities {ids:?}");

    // Re-authorisation matches the sign-in name, not the (now different) address.
    let reauth = a
        .must(
            "POST",
            &format!("/api/admin/upstreams/{id}/reauth"),
            Value::Null,
        )
        .await;
    let q = f.authorize(&a, reauth["url"].as_str().unwrap()).await;
    assert!(q.get("reauthorized") == Some(&id), "reauth: {q:?}");
    // So does adding the same account again.
    let start = a
        .must(
            "POST",
            "/api/admin/upstreams/oauth/microsoft/start",
            json!({}),
        )
        .await;
    let q = f.authorize(&a, start["url"].as_str().unwrap()).await;
    assert!(
        q.get("reauthorized") == Some(&id),
        "same account again: {q:?}"
    );
    f.close().await;
}

// Without mail that shows its address, the mailbox stays pending under a
// labelled name until the admin sets the address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn microsoft_external_address_pending() {
    let f = new_microsoft_fixture().await;
    f.idp.set_tenant_id(PERSONAL_TENANT);
    let mail = gmailtest::Server::new(new_mail("wood@gmail.test", &f.idp)).await;
    let cred = f.gw.new_user().await;
    let id = f.add(&cred, &mail).await;
    let a = f.gw.user_admin(&cred).await;
    tokio::time::sleep(Duration::from_secs(1)).await; // the scan runs after the first sync
    let row = a
        .must("GET", &format!("/api/admin/upstreams/{id}"), Value::Null)
        .await;
    assert!(
        row["addressPending"] == true
            && row["email"] == "wood@gmail.test"
            && row["name"] == "wood@gmail.test (Outlook)",
        "pending: {row}"
    );
    let row = a
        .must(
            "PATCH",
            &format!("/api/admin/upstreams/{id}"),
            json!({"email": "outlook_fedcba9876543210@outlook.com", "name": "Outlook"}),
        )
        .await;
    assert!(
        row["addressPending"] != true
            && row["email"] == "outlook_fedcba9876543210@outlook.com"
            && row["name"] == "Outlook"
            && row["imap"]["username"] == "wood@gmail.test",
        "after PATCH: {row}"
    );
    let ids = microsoft_identities(&f.gw, &cred, &id).await;
    assert!(
        ids == ["outlook_fedcba9876543210@outlook.com"],
        "identities {ids:?}"
    );
    f.close().await;
}

// Two Microsoft mailboxes of one user, added one after the other in the same
// browser session: each signs in to IMAP with its own grant. The fake IMAP
// servers accept a token only for their own account, so a token used for the
// wrong mailbox fails the sign-in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn microsoft_two_mailboxes_own_tokens() {
    let f = new_microsoft_fixture().await;
    f.idp.set_tenant_id("9188040d-6c67-4c5b-b112-36a304b66dad"); // personal accounts
    let mail_a = gmailtest::Server::new(new_mail("first@outlook.test", &f.idp)).await;
    let mail_b = gmailtest::Server::new(new_mail("second@outlook.test", &f.idp)).await;
    let cred = f.gw.new_user().await;
    let id_a = f.add(&cred, &mail_a).await;
    let id_b = f.add(&cred, &mail_b).await;
    assert!(id_a != id_b, "second account renewed the first one");

    // Every reconnect refreshes (expires_in is below the refresh margin) and
    // signs in again; both stay ok, many times over.
    for _ in 0..3 {
        mail_a.drop_connections();
        mail_b.drop_connections();
        tokio::time::sleep(Duration::from_millis(300)).await;
        f.gw.wait_upstream(&cred, &id_a, "ok", Duration::from_secs(30))
            .await;
        f.gw.wait_upstream(&cred, &id_b, "ok", Duration::from_secs(30))
            .await;
    }
    for id in [&id_a, &id_b] {
        let row =
            f.gw.user_admin(&cred)
                .await
                .must("GET", &format!("/api/admin/upstreams/{id}"), Value::Null)
                .await;
        assert!(
            row["smtp"]["host"] == "127.0.0.1",
            "{}: test SMTP server replaced by {}",
            row["email"],
            row["smtp"]["host"]
        );
    }
    f.close().await;
}
