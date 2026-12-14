use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use futures_util::future::BoxFuture;
use sqlx::SqlitePool;

use super::accounts_session::AdminPrincipal;
use super::auth_test::FakeClock;
use super::errors::Error;
use super::masterkey::load_keyring;
use super::oauth::{self, Provider, Token};
use super::oauth_apps::OAuthAppInput;
use super::oauth_flow::{
    OAuth, OAuthStart, UpstreamRunner, UpstreamWriter, admin_consent_answer, scopes_granted,
};
use super::oauth_tokens::TokenErrorKind;
use super::publicid::new_public_id;
use super::upstreams::ProxyInput;
use crate::database;
use crate::model::{GoTime, ROLE_OWNER, ROLE_USER, Upstream, User};
use crate::pkg::oauthtest;

#[test]
fn test_scopes_granted() {
    let ms: Vec<String> = [
        "offline_access",
        "openid",
        "email",
        "https://outlook.office.com/IMAP.AccessAsUser.All",
        "https://outlook.office.com/SMTP.Send",
    ]
    .map(String::from)
    .to_vec();
    let google = vec!["https://mail.google.com/".to_owned()];
    let cases: [(&str, &[String], bool); 8] = [
        ("", &ms, true),
        (
            "https://outlook.office.com/IMAP.AccessAsUser.All https://outlook.office.com/SMTP.Send",
            &ms,
            true,
        ),
        (
            "https://outlook.office.com/imap.accessasuser.all https://outlook.office.com/smtp.send openid",
            &ms,
            true,
        ),
        ("IMAP.AccessAsUser.All SMTP.Send", &ms, true),
        (
            "https://outlook.office.com/IMAP.AccessAsUser.All",
            &ms,
            false,
        ),
        (
            "https://graph.microsoft.com/SMTP.Send https://outlook.office.com/IMAP.AccessAsUser.All",
            &ms,
            false,
        ),
        ("https://mail.google.com/", &google, true),
        (
            "https://www.googleapis.com/auth/userinfo.email",
            &google,
            false,
        ),
    ];
    for (granted, wanted, ok) in cases {
        assert_eq!(scopes_granted(granted, wanted), ok, "granted {granted:?}");
    }
}

#[test]
fn admin_consent_answers() {
    let q = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    };
    assert!(admin_consent_answer(&q(&[("state", "abc"), ("code", "x")])).is_none());
    assert!(matches!(
        admin_consent_answer(&q(&[
            ("state", oauth::ADMIN_CONSENT_STATE),
            ("admin_consent", "True")
        ])),
        Some(Ok(()))
    ));
    match admin_consent_answer(&q(&[("state", oauth::ADMIN_CONSENT_STATE)])) {
        Some(Err(Error::OAuthDenied(e))) => assert_eq!(e, "admin consent: no admin_consent"),
        other => panic!("{other:?}"),
    }
}

/// Stores upstreams in the database, as `service::upstreams` does.
struct FakeUps {
    db: SqlitePool,
}

impl UpstreamWriter for FakeUps {
    fn find<'a>(
        &'a self,
        actor: &'a User,
        public_id: &'a str,
    ) -> BoxFuture<'a, Result<Upstream, Error>> {
        Box::pin(async move {
            let row: Option<Upstream> =
                sqlx::query_as("SELECT * FROM upstreams WHERE public_id = ? AND user_id = ?")
                    .bind(public_id)
                    .bind(actor.id)
                    .fetch_optional(&self.db)
                    .await?;
            row.ok_or(Error::UpstreamNotFound)
        })
    }

    fn owner<'a>(&'a self, actor: &'a User, owner: &'a str) -> BoxFuture<'a, Result<User, Error>> {
        Box::pin(async move {
            if owner.is_empty() || owner == actor.public_id {
                Ok(actor.clone())
            } else {
                Err(Error::Forbidden)
            }
        })
    }

    fn apply_proxy(&self, row: &mut Upstream, proxy: &ProxyInput) -> Result<(), Error> {
        row.proxy_mode.clone_from(&proxy.mode);
        Ok(())
    }

    fn check_hosts<'a>(&'a self, _row: &'a Upstream) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async { Ok(()) })
    }

    fn default_name<'a>(
        &'a self,
        _owner_id: i64,
        label: &'a str,
        address: &'a str,
        _confirmed: bool,
    ) -> BoxFuture<'a, Result<String, Error>> {
        Box::pin(async move { Ok(format!("{address} ({label})")) })
    }

    fn insert<'a>(
        &'a self,
        _owner: &'a User,
        row: &'a mut Upstream,
    ) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async move {
            row.id = sqlx::query_scalar(
                "INSERT INTO upstreams (public_id, user_id, kind, name, email, imap_host, imap_port, imap_tls, imap_username, \
                 oauth_token_sealed, proxy_mode, status, sent_copy, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
            )
            .bind(&row.public_id)
            .bind(row.user_id)
            .bind(&row.kind)
            .bind(&row.name)
            .bind(&row.email)
            .bind(&row.imap_host)
            .bind(row.imap_port)
            .bind(&row.imap_tls)
            .bind(&row.imap_username)
            .bind(&row.oauth_token_sealed)
            .bind(&row.proxy_mode)
            .bind(&row.status)
            .bind(&row.sent_copy)
            .bind(GoTime::now())
            .bind(GoTime::now())
            .fetch_one(&self.db)
            .await?;
            Ok(())
        })
    }
}

#[derive(Default)]
struct FakeMgr {
    calls: Mutex<Vec<String>>,
}

impl UpstreamRunner for FakeMgr {
    fn http_client(&self, _row: &Upstream, _timeout: Duration) -> Result<reqwest::Client, Error> {
        Ok(oauthtest::http_client())
    }
    fn start<'a>(&'a self, row: &'a Upstream) -> BoxFuture<'a, ()> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("start {}", row.public_id));
        Box::pin(async {})
    }
    fn restart<'a>(&'a self, row: &'a Upstream) -> BoxFuture<'a, ()> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("restart {}", row.public_id));
        Box::pin(async {})
    }
    fn restart_in_background(&self, row: Upstream) {
        self.calls
            .lock()
            .unwrap()
            .push(format!("background {}", row.public_id));
    }
}

/// Stands in for the Gmail profile request: the address the stand-in signed in last.
/// Only one test runs flows to the end.
fn fixed_email<'a>(
    _: &'a reqwest::Client,
    _: &'a Provider,
    _: &'a Token,
) -> BoxFuture<'a, Result<String, oauth::Error>> {
    let who = SIGNED_IN.lock().unwrap().clone();
    Box::pin(async move { Ok(who) })
}

static SIGNED_IN: Mutex<String> = Mutex::new(String::new());

struct Flow {
    _dir: tempfile::TempDir,
    db: SqlitePool,
    server: oauthtest::Server,
    oauth: OAuth,
    mgr: Arc<FakeMgr>,
    clock: Arc<FakeClock>,
    owner: AdminPrincipal,
    user: AdminPrincipal,
}

async fn insert_user(db: &SqlitePool, email: &str, role: &str) -> User {
    let public_id = new_public_id();
    sqlx::query(
        "INSERT INTO users (public_id, email, name, password_hash, role, disabled, created_at, updated_at) \
         VALUES (?, ?, 'N', 'x', ?, false, ?, ?)",
    )
    .bind(&public_id)
    .bind(email)
    .bind(role)
    .bind(GoTime::now())
    .bind(GoTime::now())
    .execute(db)
    .await
    .unwrap();
    sqlx::query_as("SELECT * FROM users WHERE public_id = ?")
        .bind(public_id)
        .fetch_one(db)
        .await
        .unwrap()
}

async fn flow() -> Flow {
    let dir = tempfile::tempdir().unwrap();
    let db = database::open(dir.path()).await.unwrap();
    let ring = Arc::new(load_keyring(&db, &[3; 32]).await.unwrap());
    let server = oauthtest::Server::start().await;
    server.set_client("cid", "csecret");
    let mgr = Arc::new(FakeMgr::default());
    let mut o = OAuth::new(
        db.clone(),
        ring,
        Arc::new(FakeUps { db: db.clone() }),
        mgr.clone(),
        "https://gw.example.com/",
    );
    let clock = FakeClock::new(Utc::now());
    o.now = clock.clock();
    let mut p = oauth::all().remove("google").unwrap();
    p.auth_url = server.auth_url();
    p.token_url = server.token_url();
    p.revoke_url = server.revoke_url();
    p.email = fixed_email;
    o.set_provider(p);
    let owner = AdminPrincipal {
        user: insert_user(&db, "owner@example.com", ROLE_OWNER).await,
        session_id: 1,
    };
    let user = AdminPrincipal {
        user: insert_user(&db, "user@example.com", ROLE_USER).await,
        session_id: 2,
    };
    Flow {
        _dir: dir,
        db,
        server,
        oauth: o,
        mgr,
        clock,
        owner,
        user,
    }
}

impl Flow {
    async fn configure(&self) {
        self.oauth
            .put_app(
                &self.owner.user,
                "google",
                &OAuthAppInput {
                    client_id: "cid".into(),
                    client_secret: Some("csecret".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    }

    /// Follows the authorisation URL to the callback query the stand-in redirects to.
    async fn authorize(&self, url: &str, who: &str) -> Vec<(String, String)> {
        who.clone_into(&mut SIGNED_IN.lock().unwrap());
        self.server.set_authorize_user(who);
        let hc = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let res = hc.get(url).send().await.unwrap();
        assert_eq!(res.status(), 302);
        let loc = url::Url::parse(res.headers()["location"].to_str().unwrap()).unwrap();
        assert_eq!(loc.path(), "/oauth/google/callback");
        loc.query_pairs().into_owned().collect()
    }
}

#[tokio::test]
async fn app_settings() {
    oauthtest::install_crypto_provider();
    let f = flow().await;
    let missing = OAuthAppInput {
        client_id: "cid".into(),
        ..Default::default()
    };
    assert!(matches!(
        f.oauth.put_app(&f.owner.user, "google", &missing).await,
        Err(Error::MissingClientSecret)
    ));
    let bad_id = OAuthAppInput {
        client_id: "c id".into(),
        client_secret: Some("s".into()),
        ..Default::default()
    };
    assert!(matches!(
        f.oauth.put_app(&f.owner.user, "google", &bad_id).await,
        Err(Error::InvalidClientId)
    ));
    assert!(matches!(
        f.oauth.put_app(&f.user.user, "google", &bad_id).await,
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        f.oauth.put_app(&f.owner.user, "nope", &bad_id).await,
        Err(Error::OAuthProviderNotFound)
    ));
    assert!(matches!(
        f.oauth
            .start(&f.owner, "google", OAuthStart::default())
            .await,
        Err(Error::OAuthAppNotConfigured)
    ));

    f.configure().await;
    // An empty secret keeps the stored one.
    let v = f
        .oauth
        .put_app(
            &f.owner.user,
            "google",
            &OAuthAppInput {
                client_id: " cid ".into(),
                client_secret: Some(String::new()),
                secret_expires_at: Some(f.clock.now() + chrono::TimeDelta::days(10)),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(v.configured && v.has_secret && v.client_id == "cid");
    assert_eq!(
        v.redirect_uri,
        "https://gw.example.com/oauth/google/callback"
    );
    assert_eq!(v.secret_state, oauth::SecretState::Expiring);
    let sealed: String =
        sqlx::query_scalar("SELECT client_secret_sealed FROM oauth_apps WHERE provider = 'google'")
            .fetch_one(&f.db)
            .await
            .unwrap();
    assert!(!sealed.contains("csecret"));

    let list = f.oauth.list_apps(&f.owner.user).await.unwrap();
    let google = list.iter().find(|a| a.provider == "google").unwrap();
    assert!(google.configured);
    let microsoft = list.iter().find(|a| a.provider == "microsoft").unwrap();
    assert!(!microsoft.configured && microsoft.updated_at.is_none());
    let json = serde_json::to_value(microsoft).unwrap();
    assert_eq!(json["secretState"], "unknown");
    assert!(json["updatedAt"].is_null() && json.get("tenant").is_none());

    f.oauth.delete_app(&f.owner.user, "google").await.unwrap();
    assert!(!f.oauth.list_apps(&f.owner.user).await.unwrap()[0].configured);
}

#[tokio::test]
async fn add_renew_refresh_and_revoke() {
    oauthtest::install_crypto_provider();
    let f = flow().await;
    f.configure().await;

    let url = f
        .oauth
        .start(&f.user, "google", OAuthStart::default())
        .await
        .unwrap();
    let q = f.authorize(&url, "user@example.com").await;

    // The state belongs to the browser session that started the flow, and a wrong
    // session does not burn it.
    assert!(matches!(
        f.oauth.callback(Some(&f.owner), "google", &q).await,
        Err(Error::OAuthState)
    ));
    assert!(matches!(
        f.oauth.callback(None, "google", &q).await,
        Err(Error::OAuthState)
    ));
    let res = f.oauth.callback(Some(&f.user), "google", &q).await.unwrap();
    assert!(res.created);
    // Used once.
    assert!(matches!(
        f.oauth.callback(Some(&f.user), "google", &q).await,
        Err(Error::OAuthState)
    ));
    let row: Upstream = sqlx::query_as("SELECT * FROM upstreams WHERE public_id = ?")
        .bind(&res.account_id)
        .fetch_one(&f.db)
        .await
        .unwrap();
    assert_eq!(row.kind, "gmail");
    assert_eq!(row.email, "user@example.com");
    assert_eq!(row.name, "user@example.com (Gmail)");
    assert_eq!(row.imap_host.as_deref(), Some("imap.gmail.com"));
    assert_eq!(row.imap_username.as_deref(), Some("user@example.com"));
    assert!(!row.oauth_token_sealed.as_deref().unwrap().contains("rt-"));

    // The same account again renews the token and keeps the accountId.
    let url = f
        .oauth
        .start(&f.user, "google", OAuthStart::default())
        .await
        .unwrap();
    let q = f.authorize(&url, "user@example.com").await;
    let again = f.oauth.callback(Some(&f.user), "google", &q).await.unwrap();
    assert_eq!(again.account_id, res.account_id);
    assert!(!again.created);
    assert_eq!(
        *f.mgr.calls.lock().unwrap(),
        [
            format!("start {}", res.account_id),
            format!("restart {}", res.account_id)
        ]
    );

    // Re-authorising with another account is refused.
    let url = f
        .oauth
        .start(
            &f.user,
            "google",
            OAuthStart {
                reauth: res.account_id.clone(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(url.contains("login_hint=user%40example.com"), "{url}");
    let q = f.authorize(&url, "other@example.com").await;
    assert!(matches!(
        f.oauth.callback(Some(&f.user), "google", &q).await,
        Err(Error::OAuthAccountMismatch)
    ));

    // A fresh token is served from the cache; a stale one is refreshed.
    let hc = oauthtest::http_client();
    let first = f.oauth.access_token(&res.account_id, &hc).await.unwrap();
    assert_eq!(
        f.server.validate(&first).as_deref(),
        Some("user@example.com")
    );
    assert_eq!(
        f.oauth.access_token(&res.account_id, &hc).await.unwrap(),
        first
    );
    f.clock.add(Duration::from_secs(2 * 3600));
    let second = f.oauth.access_token(&res.account_id, &hc).await.unwrap();
    assert_ne!(second, first);
    // A rejected token is refreshed on the next call.
    f.oauth.token_rejected(&res.account_id, &second).await;
    let third = f.oauth.access_token(&res.account_id, &hc).await.unwrap();
    assert_ne!(third, second);
    assert_eq!(f.oauth.token_owner(&res.account_id).await, "-");

    // A revoked grant stops the upstream instead of retrying.
    f.server.revoke_user("user@example.com");
    f.clock.add(Duration::from_secs(2 * 3600));
    let err = f
        .oauth
        .access_token(&res.account_id, &hc)
        .await
        .unwrap_err();
    assert_eq!(err.kind, TokenErrorKind::Auth, "{err}");

    // Removing the app makes refreshes an auth error too, and restarts nothing that
    // is not waiting for authorisation.
    f.oauth.delete_app(&f.owner.user, "google").await.unwrap();
    let err = f
        .oauth
        .access_token(&res.account_id, &hc)
        .await
        .unwrap_err();
    assert_eq!(err.kind, TokenErrorKind::Auth, "{err}");
    f.configure().await;

    // Deleting the upstream revokes its grant in the background.
    let row: Upstream = sqlx::query_as("SELECT * FROM upstreams WHERE public_id = ?")
        .bind(&res.account_id)
        .fetch_one(&f.db)
        .await
        .unwrap();
    f.oauth.revoke(&row).await;
    f.oauth.shutdown().await;
    assert_eq!(f.server.revoked().len(), 1);
}

#[tokio::test]
async fn pending_flows_are_limited_per_session() {
    oauthtest::install_crypto_provider();
    let f = flow().await;
    f.configure().await;
    for _ in 0..20 {
        f.oauth
            .start(&f.user, "google", OAuthStart::default())
            .await
            .unwrap();
    }
    match f
        .oauth
        .start(&f.user, "google", OAuthStart::default())
        .await
    {
        Err(Error::RateLimited(rl)) => assert_eq!(rl.retry_after_seconds(), 600),
        other => panic!("{other:?}"),
    }
    // Other sessions are not affected, and expired flows make room.
    f.oauth
        .start(&f.owner, "google", OAuthStart::default())
        .await
        .unwrap();
    f.clock.add(Duration::from_secs(601));
    f.oauth
        .start(&f.user, "google", OAuthStart::default())
        .await
        .unwrap();
}
