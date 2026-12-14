//! A data directory written by the Go gateway keeps working: the owner signs in, the
//! stored session cookie and app password still authenticate, and the OAuth client secret,
//! upstream token and push subscription open with the same master key.
//!
//! `testdata/go_accounts.sqlite` was written by the former Go implementation (setup link, a
//! session, an app password used once, a Google app, a Gmail upstream with a token,
//! a push subscription) with master key 32 × 0x07.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use czlmail_gateway::database;
use czlmail_gateway::model::{AdminSession, Upstream, User};
use czlmail_gateway::pkg::jmapserver::{Authenticator, PushStore as _};
use czlmail_gateway::pkg::oauthtest;
use czlmail_gateway::service::accounts::{Accounts, Clock};
use czlmail_gateway::service::basic_auth::{BasicAuthenticator, ClientIpFn};
use czlmail_gateway::service::errors::Error;
use czlmail_gateway::service::invalidation::Invalidations;
use czlmail_gateway::service::masterkey::load_keyring;
use czlmail_gateway::service::oauth;
use czlmail_gateway::service::oauth_flow::{OAuth, UpstreamRunner, UpstreamWriter};
use czlmail_gateway::service::push_store::PushStore;
use czlmail_gateway::service::ratelimit::RateLimiter;
use czlmail_gateway::service::settings::Settings;
use czlmail_gateway::service::upstreams::ProxyInput;
use futures_util::future::BoxFuture;

const MASTER_KEY: [u8; 32] = [7; 32];
const SESSION: &str = "2nJE1F6vF8pLB6yh79k7JBobjiN5xWTVKCc7FlhJlMM";
const APP_PASSWORD: &str = "czl_walyvd3n_26dca6vtvc3e6zy47tc6h5auhfukcdd7";
const APP_PASSWORD_ID: &str = "01a275a8-7ecb-72eb-ade3-dc26d11e2ea9";
const OWNER: &str = "01a275a8-7df5-7f22-9273-03f0fd00c7af";
const ACCOUNT: &str = "agmailfixture0000000";

async fn open_fixture(dir: &Path) -> sqlx::SqlitePool {
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/testdata/go_accounts.sqlite"),
        dir.join(database::MAIN_FILE),
    )
    .unwrap();
    database::open(dir).await.unwrap()
}

fn fixed(t: DateTime<Utc>) -> Clock {
    Arc::new(move || t)
}

fn basic_req(user: &str, pass: &str) -> http::request::Parts {
    use base64::Engine;
    let creds = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    http::Request::get("/jmap/session")
        .header(http::header::AUTHORIZATION, format!("Basic {creds}"))
        .body(())
        .unwrap()
        .into_parts()
        .0
}

#[tokio::test]
async fn go_accounts_sessions_and_app_passwords() {
    let dir = tempfile::tempdir().unwrap();
    let db = open_fixture(dir.path()).await;
    let ring = Arc::new(load_keyring(&db, &MASTER_KEY).await.unwrap());
    let session: AdminSession = sqlx::query_as("SELECT * FROM admin_sessions LIMIT 1")
        .fetch_one(&db)
        .await
        .unwrap();
    let now = session.last_seen_at.0 + TimeDelta::hours(1);
    let sets = Arc::new(Settings::load(db.clone(), Some(ring)).await.unwrap());
    let lim = Arc::new(RateLimiter::new());
    let inval = Invalidations::new();
    let acc = Accounts::with_clock(
        db.clone(),
        sets,
        lim.clone(),
        Arc::new(Invalidations::new()),
        fixed(now),
    );

    let p = acc.resolve_session(SESSION).await.unwrap();
    assert_eq!(p.user.public_id, OWNER);
    assert_eq!(p.session_id, session.id);
    let (u, _) = acc
        .login(
            "owner@example.com",
            "correct horse battery",
            "203.0.113.5",
            "test",
        )
        .await
        .unwrap();
    assert_eq!(u.public_id, OWNER);
    assert!(matches!(
        acc.login("owner@example.com", "wrong", "203.0.113.5", "test")
            .await,
        Err(Error::InvalidCredentials)
    ));

    let list = acc.list_app_passwords(&p).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].public_id, APP_PASSWORD_ID);
    assert!(list[0].last_used_at.is_some());

    let ip: ClientIpFn = Arc::new(|_| "198.51.100.8".to_owned());
    let basic = BasicAuthenticator::with_clock(db.clone(), lim, &inval, ip, fixed(now));
    let who = basic
        .authenticate(&basic_req("owner@example.com", APP_PASSWORD))
        .await
        .unwrap();
    assert_eq!(who.user_id, OWNER);
    assert_eq!(who.credential_id, APP_PASSWORD_ID);
    let ip: Option<String> = sqlx::query_scalar("SELECT last_used_ip FROM app_passwords")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(ip.as_deref(), Some("198.51.100.8"));

    // The sign-in time Rust wrote reads back.
    let users: Vec<User> = sqlx::query_as("SELECT * FROM users")
        .fetch_all(&db)
        .await
        .unwrap();
    assert_eq!(users.len(), 1);
    assert!(users[0].last_login_at.is_some());
}

#[tokio::test]
async fn go_push_subscription_opens() {
    let dir = tempfile::tempdir().unwrap();
    let db = open_fixture(dir.path()).await;
    let ring = Arc::new(load_keyring(&db, &MASTER_KEY).await.unwrap());
    let store = PushStore::new(db, ring);
    let list = store.list_push(OWNER).await.unwrap();
    assert_eq!(list.len(), 1);
    let sub = &list[0];
    assert_eq!(sub.url, "https://push.example.com/p/secret-id");
    assert_eq!(sub.auth.as_deref(), Some(&b"0123456789abcdef"[..]));
    assert_eq!(sub.p256dh.as_ref().map(Vec::len), Some(65));
    assert_eq!(sub.credential_id, APP_PASSWORD_ID);
    assert_eq!(sub.types.as_deref(), Some(&["Email".to_owned()][..]));
    let cfg = &sub.email_push.as_ref().unwrap()[ACCOUNT];
    assert_eq!(cfg.filter.as_ref().unwrap().get(), r#"{"inMailbox":"m1"}"#);
    assert_eq!(cfg.urgency, "high");
}

struct NoUps;

impl UpstreamWriter for NoUps {
    fn find<'a>(&'a self, _: &'a User, _: &'a str) -> BoxFuture<'a, Result<Upstream, Error>> {
        Box::pin(async { Err(Error::UpstreamNotFound) })
    }
    fn owner<'a>(&'a self, actor: &'a User, _: &'a str) -> BoxFuture<'a, Result<User, Error>> {
        Box::pin(async move { Ok(actor.clone()) })
    }
    fn apply_proxy(&self, _: &mut Upstream, _: &ProxyInput) -> Result<(), Error> {
        Ok(())
    }
    fn check_hosts<'a>(&'a self, _: &'a Upstream) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async { Ok(()) })
    }
    fn default_name<'a>(
        &'a self,
        _: i64,
        _: &'a str,
        _: &'a str,
        _: bool,
    ) -> BoxFuture<'a, Result<String, Error>> {
        Box::pin(async { Ok(String::new()) })
    }
    fn insert<'a>(&'a self, _: &'a User, _: &'a mut Upstream) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async { Ok(()) })
    }
}

struct DirectMgr;

impl UpstreamRunner for DirectMgr {
    fn http_client(&self, _: &Upstream, _: Duration) -> Result<reqwest::Client, Error> {
        Ok(oauthtest::http_client())
    }
    fn start<'a>(&'a self, _: &'a Upstream) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
    fn restart<'a>(&'a self, _: &'a Upstream) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
    fn restart_in_background(&self, _: Upstream) {}
}

#[tokio::test]
async fn go_oauth_app_and_token_open() {
    oauthtest::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let db = open_fixture(dir.path()).await;
    let ring = Arc::new(load_keyring(&db, &MASTER_KEY).await.unwrap());
    let server = oauthtest::Server::start().await;
    // The stand-in accepts only the client secret sealed in the fixture.
    server.set_client("cid.apps.example.com", "google-client-secret");
    let token_at = DateTime::parse_from_rfc3339("2026-12-15T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let o = OAuth::new(
        db.clone(),
        ring,
        Arc::new(NoUps),
        Arc::new(DirectMgr),
        "https://gw.example.com",
    )
    .with_clock(fixed(token_at));
    let mut p = oauth::all().remove("google").unwrap();
    p.token_url = server.token_url();
    o.set_provider(p);

    let admin: User = sqlx::query_as("SELECT * FROM users LIMIT 1")
        .fetch_one(&db)
        .await
        .unwrap();
    let apps = o.list_apps(&admin).await.unwrap();
    let google = apps.iter().find(|a| a.provider == "google").unwrap();
    assert!(google.configured && google.client_id == "cid.apps.example.com");
    assert_eq!(google.secret_state, oauth::SecretState::Ok);

    let hc = oauthtest::http_client();
    // The fixture's token is still fresh at its issue time.
    assert_eq!(o.access_token(ACCOUNT, &hc).await.unwrap(), "at-1");
    assert_eq!(
        o.token_owner(ACCOUNT).await,
        "oid= tid= email=user@example.com preferred_username="
    );

    // Expired: refreshed with the fixture's refresh token and client secret.
    let o2 = OAuth::new(
        db.clone(),
        Arc::new(load_keyring(&db, &MASTER_KEY).await.unwrap()),
        Arc::new(NoUps),
        Arc::new(DirectMgr),
        "https://gw.example.com",
    )
    .with_clock(fixed(token_at + TimeDelta::hours(2)));
    let mut p = oauth::all().remove("google").unwrap();
    p.token_url = server.token_url();
    o2.set_provider(p);
    let err = o2.access_token(ACCOUNT, &hc).await.unwrap_err();
    // rt-1 is unknown to the stand-in: invalid_grant, so the secret was accepted.
    assert!(err.to_string().contains("invalid_grant"), "{err}");
    let form = server.requests().pop().unwrap();
    assert_eq!(form.get("refresh_token"), "rt-1");
    assert_eq!(form.get("client_secret"), "google-client-secret");
}
