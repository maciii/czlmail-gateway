use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, TimeZone, Utc};
use serde_json::{Map, Value};

use super::accounts::{Accounts, Clock, NewUser};
use super::accounts_setup::SETUP_TOKEN_TTL;
use super::accounts_users::UserPatch;
use super::basic_auth::{BasicAuthenticator, ClientIpFn};
use super::errors::Error;
use super::invalidation::{Invalidations, UserInvalidation};
use super::ratelimit::{LIMIT_BASIC_USER, LIMIT_LOGIN_USER, RateLimiter};
use super::settings::{SETTING_ALLOW_PRIVATE_NETWORKS, SETTING_REGISTRATION_OPEN, Settings};
use crate::database;
use crate::model::{ROLE_ADMIN, ROLE_OWNER, ROLE_USER, User};

pub(super) struct FakeClock {
    base: DateTime<Utc>,
    instant: Instant,
    offset: Mutex<Duration>,
}

impl FakeClock {
    pub(super) fn new(base: DateTime<Utc>) -> Arc<Self> {
        Arc::new(Self {
            base,
            instant: Instant::now(),
            offset: Mutex::new(Duration::ZERO),
        })
    }
    pub(super) fn now(&self) -> DateTime<Utc> {
        self.base + *self.offset.lock().unwrap()
    }
    fn instant(&self) -> Instant {
        self.instant + *self.offset.lock().unwrap()
    }
    pub(super) fn add(&self, d: Duration) {
        *self.offset.lock().unwrap() += d;
    }
    pub(super) fn clock(self: &Arc<Self>) -> Clock {
        let c = self.clone();
        Arc::new(move || c.now())
    }
}

pub(super) struct Env {
    pub(super) _dir: tempfile::TempDir,
    pub(super) db: sqlx::SqlitePool,
    pub(super) acc: Accounts,
    pub(super) basic: BasicAuthenticator,
    pub(super) inval: Arc<Invalidations>,
    pub(super) sets: Arc<Settings>,
    pub(super) clock: Arc<FakeClock>,
}

/// An environment on an existing data directory, with the clock at `base`.
pub(super) async fn env_in(dir: tempfile::TempDir, base: DateTime<Utc>) -> Env {
    let db = database::open(dir.path()).await.unwrap();
    let clock = FakeClock::new(base);
    let sets = Arc::new(Settings::load(db.clone(), None).await.unwrap());
    let c = clock.clone();
    let lim = Arc::new(RateLimiter::with_clock(move || c.instant()));
    let inval = Arc::new(Invalidations::new());
    let acc = Accounts::with_clock(
        db.clone(),
        sets.clone(),
        lim.clone(),
        inval.clone(),
        clock.clock(),
    );
    let ip: ClientIpFn = Arc::new(|_| "198.51.100.7".to_owned());
    let basic = BasicAuthenticator::with_clock(db.clone(), lim, &inval, ip, clock.clock());
    Env {
        _dir: dir,
        db,
        acc,
        basic,
        inval,
        sets,
        clock,
    }
}

async fn new_env() -> Env {
    env_in(
        tempfile::tempdir().unwrap(),
        Utc.with_ymd_and_hms(2026, 11, 26, 8, 0, 0).unwrap(),
    )
    .await
}

impl Env {
    async fn owner(&self) -> (User, String) {
        let token = self.acc.issue_setup_token().await.unwrap();
        assert!(!token.is_empty(), "issue setup token");
        self.acc
            .complete_setup(
                &token,
                &new_user("owner@example.com", "Owner", "correct horse battery", ""),
                "203.0.113.1",
                "test",
            )
            .await
            .unwrap()
    }

    fn events(&self) -> Arc<Mutex<Vec<UserInvalidation>>> {
        let events = Arc::new(Mutex::new(Vec::new()));
        let e = events.clone();
        self.inval
            .subscribe(move |ev| e.lock().unwrap().push(ev.clone()));
        events
    }
}

pub(super) fn basic_req(user: &str, pass: &str) -> http::request::Parts {
    let creds = STANDARD.encode(format!("{user}:{pass}"));
    let (parts, ()) = http::Request::get("/jmap/session")
        .header(http::header::AUTHORIZATION, format!("Basic {creds}"))
        .body(())
        .unwrap()
        .into_parts();
    parts
}

fn new_user(email: &str, name: &str, password: &str, role: &str) -> NewUser {
    NewUser {
        email: email.into(),
        name: name.into(),
        password: password.into(),
        role: role.into(),
    }
}

fn disabled(d: bool) -> UserPatch {
    UserPatch {
        disabled: Some(d),
        ..Default::default()
    }
}

#[tokio::test]
async fn setup_token_one_time_and_expiry() {
    let e = new_env().await;
    let mut in_ = new_user("owner@example.com", "Owner", "correct horse battery", "");

    let token = e.acc.issue_setup_token().await.unwrap();
    e.clock.add(SETUP_TOKEN_TTL);
    let err = e.acc.complete_setup(&token, &in_, "ip", "ua").await;
    assert!(
        matches!(err, Err(Error::InvalidSetupToken)),
        "expired token: {err:?}"
    );

    let token = e.acc.issue_setup_token().await.unwrap();
    let err = e.acc.complete_setup("wrong", &in_, "ip", "ua").await;
    assert!(
        matches!(err, Err(Error::InvalidSetupToken)),
        "wrong token: {err:?}"
    );
    let (u, _) = e
        .acc
        .complete_setup(&token, &in_, "ip", "ua")
        .await
        .unwrap();
    assert_eq!(u.role, ROLE_OWNER);
    in_.email = "second@example.com".into();
    let err = e.acc.complete_setup(&token, &in_, "ip", "ua").await;
    assert!(matches!(err, Err(Error::SetupCompleted)), "reuse: {err:?}");
    assert_eq!(
        e.acc.issue_setup_token().await.unwrap(),
        "",
        "setup token issued after the owner exists"
    );
}

#[tokio::test]
async fn login_wrong_password_and_rate_limit() {
    let e = new_env().await;
    e.owner().await;
    for i in 0..LIMIT_LOGIN_USER.burst {
        let err = e
            .acc
            .login("owner@example.com", "wrong password", "203.0.113.1", "")
            .await;
        assert!(
            matches!(err, Err(Error::InvalidCredentials)),
            "attempt {i}: {err:?}"
        );
    }
    let err = e
        .acc
        .login(
            "owner@example.com",
            "correct horse battery",
            "203.0.113.2",
            "",
        )
        .await;
    match err {
        Err(Error::RateLimited(rl)) => assert_eq!(rl.retry_after_seconds(), 60),
        other => panic!("after {} failures: {other:?}", LIMIT_LOGIN_USER.burst),
    }
    e.clock.add(Duration::from_secs(60));
    e.acc
        .login(
            "owner@example.com",
            "correct horse battery",
            "203.0.113.2",
            "",
        )
        .await
        .expect("after waiting");
    // Successes do not use up the limit.
    for _ in 0..LIMIT_LOGIN_USER.burst + 5 {
        e.acc
            .login(
                "owner@example.com",
                "correct horse battery",
                "203.0.113.2",
                "",
            )
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn app_password_shown_once_and_revoked_at_once() {
    let e = new_env().await;
    let (_, session) = e.owner().await;
    let p = e.acc.resolve_session(&session).await.unwrap();
    let events = e.events();

    let (ap, plain) = e.acc.create_app_password(&p, "Laptop").await.unwrap();
    assert!(
        plain.starts_with(&format!("czl_{}_", ap.prefix)) && plain.len() == 4 + 8 + 1 + 32,
        "app password {plain:?}"
    );
    assert!(
        !ap.hash.contains(&plain) && ap.hash.starts_with("$argon2id$"),
        "stored value is not a hash"
    );

    let id = e
        .basic
        .authenticate_user(&basic_req("Owner@Example.com", &plain))
        .await
        .unwrap();
    assert_eq!(id, p.user.public_id);
    let err = e
        .basic
        .authenticate_user(&basic_req("owner@example.com", "correct horse battery"))
        .await;
    assert!(
        matches!(err, Err(Error::Unauthenticated)),
        "admin password accepted for Basic: {err:?}"
    );
    let err = e
        .basic
        .authenticate_user(&basic_req("other@example.com", &plain))
        .await;
    assert!(
        matches!(err, Err(Error::Unauthenticated)),
        "app password accepted for another username: {err:?}"
    );

    let list = e.acc.list_app_passwords(&p).await.unwrap();
    assert!(
        list.len() == 1
            && list[0].last_used_at.is_some()
            && list[0].last_used_ip.as_deref() == Some("198.51.100.7"),
        "list {list:?}"
    );

    e.acc.revoke_app_password(&p, &ap.public_id).await.unwrap();
    // The credential is cached, but revocation clears it.
    let err = e
        .basic
        .authenticate_user(&basic_req("owner@example.com", &plain))
        .await;
    assert!(
        matches!(err, Err(Error::Unauthenticated)),
        "revoked password still works: {err:?}"
    );
    {
        let events = events.lock().unwrap();
        assert!(
            events.len() == 1
                && events[0].app_password_id == ap.public_id
                && events[0].user_public_id == p.user.public_id,
            "events {events:?}"
        );
    }
    let err = e.acc.revoke_app_password(&p, &ap.public_id).await;
    assert!(
        matches!(err, Err(Error::AppPasswordNotFound)),
        "second revoke: {err:?}"
    );
}

#[tokio::test]
async fn basic_cache_expires() {
    let e = new_env().await;
    let (_, session) = e.owner().await;
    let p = e.acc.resolve_session(&session).await.unwrap();
    let (ap, plain) = e.acc.create_app_password(&p, "Phone").await.unwrap();
    e.basic
        .authenticate_user(&basic_req("owner@example.com", &plain))
        .await
        .unwrap();
    // Delete the row behind the authenticator's back: the cache answers until it
    // expires.
    sqlx::query("DELETE FROM app_passwords WHERE id = ?")
        .bind(ap.id)
        .execute(&e.db)
        .await
        .unwrap();
    e.basic
        .authenticate_user(&basic_req("owner@example.com", &plain))
        .await
        .expect("within the cache window");
    e.clock.add(Duration::from_secs(5 * 60));
    let err = e
        .basic
        .authenticate_user(&basic_req("owner@example.com", &plain))
        .await;
    assert!(
        matches!(err, Err(Error::Unauthenticated)),
        "after the cache window: {err:?}"
    );
}

#[tokio::test]
async fn basic_rate_limit_and_repeated_failure() {
    let e = new_env().await;
    let (_, session) = e.owner().await;
    let p = e.acc.resolve_session(&session).await.unwrap();
    let (_, plain) = e.acc.create_app_password(&p, "Phone").await.unwrap();
    e.basic
        .authenticate_user(&basic_req("owner@example.com", &plain))
        .await
        .unwrap();

    // A device stuck on one stale password does not use up the limit.
    let stale = format!("czl_aaaaaaaa_{}", "b".repeat(32));
    for _ in 0..3 * LIMIT_BASIC_USER.burst {
        let err = e
            .basic
            .authenticate_user(&basic_req("owner@example.com", &stale))
            .await;
        assert!(
            matches!(err, Err(Error::Unauthenticated)),
            "stale password: {err:?}"
        );
    }
    // Guessing different passwords does.
    let mut last = Ok(String::new());
    for i in 0..=LIMIT_BASIC_USER.burst {
        let guess = format!("guess-{}", char::from(b'a' + u8::try_from(i).unwrap()));
        last = e
            .basic
            .authenticate_user(&basic_req("owner@example.com", &guess))
            .await;
    }
    assert!(
        matches!(last, Err(Error::RateLimited(_))),
        "after guesses: {last:?}"
    );
    // Authenticated (cached) requests are not limited.
    e.basic
        .authenticate_user(&basic_req("owner@example.com", &plain))
        .await
        .expect("valid cached credential limited");
}

#[tokio::test]
async fn disable_user_ends_sessions_and_basic() {
    let e = new_env().await;
    let (owner, _) = e.owner().await;
    let u = e
        .acc
        .create_user(
            &owner,
            &new_user("user@example.com", "User", "user password 1", ROLE_USER),
        )
        .await
        .unwrap();
    let (_, session) = e
        .acc
        .login("user@example.com", "user password 1", "ip", "")
        .await
        .unwrap();
    let p = e.acc.resolve_session(&session).await.unwrap();
    let (_, plain) = e.acc.create_app_password(&p, "Phone").await.unwrap();
    e.basic
        .authenticate_user(&basic_req("user@example.com", &plain))
        .await
        .unwrap();
    let events = e.events();

    e.acc
        .update_user(&owner, &u.public_id, &disabled(true))
        .await
        .unwrap();
    let err = e.acc.resolve_session(&session).await;
    assert!(
        matches!(err, Err(Error::Unauthenticated)),
        "session after disable: {err:?}"
    );
    let err = e
        .basic
        .authenticate_user(&basic_req("user@example.com", &plain))
        .await;
    assert!(
        matches!(err, Err(Error::Unauthenticated)),
        "basic after disable: {err:?}"
    );
    let err = e
        .acc
        .login("user@example.com", "user password 1", "ip", "")
        .await;
    assert!(
        matches!(err, Err(Error::AccountDisabled)),
        "login after disable: {err:?}"
    );
    {
        let events = events.lock().unwrap();
        assert!(
            events.len() == 1
                && events[0].reason == "disabled"
                && events[0].app_password_id.is_empty(),
            "events {events:?}"
        );
    }

    e.acc
        .update_user(&owner, &u.public_id, &disabled(false))
        .await
        .unwrap();
    e.basic
        .authenticate_user(&basic_req("user@example.com", &plain))
        .await
        .expect("basic after re-enable");
}

#[tokio::test]
async fn role_permissions() {
    let e = new_env().await;
    let (owner, _) = e.owner().await;
    let admin = e
        .acc
        .create_user(
            &owner,
            &new_user("admin@example.com", "A", "admin password", ROLE_ADMIN),
        )
        .await
        .unwrap();
    let user = e
        .acc
        .create_user(
            &admin,
            &new_user("u@example.com", "U", "user password", ROLE_USER),
        )
        .await
        .expect("admin cannot create a user");
    let err = e
        .acc
        .create_user(
            &admin,
            &new_user("a2@example.com", "A2", "admin password", ROLE_ADMIN),
        )
        .await;
    assert!(
        matches!(err, Err(Error::Forbidden)),
        "admin created an admin: {err:?}"
    );
    let err = e
        .acc
        .update_user(&admin, &owner.public_id, &disabled(true))
        .await;
    assert!(
        matches!(err, Err(Error::Forbidden)),
        "admin disabled the owner: {err:?}"
    );
    let err = e
        .acc
        .update_user(&owner, &owner.public_id, &disabled(true))
        .await;
    assert!(
        matches!(err, Err(Error::SelfModify)),
        "owner disabled themselves: {err:?}"
    );
    let err = e.acc.delete_user(&owner, &owner.public_id).await;
    assert!(
        matches!(err, Err(Error::SelfModify)),
        "owner deleted themselves: {err:?}"
    );
    let err = e.acc.list_users(&user).await;
    assert!(
        matches!(err, Err(Error::Forbidden)),
        "user listed users: {err:?}"
    );
    let err = e
        .acc
        .create_user(
            &owner,
            &new_user("u@example.com", "dup", "user password", ROLE_USER),
        )
        .await;
    assert!(
        matches!(err, Err(Error::EmailTaken)),
        "duplicate email: {err:?}"
    );
    e.acc
        .delete_user(&admin, &user.public_id)
        .await
        .expect("admin deleting a user");
}

#[tokio::test]
async fn registration_closed_by_default() {
    let e = new_env().await;
    let (owner, _) = e.owner().await;
    let in_ = new_user("new@example.com", "New", "new user password", "");
    let err = e.acc.register(&in_, "ip", "").await;
    assert!(
        matches!(err, Err(Error::RegistrationClosed)),
        "closed: {err:?}"
    );
    assert!(
        !e.sets.bool(SETTING_ALLOW_PRIVATE_NETWORKS),
        "private networks allowed by default"
    );
    let set = |v: Value| {
        let mut m = Map::new();
        m.insert(SETTING_REGISTRATION_OPEN.to_owned(), v);
        m
    };
    e.sets
        .update(Some(&owner), &set(Value::Bool(true)))
        .await
        .unwrap();
    let (u, _) = e.acc.register(&in_, "ip", "").await.unwrap();
    assert_eq!(u.role, ROLE_USER);
    let err = e.sets.update(Some(&owner), &set(Value::from("yes"))).await;
    assert!(
        matches!(&err, Err(Error::InvalidSetting { key }) if key == SETTING_REGISTRATION_OPEN),
        "bad value: {err:?}"
    );
    let err = e.sets.update(Some(&u), &set(Value::Bool(false))).await;
    assert!(
        matches!(err, Err(Error::Forbidden)),
        "user changed a setting: {err:?}"
    );
}

/// A password in a user update is only hashed for an actor allowed to set it.
#[tokio::test]
async fn update_user_password_hashed_after_permission_check() {
    let e = new_env().await;
    let (owner, _) = e.owner().await;
    let plain = e
        .acc
        .create_user(
            &owner,
            &new_user("u@example.com", "U", "user password", ROLE_USER),
        )
        .await
        .unwrap();
    let other = e
        .acc
        .create_user(
            &owner,
            &new_user("v@example.com", "V", "user password", ROLE_USER),
        )
        .await
        .unwrap();
    let patch = UserPatch {
        password: Some("new password 123".to_owned()),
        ..UserPatch::default()
    };
    let count = |actor: User, target: String, p: UserPatch| {
        let acc = &e.acc;
        super::password::HASHES.scope(std::cell::Cell::new(0), async move {
            let res = acc.update_user(&actor, &target, &p).await;
            (res, super::password::HASHES.with(std::cell::Cell::get))
        })
    };
    let (res, n) = count(plain.clone(), other.public_id.clone(), patch.clone()).await;
    assert!(matches!(res, Err(Error::Forbidden)), "{res:?}");
    assert_eq!(n, 0, "password hashed for a refused actor");
    let (res, n) = count(owner.clone(), owner.public_id.clone(), patch.clone()).await;
    assert!(matches!(res, Err(Error::SelfModify)), "{res:?}");
    assert_eq!(n, 0, "own password hashed though refused");
    let (res, n) = count(owner, other.public_id.clone(), patch).await;
    assert!(res.is_ok(), "{res:?}");
    assert_eq!(n, 1);
}
