//! The upstream service and manager without HTTP: rows, runners against Dovecot,
//! statuses, push, proxies, OAuth tokens and the overview.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{TimeDelta, Utc};
use serde_json::{Map, Value, json};
use sqlx::SqlitePool;

use super::errors::Error;
use super::jmap_accounts::{MAIL_CAPABILITY, SUBMISSION_CAPABILITY, UpstreamAccounts};
use super::masterkey::load_keyring;
use super::metrics::Recorder;
use super::oauth;
use super::oauth_apps::OAuthAppInput;
use super::oauth_flow::OAuth;
use super::overview::{
    OAuthSecret, OAuthSecretSource, Overview, OverviewView, UpstreamCard, UpstreamSource,
};
use super::publicid::new_public_id;
use super::settings::Settings;
use super::system::{StreamsFn, System, SystemOptions};
use super::upstream::{self, Status, Timing};
use super::upstream_manager::{Notifier, UpstreamManager};
use super::upstreams::{
    Endpoint, ProxyInput, UpstreamInput, Upstreams, blank_upstream, new_account_id,
};
use crate::database;
use crate::model::{
    GoTime, PROXY_CUSTOM, PROXY_FOLLOW, PROXY_NONE, ROLE_OWNER, ROLE_USER, Upstream, User,
};
use crate::pkg::crypto::{Aad, Keyring, PURPOSE_UPSTREAM_SECRET};
use crate::pkg::jmapserver::{Changes, UPSTREAM_CAPABILITY};
use crate::pkg::netx::netxtest;
use crate::pkg::{gmailtest, imaptest, oauthtest};

const WAIT: Duration = Duration::from_secs(20);

/// Records what the manager sends to the JMAP server.
#[derive(Default)]
struct Rec {
    published: Mutex<Vec<(String, Changes)>>,
    ended: Mutex<Vec<String>>,
}

impl Notifier for Rec {
    fn publish(&self, user_id: &str, changed: Changes) {
        self.published
            .lock()
            .unwrap()
            .push((user_id.to_owned(), changed));
    }

    fn end_user_streams(&self, user_id: &str) -> usize {
        self.ended.lock().unwrap().push(user_id.to_owned());
        0
    }
}

impl Rec {
    fn saw(&self, user: &str, account: &str, typ: &str) -> bool {
        self.published
            .lock()
            .unwrap()
            .iter()
            .any(|(u, c)| u == user && c.get(account).is_some_and(|s| s.contains_key(typ)))
    }

    fn ended_count(&self, user: &str) -> usize {
        self.ended
            .lock()
            .unwrap()
            .iter()
            .filter(|u| *u == user)
            .count()
    }
}

struct Env {
    dir: tempfile::TempDir,
    db: SqlitePool,
    ring: Arc<Keyring>,
    settings: Arc<Settings>,
    mgr: Arc<UpstreamManager>,
    ups: Arc<Upstreams>,
    rec: Arc<Rec>,
    accounts: UpstreamAccounts,
    owner: User,
    removed: Arc<Mutex<Vec<String>>>,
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

async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let db = database::open(dir.path()).await.unwrap();
    let ring = Arc::new(load_keyring(&db, &[5; 32]).await.unwrap());
    let settings = Arc::new(
        Settings::load(db.clone(), Some(ring.clone()))
            .await
            .unwrap(),
    );
    let timing = Timing {
        backoff_min: Duration::from_millis(200),
        backoff_max: Duration::from_secs(1),
        poll_tick: Duration::from_millis(500),
        hint_debounce: Duration::from_millis(50),
        ..Timing::default()
    };
    let mgr = UpstreamManager::new(
        db.clone(),
        ring.clone(),
        settings.clone(),
        dir.path(),
        timing,
    );
    let ups = Upstreams::new(db.clone(), ring.clone(), settings.clone(), mgr.clone());
    let removed = Arc::new(Mutex::new(Vec::new()));
    let r = removed.clone();
    mgr.on_remove(Arc::new(move |id| {
        r.lock().unwrap().push(id);
        Box::pin(async {})
    }));
    let rec = Arc::new(Rec::default());
    mgr.run(rec.clone()).await.unwrap();
    let owner = insert_user(&db, "owner@example.com", ROLE_OWNER).await;
    let accounts = UpstreamAccounts::new(db.clone(), mgr.clone(), "https://gw.example.com/admin/");
    Env {
        dir,
        db,
        ring,
        settings,
        mgr,
        ups,
        rec,
        accounts,
        owner,
        removed,
    }
}

impl Env {
    async fn set(&self, key: &str, v: Value) {
        let mut m = Map::new();
        m.insert(key.to_owned(), v);
        self.settings.update(Some(&self.owner), &m).await.unwrap();
    }

    async fn row(&self, id: &str) -> Upstream {
        sqlx::query_as("SELECT * FROM upstreams WHERE public_id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await
            .unwrap()
    }

    async fn wait(&self, id: &str, state: &str) -> Status {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let st = self.mgr.status(&self.row(id).await);
            if st.state == state {
                return st;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "{id}: still {st:?}, want {state}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// The upstream capability of an account in the owner's Session.
    async fn upstream_cap(&self, id: &str) -> Value {
        let s = self.accounts.session(&self.owner.public_id).await.unwrap();
        serde_json::from_str(s.accounts[id].account_capabilities[UPSTREAM_CAPABILITY].get())
            .unwrap()
    }

    async fn primary(&self) -> String {
        let s = self.accounts.session(&self.owner.public_id).await.unwrap();
        s.primary_accounts
            .get(MAIL_CAPABILITY)
            .cloned()
            .unwrap_or_default()
    }
}

async fn eventually(what: &str, mut f: impl AsyncFnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !f().await {
        assert!(tokio::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn split(addr: &str) -> (String, i64) {
    let (h, p) = addr.rsplit_once(':').unwrap();
    (h.to_owned(), p.parse().unwrap())
}

/// The upstream input for an IMAP test user.
fn imap_input(u: &imaptest::User) -> UpstreamInput {
    let (host, port) = split(&u.server.addr);
    let smtp = std::env::var("GATEWAY_TEST_SMTP_ADDR")
        .ok()
        .filter(|a| !a.is_empty())
        .map(|a| {
            let (host, port) = split(&a);
            Endpoint {
                host,
                port,
                tls: "plain".into(),
                username: u.name.clone(),
                password: Some("any".into()),
            }
        });
    UpstreamInput {
        name: u.name.clone(),
        email: format!("{}@imaptest.invalid", u.name),
        imap: Some(Endpoint {
            host,
            port,
            tls: "plain".into(),
            username: u.name.clone(),
            password: Some(u.password.clone()),
        }),
        smtp,
        proxy: Some(ProxyInput {
            mode: PROXY_NONE.into(),
            ..ProxyInput::default()
        }),
        sent_copy: String::new(),
    }
}

fn with_password(mut in_: UpstreamInput, pw: &str) -> UpstreamInput {
    if let Some(e) = in_.imap.as_mut() {
        e.password = Some(pw.to_owned());
    }
    in_
}

#[tokio::test]
async fn test_upstream_lifecycle() {
    let Some(srv) = imaptest::dovecot() else {
        return;
    };
    let mbox = srv.new_user();
    let mut box_ = mbox.dial().await;
    box_.append_sample("INBOX", "before the gateway", &[]).await;
    let e = env().await;
    let owner = e.owner.clone();

    // Loopback servers are refused until private networks are allowed.
    let r = e.ups.create_imap(&owner, "", imap_input(&mbox)).await;
    assert!(matches!(r, Err(Error::PrivateNetwork)), "{r:?}");
    e.set("security.allow_private_networks", json!(true)).await;

    // Connection test: IMAP capabilities, nothing saved.
    let rep = e.ups.test(&owner, "", imap_input(&mbox)).await.unwrap();
    assert!(rep.imap.ok, "{rep:?}");
    let caps = rep.imap.capabilities.unwrap();
    assert!(caps.qresync && caps.xguid, "{caps:?}");
    if let Some(smtp) = &rep.smtp {
        assert!(smtp.ok, "{smtp:?}");
    }
    let bad = e
        .ups
        .test(&owner, "", with_password(imap_input(&mbox), "wrong"))
        .await
        .unwrap();
    assert!(!bad.imap.ok && bad.imap.code == 40110, "{bad:?}");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM upstreams")
        .fetch_one(&e.db)
        .await
        .unwrap();
    assert_eq!(n, 0);

    let d = e
        .ups
        .create_imap(&owner, "", imap_input(&mbox))
        .await
        .unwrap();
    let acct = d.row.public_id.clone();
    assert!(d.row.is_default);
    e.wait(&acct, "ok").await;
    let (h, err) = e.mgr.lookup(&acct);
    assert!(h.is_some() && err.is_none(), "{err:?}");
    let u = e.upstream_cap(&acct).await;
    assert_eq!(u["kind"], "imap");
    assert_eq!(u["status"], "ok");
    assert!(u["code"].is_null() && u["initialSync"].is_null(), "{u}");
    let s = e.accounts.session(&owner.public_id).await.unwrap();
    assert_eq!(s.primary_accounts[MAIL_CAPABILITY], acct);
    assert_eq!(s.primary_accounts[SUBMISSION_CAPABILITY], acct);
    let mail: Value =
        serde_json::from_str(s.accounts[&acct].account_capabilities[MAIL_CAPABILITY].get())
            .unwrap();
    assert_eq!(mail["maxMailboxesPerEmail"], 1);
    assert!(s.accounts[&acct].is_personal);
    let d = e.ups.get(&owner, &acct).await.unwrap();
    assert!(d.mailboxes.is_some_and(|n| n >= 1), "{:?}", d.mailboxes);
    // The capabilities are saved once the upstream is ok.
    eventually("capabilities not saved", async || {
        !e.row(&acct)
            .await
            .server_caps
            .unwrap_or_default()
            .is_empty()
    })
    .await;

    // Push: a message delivered elsewhere is published.
    box_.append_sample("INBOX", "pushed", &[]).await;
    eventually("no Email change published", async || {
        e.rec.saw(&owner.public_id, &acct, "Email")
    })
    .await;

    // A second mailbox with a wrong password: only it needs re-authorisation, and
    // the user's streams end (the Session changed).
    let other = srv.new_user();
    other.dial().await.logout().await;
    let ended = e.rec.ended_count(&owner.public_id);
    let bad_id = e
        .ups
        .create_imap(&owner, "", with_password(imap_input(&other), "wrong"))
        .await
        .unwrap()
        .row
        .public_id;
    let st = e.wait(&bad_id, "authRequired").await;
    assert_eq!(st.code, 40110);
    let u = e.upstream_cap(&bad_id).await;
    assert_eq!(u["status"], "authRequired");
    assert_eq!(u["code"], 40110);
    assert!(
        u["reauthUrl"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/admin/upstreams/{bad_id}")),
        "{u}"
    );
    assert_eq!(e.upstream_cap(&acct).await["status"], "ok");
    assert!(e.rec.ended_count(&owner.public_id) > ended);
    // The status reaches the row.
    eventually("status not saved", async || {
        e.row(&bad_id).await.status == "authRequired"
    })
    .await;
    assert_eq!(e.row(&bad_id).await.status_code, Some(40110));

    // Fixing the password recovers it.
    let fix = UpstreamInput {
        imap: imap_input(&other).imap,
        ..UpstreamInput::default()
    };
    e.ups.update(&owner, &bad_id, fix).await.unwrap();
    e.wait(&bad_id, "ok").await;
    // Pointing it at another server needs the password again, and changes nothing.
    let moved = UpstreamInput {
        imap: Some(Endpoint {
            host: "imap.elsewhere.invalid".into(),
            port: 993,
            tls: "tls".into(),
            username: other.name.clone(),
            password: None,
        }),
        ..UpstreamInput::default()
    };
    let r = e.ups.update(&owner, &bad_id, moved.clone()).await;
    assert!(matches!(r, Err(Error::PasswordRequired)), "{r:?}");
    let r = e.ups.test(&owner, &bad_id, moved).await;
    assert!(matches!(r, Err(Error::PasswordRequired)), "{r:?}");
    assert_eq!(
        e.row(&bad_id).await.imap_host.as_deref(),
        Some(split(&srv.addr).0.as_str())
    );

    // Pause and resume.
    let d = e.ups.set_paused(&owner, &acct, true).await.unwrap();
    assert_eq!((d.live.state.as_str(), d.live.code), ("paused", 42310));
    let u = e.upstream_cap(&acct).await;
    assert_eq!(
        (u["status"].as_str(), u["code"].as_i64()),
        (Some("paused"), Some(42310))
    );
    let (h, err) = e.mgr.lookup(&acct);
    let err = err.unwrap();
    assert!(h.is_none() && err.status == "paused" && err.code == 42310);
    e.ups.set_paused(&owner, &acct, false).await.unwrap();
    e.wait(&acct, "ok").await;

    // Default switch.
    e.ups.set_default(&owner, &bad_id).await.unwrap();
    assert_eq!(e.primary().await, bad_id);
    e.ups.set_default(&owner, &acct).await.unwrap();

    // Delete: the account leaves the Session, its index file is gone, the other
    // becomes the default.
    let index = e
        .dir
        .path()
        .join("upstreams")
        .join(format!("{acct}.sqlite"));
    assert!(index.exists());
    e.ups.delete(&owner, &acct).await.unwrap();
    assert!(!index.exists());
    let s = e.accounts.session(&owner.public_id).await.unwrap();
    assert!(!s.accounts.contains_key(&acct));
    assert_eq!(e.primary().await, bad_id);
    assert_eq!(*e.removed.lock().unwrap(), vec![acct.clone()]);
    let (h, err) = e.mgr.lookup(&acct);
    assert!(h.is_none() && err.unwrap().code == 50210);
    assert!(matches!(
        e.ups.get(&owner, &acct).await,
        Err(Error::UpstreamNotFound)
    ));

    // Changelog trimming runs over the running upstreams.
    e.mgr.trim().await.unwrap();
    e.mgr.stop().await;
}

#[tokio::test]
async fn test_upstream_access() {
    let e = env().await;
    e.set("security.allow_private_networks", json!(true)).await;
    let user = insert_user(&e.db, "user@example.com", ROLE_USER).await;
    let other = insert_user(&e.db, "other@example.com", ROLE_USER).await;
    let mut in_ = UpstreamInput {
        name: "Mine".into(),
        email: "user@example.com".into(),
        imap: Some(Endpoint {
            host: "127.0.0.1".into(),
            port: 1,
            tls: "plain".into(),
            username: String::new(),
            password: Some("secret".into()),
        }),
        ..UpstreamInput::default()
    };
    let d = e.ups.create_imap(&user, "", in_.clone()).await.unwrap();
    // An empty user name is the address; the password is sealed with the row's AAD.
    assert_eq!(d.row.imap_username.as_deref(), Some("user@example.com"));
    let plain = e
        .ring
        .open(
            PURPOSE_UPSTREAM_SECRET,
            Aad {
                table: "upstreams",
                row_id: &d.row.public_id,
                column: "password_sealed",
            },
            d.row.password_sealed.as_deref().unwrap(),
        )
        .unwrap();
    assert_eq!(plain, b"secret");
    // Users cannot see each other's upstreams; admins can, and can add for them.
    assert!(matches!(
        e.ups.get(&other, &d.row.public_id).await,
        Err(Error::UpstreamNotFound)
    ));
    assert!(matches!(
        e.ups.list(&other, &user.public_id).await,
        Err(Error::Forbidden)
    ));
    assert_eq!(
        e.ups.list(&e.owner, &user.public_id).await.unwrap().len(),
        1
    );
    in_.name = "Second".into();
    let second = e
        .ups
        .create_imap(&e.owner, &user.public_id, in_)
        .await
        .unwrap();
    assert_eq!(second.row.user_id, user.id);
    assert!(!second.row.is_default);
    assert_eq!(second.owner_public_id, user.public_id);
    // OAuth kinds keep their servers.
    sqlx::query("UPDATE upstreams SET kind = 'gmail' WHERE id = ?")
        .bind(second.row.id)
        .execute(&e.db)
        .await
        .unwrap();
    let r = e
        .ups
        .update(
            &user,
            &second.row.public_id,
            UpstreamInput {
                smtp: Some(Endpoint::default()),
                ..UpstreamInput::default()
            },
        )
        .await;
    assert!(matches!(r, Err(Error::UpstreamKindReadOnly)), "{r:?}");
    // The name and sent-copy strategy are saved.
    let d = e
        .ups
        .update(
            &user,
            &second.row.public_id,
            UpstreamInput {
                name: "Renamed".into(),
                sent_copy: "server".into(),
                ..UpstreamInput::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        (d.row.name.as_str(), d.row.sent_copy.as_str()),
        ("Renamed", "server")
    );
    e.mgr.stop().await;
}

#[tokio::test]
async fn test_overview_real_upstreams() {
    let e = env().await;
    e.set("security.allow_private_networks", json!(true)).await;
    // Nothing listens on port 1: the upstream ends up unreachable.
    let in_ = UpstreamInput {
        name: "Local".into(),
        email: "me@example.com".into(),
        imap: Some(Endpoint {
            host: "127.0.0.1".into(),
            port: 1,
            tls: "plain".into(),
            username: "me".into(),
            password: Some("secret".into()),
        }),
        proxy: Some(ProxyInput {
            mode: PROXY_NONE.into(),
            ..ProxyInput::default()
        }),
        ..UpstreamInput::default()
    };
    let id = e
        .ups
        .create_imap(&e.owner, "", in_)
        .await
        .unwrap()
        .row
        .public_id;
    let st = e.wait(&id, "unreachable").await;
    assert_eq!(st.code, 50210);
    let (h, err) = e.mgr.lookup(&id);
    let err = err.unwrap();
    // Never synced: still on its first sync for JMAP calls.
    assert!(h.is_none() && err.code == 50310, "{err:?}");

    let metrics = Arc::new(Recorder::new(e.db.clone()));
    metrics.upstream_request(&id);
    let ov = Overview {
        upstreams: Some(e.ups.clone()),
        secrets: None,
        metrics,
        system: None,
        now: None,
    };
    let v = ov.get(&e.owner, "", "").await.unwrap();
    assert_eq!(v.scope, "all");
    assert_eq!(v.upstreams.len(), 1);
    let c = &v.upstreams[0];
    assert_eq!(
        (c.id.as_str(), c.name.as_str(), c.owner_email.as_str()),
        (id.as_str(), "Local", "owner@example.com")
    );
    assert!(c.proxy.is_none());
    let le = c.last_error.clone().unwrap();
    assert_eq!((le.code, le.msg.as_str()), (50210, "unreachable"));
    assert_eq!(v.status_counts["unreachable"], 1);
    assert_eq!(v.trend.total.len(), 24);

    // Removing the upstream removes its card.
    e.ups.delete(&e.owner, &id).await.unwrap();
    let v = ov.get(&e.owner, "", "").await.unwrap();
    assert!(v.upstreams.is_empty());
    e.mgr.stop().await;
}

struct FakeUpstreams {
    /// Account id → owner public id.
    owner: BTreeMap<String, String>,
}

#[async_trait::async_trait]
impl UpstreamSource for FakeUpstreams {
    async fn list_upstreams(&self, owner: &str) -> Result<Vec<UpstreamCard>, Error> {
        Ok(self
            .owner
            .iter()
            .filter(|(_, o)| owner.is_empty() || owner == o.as_str())
            .map(|(id, _)| UpstreamCard {
                id: id.clone(),
                kind: "imap".into(),
                name: id.clone(),
                status: if id == "m2" { "authRequired" } else { "ok" }.into(),
                ..UpstreamCard::default()
            })
            .collect())
    }
}

struct FakeSecrets(chrono::DateTime<Utc>);

#[async_trait::async_trait]
impl OAuthSecretSource for FakeSecrets {
    async fn oauth_secrets(&self) -> Result<Vec<OAuthSecret>, Error> {
        Ok(vec![OAuthSecret {
            provider: "microsoft".into(),
            expires_at: self.0,
        }])
    }
}

fn todo_kinds(v: &OverviewView) -> String {
    v.todos
        .iter()
        .map(|t| t.kind.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

#[tokio::test]
async fn test_overview_and_system() {
    let e = env().await;
    let user = insert_user(&e.db, "u@example.com", ROLE_USER).await;
    let metrics = Arc::new(Recorder::new(e.db.clone()));
    for _ in 0..5 {
        metrics.upstream_request("m1");
    }
    metrics.rate_limited("m1");
    metrics.push_latency("m1", TimeDelta::milliseconds(300));
    metrics.upstream_request("m3");
    metrics.flush().await.unwrap();
    let user_id = user.public_id.clone();
    let streams: StreamsFn = Arc::new(move |u: &str| usize::from(u.is_empty() || u == user_id));
    let system = Arc::new(System::new(
        e.db.clone(),
        SystemOptions {
            streams: Some(streams),
            ..SystemOptions::default()
        },
    ));
    let ov = Overview {
        upstreams: Some(Arc::new(FakeUpstreams {
            owner: BTreeMap::from([
                ("m1".into(), e.owner.public_id.clone()),
                ("m2".into(), e.owner.public_id.clone()),
                ("m3".into(), user.public_id.clone()),
            ]),
        })),
        secrets: Some(Arc::new(FakeSecrets(Utc::now() + TimeDelta::days(10)))),
        metrics,
        system: Some(system.clone()),
        now: None,
    };

    let v = ov.get(&e.owner, "", "").await.unwrap();
    assert_eq!(v.scope, "all");
    assert_eq!(v.upstreams.len(), 3);
    assert_eq!(
        (v.status_counts["ok"], v.status_counts["authRequired"]),
        (2, 1)
    );
    assert_eq!(todo_kinds(&v), "reauth,oauthSecretExpiring,masterKeyBackup");
    assert_eq!((v.trend.range.as_str(), v.trend.total.len()), ("24h", 24));
    assert_eq!(
        (v.trend.summary.requests, v.trend.summary.rate_limited),
        (6, 1)
    );
    assert!(v.trend.summary.push_p95_ms.is_some());
    assert_eq!(v.trend.series.len(), 2);
    assert_eq!(v.online_clients, 1);

    let v = ov.get(&e.owner, "mine", "7d").await.unwrap();
    assert_eq!((v.scope.as_str(), v.upstreams.len()), ("mine", 2));
    assert_eq!((v.trend.total.len(), v.trend.summary.requests), (7 * 24, 5));

    system.confirm_master_key_backup(&e.owner).await.unwrap();
    let v = ov.get(&e.owner, "", "").await.unwrap();
    assert!(
        !todo_kinds(&v).contains("masterKeyBackup"),
        "{}",
        todo_kinds(&v)
    );

    // A plain user sees only their own mailbox and none of the admin to-dos.
    let v = ov.get(&user, "", "").await.unwrap();
    assert_eq!(v.scope, "mine");
    assert_eq!(v.upstreams.len(), 1);
    assert_eq!(v.upstreams[0].id, "m3");
    assert!(v.todos.is_empty());
    assert_eq!((v.trend.summary.requests, v.online_clients), (1, 1));
    assert!(matches!(
        ov.get(&user, "all", "").await,
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        ov.get(&e.owner, "", "1y").await,
        Err(Error::InvalidRange)
    ));
    assert!(matches!(
        ov.get(&e.owner, "x", "").await,
        Err(Error::InvalidScope)
    ));
    e.mgr.stop().await;
}

#[tokio::test]
async fn test_upstream_proxy_modes() {
    let Some(srv) = imaptest::dovecot() else {
        return;
    };
    let e = env().await;
    e.set("security.allow_private_networks", json!(true)).await;
    let direct = srv.new_user();
    direct.dial().await.logout().await;
    let direct_id = e
        .ups
        .create_imap(&e.owner, "", imap_input(&direct))
        .await
        .unwrap()
        .row
        .public_id;

    // A custom proxy with a password.
    let mut px = netxtest::start("px", "px-secret").await.unwrap();
    let proxied = srv.new_user();
    proxied.dial().await.logout().await;
    let mut in_ = imap_input(&proxied);
    in_.smtp = None;
    in_.proxy = Some(ProxyInput {
        mode: PROXY_CUSTOM.into(),
        url: format!("socks5://px@{}", px.addr()),
        password: Some("px-secret".into()),
    });
    let id = e
        .ups
        .create_imap(&e.owner, "", in_)
        .await
        .unwrap()
        .row
        .public_id;
    e.wait(&id, "ok").await;
    assert!(px.connects() > 0, "proxy not used");
    let cards = e.ups.list_upstreams("").await.unwrap();
    let p = cards
        .iter()
        .find(|c| c.id == id)
        .and_then(|c| c.proxy.clone())
        .unwrap();
    assert_eq!((p.mode.as_str(), p.host), ("custom", px.addr().to_string()));

    // The proxy goes away (and drops the watcher's connection too).
    px.stop().await;
    let st = e.wait(&id, "unreachable").await;
    assert_eq!(st.code, 50210);
    assert_eq!(e.upstream_cap(&id).await["status"], "unreachable");
    assert_eq!(e.mgr.status(&e.row(&direct_id).await).state, "ok");

    // Following the default proxy: setting it restarts the upstreams that follow it.
    let px2 = netxtest::start("", "").await.unwrap();
    let follow = srv.new_user();
    follow.dial().await.logout().await;
    let mut in_ = imap_input(&follow);
    in_.smtp = None;
    in_.proxy = Some(ProxyInput {
        mode: PROXY_FOLLOW.into(),
        ..ProxyInput::default()
    });
    let follow_id = e
        .ups
        .create_imap(&e.owner, "", in_)
        .await
        .unwrap()
        .row
        .public_id;
    e.wait(&follow_id, "ok").await;
    assert_eq!(px2.connects(), 0);
    e.set("proxy.default", json!(format!("socks5://{}", px2.addr())))
        .await;
    eventually("default proxy not used", async || px2.connects() > 0).await;
    e.wait(&follow_id, "ok").await;
    let cards = e.ups.list_upstreams("").await.unwrap();
    let card = cards.iter().find(|c| c.id == follow_id).unwrap();
    assert_eq!(card.proxy.clone().unwrap().mode, "default");
    // "none" ignores the default.
    let card = cards.iter().find(|c| c.id == direct_id).unwrap();
    assert!(card.proxy.is_none());
    // A private proxy host is refused while private networks are not allowed.
    e.set("security.allow_private_networks", json!(false)).await;
    let r = e
        .ups
        .update(
            &e.owner,
            &direct_id,
            UpstreamInput {
                proxy: Some(ProxyInput {
                    mode: PROXY_CUSTOM.into(),
                    url: format!("socks5://{}", px2.addr()),
                    password: None,
                }),
                ..UpstreamInput::default()
            },
        )
        .await;
    assert!(matches!(r, Err(Error::PrivateNetwork)), "{r:?}");
    e.mgr.stop().await;
}

/// An OAuth mailbox signs in with the token the manager hands it: refreshed
/// through the upstream's HTTP client, dropped when the server refuses it.
#[tokio::test]
async fn test_oauth_upstream_tokens() {
    oauthtest::install_crypto_provider();
    let e = env().await;
    e.set("security.allow_private_networks", json!(true)).await;
    let server = Arc::new(oauthtest::Server::start().await);
    server.set_client("cid", "csecret");
    let o = Arc::new(OAuth::new(
        e.db.clone(),
        e.ring.clone(),
        e.ups.clone(),
        e.mgr.clone(),
        "https://gw.example.com",
    ));
    e.ups.set_oauth(&o);
    e.mgr.set_oauth(&o);
    let mut p = oauth::all().remove("microsoft").unwrap();
    p.token_url = server.token_url();
    p.auth_url = server.auth_url();
    o.set_provider(p);
    o.put_app(
        &e.owner,
        "microsoft",
        &OAuthAppInput {
            client_id: "cid".into(),
            client_secret: Some("csecret".into()),
            ..OAuthAppInput::default()
        },
    )
    .await
    .unwrap();

    let account = "me@example.test";
    let imap = gmailtest::Server::new(gmailtest::Options {
        account: account.into(),
        tokens: Some(server.clone()),
        ..gmailtest::Options::default()
    })
    .await;
    let (host, port) = split(imap.addr());
    let mut row = blank_upstream(new_account_id(), e.owner.id, "microsoft".into());
    row.email = account.into();
    row.name = account.into();
    row.imap_host = Some(host);
    row.imap_port = Some(port);
    row.imap_tls = Some("plain".into());
    row.imap_username = Some(account.into());
    // Nothing listens on port 1: only IMAP is tested here.
    row.smtp_host = Some("127.0.0.1".into());
    row.smtp_port = Some(1);
    row.smtp_tls = Some("plain".into());
    row.proxy_mode = PROXY_NONE.into();
    let tok = oauth::Token {
        refresh_token: server.add_refresh_token(account),
        ..oauth::Token::default()
    };
    row.oauth_token_sealed = Some(
        e.ring
            .seal(
                PURPOSE_UPSTREAM_SECRET,
                Aad {
                    table: "upstreams",
                    row_id: &row.public_id,
                    column: "oauth_token_sealed",
                },
                &serde_json::to_vec(&tok).unwrap(),
            )
            .unwrap(),
    );
    e.ups.insert_row(&e.owner, &mut row).await.unwrap();

    let cfg = e.mgr.config(&row).unwrap();
    let get = cfg.access_token.clone().unwrap();
    let first = get().await.unwrap();
    assert_eq!(server.validate(&first).as_deref(), Some(account));
    assert_eq!(get().await.unwrap(), first, "cached");
    (cfg.token_rejected.clone().unwrap())(&first);
    let second = get().await.unwrap();
    assert_ne!(second, first, "refreshed after rejection");
    let _ = (cfg.token_owner.clone().unwrap())();

    let rep = upstream::probe(cfg).await.unwrap();
    assert!(rep.imap.ok, "{rep:?}");

    // A revoked grant stops the mailbox at authRequired.
    server.revoke_user(account);
    server.expire_access_tokens();
    e.mgr.start(&row).await;
    let st = e.wait(&row.public_id, "authRequired").await;
    assert_eq!(st.code, 40110);

    e.ups.delete(&e.owner, &row.public_id).await.unwrap();
    e.mgr.stop().await;
    o.shutdown().await;
}
