//! Upstream rows written by the Go gateway open with the same master key: sealed
//! passwords and proxy secrets decrypt into an `upstream::Config`, the Session and
//! the overview list them.
//!
//! `testdata/go_upstreams.sqlite` was written by the former Go implementation (setup, settings
//! with a default proxy and its password, `Upstreams.CreateIMAP` twice: one with SMTP
//! and a custom proxy, one following the default) with master key 32 × 0x09.

use std::path::Path;
use std::sync::Arc;

use czlmail_gateway::database;
use czlmail_gateway::model::{Upstream, User};
use czlmail_gateway::pkg::jmapserver::{CODE_UPSTREAM_SYNCING, UPSTREAM_CAPABILITY};
use czlmail_gateway::service::jmap_accounts::{MAIL_CAPABILITY, UpstreamAccounts};
use czlmail_gateway::service::masterkey::load_keyring;
use czlmail_gateway::service::overview::UpstreamSource;
use czlmail_gateway::service::settings::Settings;
use czlmail_gateway::service::upstream::Timing;
use czlmail_gateway::service::upstream_manager::UpstreamManager;
use czlmail_gateway::service::upstreams::Upstreams;

const MASTER_KEY: [u8; 32] = [9; 32];
const OWNER: &str = "01a275eb-3085-77a8-b5d9-8876d2ac6e9c";
const CUSTOM: &str = "ajgj4qv36bhe2tk35i52q";
const FOLLOW: &str = "aq5yrniyuuqsnlgzh223a";

async fn open_fixture(dir: &Path) -> sqlx::SqlitePool {
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/testdata/go_upstreams.sqlite"),
        dir.join(database::MAIN_FILE),
    )
    .unwrap();
    database::open(dir).await.unwrap()
}

async fn row(db: &sqlx::SqlitePool, id: &str) -> Upstream {
    sqlx::query_as("SELECT * FROM upstreams WHERE public_id = ?")
        .bind(id)
        .fetch_one(db)
        .await
        .unwrap()
}

#[tokio::test]
async fn go_upstreams_build_config() {
    let dir = tempfile::tempdir().unwrap();
    let db = open_fixture(dir.path()).await;
    let ring = Arc::new(load_keyring(&db, &MASTER_KEY).await.unwrap());
    let settings = Arc::new(
        Settings::load(db.clone(), Some(ring.clone()))
            .await
            .unwrap(),
    );
    let mgr = UpstreamManager::new(
        db.clone(),
        ring.clone(),
        settings.clone(),
        dir.path(),
        Timing::default(),
    );

    let custom = row(&db, CUSTOM).await;
    let cfg = mgr.config(&custom).unwrap();
    assert_eq!(cfg.account_id, CUSTOM);
    assert_eq!(cfg.kind, "imap");
    assert_eq!(cfg.email, "user@example.com");
    assert_eq!(
        (cfg.imap.host.as_str(), cfg.imap.port, cfg.imap.tls.as_str()),
        ("imap.example.com", 993, "tls")
    );
    assert_eq!(cfg.imap.username, "user@example.com");
    assert_eq!(cfg.imap.password, "imap-secret");
    assert_eq!(cfg.smtp.host, "smtp.example.com");
    // An empty SMTP user name signs in as the IMAP user.
    assert_eq!(cfg.smtp.username, "user@example.com");
    assert_eq!(cfg.smtp.password, "smtp-secret");
    assert!(cfg.access_token.is_none());
    let p = mgr.proxy_for(&custom).unwrap().unwrap();
    assert_eq!(
        (
            p.host.as_str(),
            p.port,
            p.username.as_str(),
            p.password.as_str()
        ),
        ("proxy2.example.com", 1081, "px", "custom-proxy-secret")
    );

    let follow = row(&db, FOLLOW).await;
    let cfg = mgr.config(&follow).unwrap();
    // No SMTP password: the IMAP one; no user name: the address.
    assert_eq!(cfg.imap.username, "other@example.com");
    assert_eq!(cfg.smtp.password, "imap-secret");
    let p = mgr.proxy_for(&follow).unwrap().unwrap();
    assert_eq!(
        (
            p.host.as_str(),
            p.port,
            p.username.as_str(),
            p.password.as_str()
        ),
        (
            "proxy.example.com",
            1080,
            "proxyuser",
            "default-proxy-secret"
        )
    );
    mgr.http_client(&follow, std::time::Duration::from_secs(5))
        .unwrap();

    // The Session lists both, the first is primary; neither has synced yet.
    let accounts = UpstreamAccounts::new(db.clone(), mgr.clone(), "https://gw.example.com/admin/");
    let s = accounts.session(OWNER).await.unwrap();
    assert_eq!(s.username, "owner@example.com");
    assert_eq!(s.accounts.len(), 2);
    assert_eq!(s.primary_accounts[MAIL_CAPABILITY], CUSTOM);
    let info: serde_json::Value =
        serde_json::from_str(s.accounts[FOLLOW].account_capabilities[UPSTREAM_CAPABILITY].get())
            .unwrap();
    assert_eq!(info["status"], "syncing");
    assert_eq!(info["code"], CODE_UPSTREAM_SYNCING);

    // The upstream service reads and writes the fixture's rows.
    let ups = Upstreams::new(db.clone(), ring, settings, mgr.clone());
    let owner: User = sqlx::query_as("SELECT * FROM users WHERE public_id = ?")
        .bind(OWNER)
        .fetch_one(&db)
        .await
        .unwrap();
    let list = ups.list(&owner, "").await.unwrap();
    assert_eq!(list.len(), 2);
    assert!(list[0].row.is_default && !list[1].row.is_default);
    let d = ups.set_paused(&owner, FOLLOW, true).await.unwrap();
    assert_eq!(d.live.state, "paused");
    let cards = ups.list_upstreams("").await.unwrap();
    assert_eq!(cards.len(), 2);
    assert_eq!(cards[0].owner_email, "owner@example.com");
    let proxy = cards[0].proxy.clone().unwrap();
    assert_eq!(
        (proxy.mode.as_str(), proxy.host.as_str()),
        ("custom", "proxy2.example.com:1081")
    );
    let proxy = cards[1].proxy.clone().unwrap();
    assert_eq!(
        (proxy.mode.as_str(), proxy.host.as_str()),
        ("default", "proxy.example.com:1080")
    );
    ups.delete(&owner, CUSTOM).await.unwrap();
    assert!(row_exists(&db, CUSTOM).await.is_none());
    assert!(row(&db, FOLLOW).await.is_default);
}

async fn row_exists(db: &sqlx::SqlitePool, id: &str) -> Option<i64> {
    sqlx::query_scalar("SELECT id FROM upstreams WHERE public_id = ?")
        .bind(id)
        .fetch_optional(db)
        .await
        .unwrap()
}
