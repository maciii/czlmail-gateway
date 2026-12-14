//! The gateway opens a data directory the Go gateway wrote, and creates the same
//! schema on a fresh one. Fixtures in testdata/ were written by the former Go
//! implementation (do not regenerate):
//! `go_schema.txt` is sqlite_master after `database.Open`, `go_gateway.sqlite` a
//! database with one row per table.

use std::path::Path;

use chrono::{TimeZone, Utc};
use czlmail_gateway::database;
use czlmail_gateway::model::{
    AdminSession, AppPassword, AuditLog, EmailSubmission, GoTime, Identity, Meta, OAuthApp,
    ObjectChange, ObjectChangeFloor, PushSubscription, Setting, Upstream, UpstreamMetricHour, User,
};
use sqlx::SqlitePool;

const GO_SCHEMA: &str = include_str!("testdata/go_schema.txt");

const SCHEMA_QUERY: &str = "SELECT m.type || ' ' || m.name || ' ON ' || m.tbl_name || char(10) || coalesce(m.sql, '') AS line \
     FROM sqlite_master m WHERE m.name NOT LIKE 'sqlite_%' AND m.name <> '_sqlx_migrations' ORDER BY m.type, m.name";

async fn schema(db: &SqlitePool) -> String {
    let lines: Vec<String> = sqlx::query_scalar(SCHEMA_QUERY)
        .fetch_all(db)
        .await
        .unwrap();
    lines.join("\n") + "\n"
}

async fn open_go_fixture(dir: &Path) -> SqlitePool {
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/testdata/go_gateway.sqlite"),
        dir.join(database::MAIN_FILE),
    )
    .unwrap();
    database::open(dir).await.unwrap()
}

fn t1() -> GoTime {
    GoTime(
        Utc.with_ymd_and_hms(2026, 12, 15, 10, 11, 12).unwrap()
            + chrono::Duration::nanoseconds(123_456_789),
    )
}
fn t2() -> GoTime {
    GoTime(Utc.with_ymd_and_hms(2026, 12, 15, 10, 11, 12).unwrap())
}
// Stored with a +08:00 offset; it is the same instant.
fn t3() -> GoTime {
    GoTime(
        Utc.with_ymd_and_hms(2026, 12, 15, 10, 11, 12).unwrap()
            + chrono::Duration::milliseconds(500),
    )
}

#[tokio::test]
async fn fresh_schema_matches_go() {
    let dir = tempfile::tempdir().unwrap();
    let db = database::open(dir.path()).await.unwrap();
    assert_eq!(schema(&db).await, GO_SCHEMA.replace("\r\n", "\n"));
    // AUTOINCREMENT tables need sqlite_sequence, as in the fixture.
    let seq: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sqlite_master WHERE name = 'sqlite_sequence'")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(seq, 1);
    db.close().await;
}

#[tokio::test]
async fn migrations_are_a_no_op_on_go_database() {
    let dir = tempfile::tempdir().unwrap();
    let db = open_go_fixture(dir.path()).await;
    assert_eq!(schema(&db).await, GO_SCHEMA.replace("\r\n", "\n"));
    db.close().await;
    // Opening again (migrations already recorded) works too.
    let db = database::open(dir.path()).await.unwrap();
    db.close().await;
}

#[tokio::test]
async fn reads_go_rows() {
    let dir = tempfile::tempdir().unwrap();
    let db = open_go_fixture(dir.path()).await;

    let users: Vec<User> = sqlx::query_as("SELECT * FROM users ORDER BY id")
        .fetch_all(&db)
        .await
        .unwrap();
    assert_eq!(users.len(), 2);
    assert_eq!(users[0].email, "user@example.com");
    assert!(users[0].is_admin() && !users[0].disabled);
    assert_eq!(users[0].created_at, Some(t1()));
    assert_eq!(users[0].updated_at, Some(t2()));
    assert_eq!(users[0].last_login_at, Some(t3()));
    assert!(users[1].disabled && !users[1].is_admin());
    assert_eq!(users[1].last_login_at, None);

    let up: Upstream = sqlx::query_as("SELECT * FROM upstreams")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(
        (
            up.status.as_str(),
            up.proxy_mode.as_str(),
            up.sent_copy.as_str()
        ),
        ("syncing", "follow", "auto")
    );
    assert!(up.is_default && !up.paused && !up.address_pending);
    assert_eq!(up.status_since, Some(GoTime::zero()));
    assert!(up.status_since.unwrap().is_zero());
    assert_eq!(up.imap_port, Some(993));
    assert_eq!(up.smtp_host.as_deref(), Some(""));

    let meta: Vec<Meta> = sqlx::query_as("SELECT * FROM meta ORDER BY key")
        .fetch_all(&db)
        .await
        .unwrap();
    assert_eq!(meta.len(), 2);
    let settings: Vec<Setting> = sqlx::query_as("SELECT * FROM settings ORDER BY key")
        .fetch_all(&db)
        .await
        .unwrap();
    assert_eq!(settings.len(), 3);

    let s: AdminSession = sqlx::query_as("SELECT * FROM admin_sessions")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(s.expires_at, t3());
    let ap: AppPassword = sqlx::query_as("SELECT * FROM app_passwords")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(ap.last_used_at, None);
    let al: AuditLog = sqlx::query_as("SELECT * FROM audit_logs")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!((al.status, al.code), (200, 200));
    let m: UpstreamMetricHour = sqlx::query_as("SELECT * FROM upstream_metric_hours")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!((m.hour, m.requests, m.rate_limited), (t2(), 3, 0));
    let o: OAuthApp = sqlx::query_as("SELECT * FROM oauth_apps")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(o.secret_expires_at, Some(t2()));
    let p: PushSubscription = sqlx::query_as("SELECT * FROM push_subscriptions")
        .fetch_one(&db)
        .await
        .unwrap();
    assert!(!p.verified);
    assert_eq!(p.credential_id, "");
    let _: EmailSubmission = sqlx::query_as("SELECT * FROM email_submissions")
        .fetch_one(&db)
        .await
        .unwrap();
    let _: Identity = sqlx::query_as("SELECT * FROM identities")
        .fetch_one(&db)
        .await
        .unwrap();
    let c: ObjectChange = sqlx::query_as("SELECT * FROM object_changes")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!((c.seq, c.type_.as_str()), (1, "Identity"));
    let _: ObjectChangeFloor = sqlx::query_as("SELECT * FROM object_change_floors")
        .fetch_one(&db)
        .await
        .unwrap();
    db.close().await;
}

#[tokio::test]
async fn time_encoding_matches_go() {
    // Text exactly as the fixture stores these instants.
    assert_eq!(t1().to_string(), "2026-12-15 10:11:12.123456789+00:00");
    assert_eq!(t2().to_string(), "2026-12-15 10:11:12+00:00");
    assert_eq!(GoTime::zero().to_string(), "0001-01-01 00:00:00+00:00");
    let half = GoTime(
        Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap() + chrono::Duration::milliseconds(500),
    );
    assert_eq!(half.to_string(), "2026-01-02 03:04:05.5+00:00");
    assert_eq!(GoTime::parse("2026-12-15 18:11:12.5+08:00"), Some(t3()));
    assert_eq!(GoTime::parse("2026-12-15T10:11:12Z"), Some(t2()));
    assert_eq!(GoTime::parse("2026-12-15 10:11:12"), Some(t2()));

    let dir = tempfile::tempdir().unwrap();
    let db = open_go_fixture(dir.path()).await;
    let raw: String = sqlx::query_scalar("SELECT created_at FROM users WHERE id = 1")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(raw, t1().to_string());
    // Bound values compare as text against stored ones.
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM users WHERE created_at = ? AND updated_at < ?")
            .bind(t1())
            .bind(t1())
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(n, 1);
    // Round trip through a write.
    sqlx::query("UPDATE users SET last_login_at = ? WHERE id = 2")
        .bind(half)
        .execute(&db)
        .await
        .unwrap();
    let back: Option<GoTime> = sqlx::query_scalar("SELECT last_login_at FROM users WHERE id = 2")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(back, Some(half));
    db.close().await;
}

#[tokio::test]
async fn opens_go_secrets() {
    use std::sync::Arc;

    use czlmail_gateway::pkg::crypto::{Aad, PURPOSE_UPSTREAM_SECRET};
    use czlmail_gateway::service::{masterkey, settings};

    let dir = tempfile::tempdir().unwrap();
    let db = open_go_fixture(dir.path()).await;
    assert!(masterkey::load_keyring(&db, &[1; 32]).await.is_err());
    let ring = Arc::new(masterkey::load_keyring(&db, &[7; 32]).await.unwrap());
    let sets = settings::Settings::load(db.clone(), Some(ring.clone()))
        .await
        .unwrap();
    assert!(sets.bool(settings::SETTING_REGISTRATION_OPEN));
    assert_eq!(
        sets.string(settings::SETTING_PROXY_DEFAULT),
        "socks5://user@proxy.example.com:1080"
    );
    assert_eq!(
        sets.secret(settings::SETTING_PROXY_DEFAULT_PASSWORD)
            .unwrap(),
        "proxy-pass"
    );
    let up: Upstream = sqlx::query_as("SELECT * FROM upstreams")
        .fetch_one(&db)
        .await
        .unwrap();
    let aad = Aad {
        table: "upstreams",
        row_id: &up.public_id,
        column: "password_sealed",
    };
    let plain = ring
        .open(
            PURPOSE_UPSTREAM_SECRET,
            aad,
            up.password_sealed.as_deref().unwrap(),
        )
        .unwrap();
    assert_eq!(plain, b"imap-pass");

    // rotate-key over the fixture's data: every sealed value moves to the new key.
    let n = masterkey::rotate_master_key(&db, &[7; 32], &[8; 32])
        .await
        .unwrap();
    assert_eq!(n, 2);
    let ring = Arc::new(masterkey::load_keyring(&db, &[8; 32]).await.unwrap());
    let sets = settings::Settings::load(db.clone(), Some(ring))
        .await
        .unwrap();
    assert_eq!(
        sets.secret(settings::SETTING_PROXY_DEFAULT_PASSWORD)
            .unwrap(),
        "proxy-pass"
    );
    db.close().await;
}
