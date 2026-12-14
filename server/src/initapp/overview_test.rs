use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};

use super::Options;
use super::testutil::{Gateway, JmapClient, OWNER_EMAIL, VERSION};
use crate::service::errors::Error;
use crate::service::overview::{
    OAuthSecret, OAuthSecretSource, UPSTREAM_AUTH_REQUIRED, UPSTREAM_OK, UPSTREAM_UNREACHABLE,
    UpstreamCard, UpstreamSource,
};

/// Account id → owner public id, filled in once the users exist.
#[derive(Default)]
struct FakeUpstreams(Mutex<BTreeMap<String, String>>);

#[async_trait]
impl UpstreamSource for FakeUpstreams {
    async fn list_upstreams(&self, owner: &str) -> Result<Vec<UpstreamCard>, Error> {
        let m = self.0.lock().unwrap().clone();
        Ok(m.into_iter()
            .filter(|(_, o)| owner.is_empty() || owner == o)
            .map(|(id, _)| UpstreamCard {
                status: if id == "m2" {
                    UPSTREAM_AUTH_REQUIRED
                } else {
                    UPSTREAM_OK
                }
                .to_owned(),
                kind: "imap".to_owned(),
                name: id.clone(),
                id,
                ..Default::default()
            })
            .collect())
    }
}

struct FakeSecrets(DateTime<Utc>);

#[async_trait]
impl OAuthSecretSource for FakeSecrets {
    async fn oauth_secrets(&self) -> Result<Vec<OAuthSecret>, Error> {
        Ok(vec![OAuthSecret {
            provider: "microsoft".to_owned(),
            expires_at: self.0,
        }])
    }
}

fn todo_kinds(ov: &Value) -> String {
    ov["todos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["kind"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>()
        .join(",")
}

fn len(v: &Value) -> usize {
    v.as_array().map_or(0, Vec::len)
}

#[tokio::test]
async fn overview_and_system() {
    let fake = Arc::new(FakeUpstreams::default());
    let gw = Gateway::start_with(Options {
        overview_upstreams: Some(Arc::clone(&fake) as _),
        overview_secrets: Some(Arc::new(FakeSecrets(Utc::now() + TimeDelta::days(10)))),
        ..Options::default()
    })
    .await;
    let (mut owner, me) = gw.owner().await;
    let me_id = me["id"].as_str().unwrap().to_owned();

    // A plain user with one mailbox of their own.
    owner
        .call(
            "POST",
            "/api/admin/users",
            Some(json!({"email": "u@example.com", "password": "another long secret", "role": "user"})),
        )
        .await;
    let users = owner.call("GET", "/api/admin/users", None).await;
    let user_id = users
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["email"] == "u@example.com")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    {
        let mut m = fake.0.lock().unwrap();
        m.insert("m1".into(), me_id.clone());
        m.insert("m2".into(), me_id.clone());
        m.insert("m3".into(), user_id);
    }

    let rec = &gw.app.metrics;
    for _ in 0..5 {
        rec.upstream_request("m1");
    }
    rec.rate_limited("m1");
    rec.push_latency("m1", TimeDelta::milliseconds(300));
    rec.upstream_request("m3");

    let ov = owner.call("GET", "/api/admin/overview", None).await;
    assert_eq!(ov["scope"], "all", "{ov}");
    assert_eq!(len(&ov["upstreams"]), 3);
    assert_eq!(ov["statusCounts"]["ok"], 2);
    assert_eq!(ov["statusCounts"]["authRequired"], 1);
    assert_eq!(
        todo_kinds(&ov),
        "reauth,oauthSecretExpiring,masterKeyBackup"
    );
    let t = &ov["trend"];
    assert_eq!(t["range"], "24h", "{t}");
    assert_eq!(len(&t["total"]), 24);
    assert_eq!(t["summary"]["requests"], 6);
    assert_eq!(t["summary"]["rateLimited"], 1);
    assert!(!t["summary"]["pushP95Ms"].is_null());
    assert_eq!(len(&t["series"]), 2);

    let ov = owner
        .call("GET", "/api/admin/overview?scope=mine&range=7d", None)
        .await;
    assert_eq!(ov["scope"], "mine");
    assert_eq!(len(&ov["upstreams"]), 2);
    assert_eq!(len(&ov["trend"]["total"]), 7 * 24);
    assert_eq!(ov["trend"]["summary"]["requests"], 5);

    // Confirming the master key backup clears that to-do.
    owner
        .call(
            "POST",
            "/api/admin/system/master-key-backup",
            Some(json!({})),
        )
        .await;
    let ov = owner.call("GET", "/api/admin/overview", None).await;
    assert!(
        !todo_kinds(&ov).contains("masterKeyBackup"),
        "{}",
        todo_kinds(&ov)
    );

    // System page and task center.
    let sys = owner.call("GET", "/api/admin/system", None).await;
    assert_eq!(sys["version"], VERSION, "{sys}");
    assert_eq!(sys["database"]["ok"], true);
    assert_eq!(sys["masterKey"]["version"], 1);
    assert!(!sys["masterKey"]["backupConfirmedAt"].is_null());
    for e in sys["env"].as_array().unwrap() {
        if e["name"] == "GATEWAY_MASTER_KEY" {
            assert_eq!(e["value"], "set");
        }
    }
    let run = owner
        .call(
            "POST",
            "/api/admin/system/tasks/metrics_flush/run",
            Some(json!({})),
        )
        .await;
    assert_eq!(run["ok"], true, "{run}");
    assert_eq!(run["manual"], true);
    let tasks = owner.call("GET", "/api/admin/system/tasks", None).await;
    let names: Vec<&str> = tasks
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "admin_sessions",
            "audit_logs",
            "uploads",
            "upstream_metrics",
            "metrics_flush",
            "push_subscriptions",
            "changelog",
            "submissions"
        ]
    );
    assert!(
        tasks
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "metrics_flush" && !t["lastRun"].is_null()),
        "{tasks}"
    );

    // The plain user sees only their own mailbox and none of the admin to-dos.
    let mut user = gw.admin();
    user.call(
        "POST",
        "/api/admin/login",
        Some(json!({"email": "u@example.com", "password": "another long secret"})),
    )
    .await;
    let pw = user
        .call(
            "POST",
            "/api/admin/app-passwords",
            Some(json!({"name": "Phone"})),
        )
        .await;

    // One EventSource stream: online for the user. It needs a mailbox to open, so it
    // only counts when the JMAP layer accepts it; until then the count is 0.
    let c = JmapClient::new(&gw.base, "u@example.com", pw["password"].as_str().unwrap());
    let stream = c
        .get("/jmap/eventsource?types=*&closeafter=no&ping=0")
        .send()
        .await
        .unwrap();
    let want_online = i64::from(stream.status() == 200);

    let ov = user.call("GET", "/api/admin/overview", None).await;
    assert_eq!(ov["scope"], "mine", "{ov}");
    assert_eq!(len(&ov["upstreams"]), 1);
    assert_eq!(ov["upstreams"][0]["id"], "m3");
    assert_eq!(len(&ov["todos"]), 0);
    assert_eq!(ov["trend"]["summary"]["requests"], 1);
    assert_eq!(ov["onlineClients"], want_online);
    for path in [
        "/api/admin/overview?scope=all",
        "/api/admin/system",
        "/api/admin/system/tasks",
    ] {
        assert_eq!(user.status("GET", path).await, 403, "{path} as user");
    }
    assert_eq!(
        owner.status("GET", "/api/admin/overview?range=1y").await,
        400
    );
    drop(stream);
    gw.close().await;
}

/// The overview lists real upstreams (`service::upstreams`) with their live status.
#[tokio::test]
async fn overview_real_upstreams() {
    let gw = Gateway::start().await;
    let (mut owner, _) = gw.owner().await;
    owner
        .call(
            "PATCH",
            "/api/admin/settings",
            Some(json!({"security.allow_private_networks": true})),
        )
        .await;
    // Nothing listens on port 1: the upstream ends up unreachable.
    let up = owner
        .call(
            "POST",
            "/api/admin/upstreams",
            Some(json!({
                "name": "Local", "email": "me@example.com",
                "imap": {"host": "127.0.0.1", "port": 1, "tls": "plain", "username": "me", "password": "secret"},
                "proxy": {"mode": "none"},
            })),
        )
        .await;
    let id = up["id"].as_str().unwrap().to_owned();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let card = loop {
        let ov = owner.call("GET", "/api/admin/overview", None).await;
        if len(&ov["upstreams"]) == 1 && ov["upstreams"][0]["status"] == UPSTREAM_UNREACHABLE {
            break ov["upstreams"][0].clone();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "overview upstreams: {}",
            ov["upstreams"]
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(card["id"], id.as_str(), "{card}");
    assert_eq!(card["name"], "Local");
    assert_eq!(card["ownerEmail"], OWNER_EMAIL);
    assert!(card["proxy"].is_null());
    assert_eq!(card["lastError"]["code"], 50210);
    assert_eq!(card["lastError"]["msg"], "unreachable");

    // Removing the upstream removes its card.
    owner
        .call("DELETE", &format!("/api/admin/upstreams/{id}"), None)
        .await;
    let ov = owner.call("GET", "/api/admin/overview", None).await;
    assert_eq!(len(&ov["upstreams"]), 0, "{ov}");
    gw.close().await;
}
