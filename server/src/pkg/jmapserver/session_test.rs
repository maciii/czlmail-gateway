#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use chrono::{TimeZone, Utc};
use serde_json::{Value, json};

use super::helpers_test::*;
use super::*;

async fn session_json(e: &Env, user: &str) -> Value {
    let r = e.get("/jmap/session", user).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(r.ctype(), "application/json; charset=utf-8");
    serde_json::from_slice(&r.body).unwrap()
}

#[tokio::test]
async fn test_session() {
    let e = new_env(Duration::ZERO);
    let s = session_json(&e, "alice").await;
    assert_eq!(s["apiUrl"], format!("{BASE}/jmap/api"));
    assert_eq!(
        s["downloadUrl"],
        format!("{BASE}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?type={{type}}")
    );
    assert_eq!(s["uploadUrl"], format!("{BASE}/jmap/upload/{{accountId}}/"));
    assert_eq!(
        s["eventSourceUrl"],
        format!("{BASE}/jmap/eventsource?types={{types}}&closeafter={{closeafter}}&ping={{ping}}")
    );
    assert_eq!(s["username"], "alice@example.com");
    assert!(!s["state"].as_str().unwrap().is_empty());
    let core = &s["capabilities"][CORE_CAPABILITY];
    assert_eq!(core["maxCallsInRequest"], 16);
    assert_eq!(core["maxObjectsInGet"], 500);
    assert_eq!(core["maxObjectsInSet"], 500);
    assert_eq!(core["maxSizeUpload"], 50_000_000);
    assert_eq!(core["maxConcurrentRequests"], 4);
    assert_eq!(core["maxSizeRequest"], 10_000_000);
    assert_eq!(s["accounts"].as_object().unwrap().len(), 2);
    assert_eq!(s["accounts"]["a1"]["isPersonal"], true);
    assert_eq!(s["primaryAccounts"][TEST_CAP], "a1");
    let up: UpstreamInfo = serde_json::from_value(
        s["accounts"]["a1"]["accountCapabilities"][UPSTREAM_CAPABILITY].clone(),
    )
    .unwrap();
    assert!(
        up.kind == "imap"
            && up.status == "ok"
            && up.code.is_none()
            && up.reauth_url.is_none()
            && up.initial_sync.is_none(),
        "upstream capability: {up:?}"
    );
    // Nullable members are present as null.
    let raw_up = &s["accounts"]["a1"]["accountCapabilities"][UPSTREAM_CAPABILITY];
    assert_eq!(raw_up["code"], Value::Null);
    assert!(raw_up.as_object().unwrap().contains_key("reauthUrl"));
    assert_eq!(raw_up["statusSince"], "2026-11-26T08:00:00Z");
}

#[tokio::test]
async fn test_session_state_follows_upstream_status() {
    let e = new_env(Duration::ZERO);
    let first = session_json(&e, "alice").await["state"].clone();
    let again = session_json(&e, "alice").await["state"].clone();
    assert_eq!(first, again, "state not stable");
    e.accounts
        .set("usr_alice", alice_session(UPSTREAM_AUTH_REQUIRED));
    let changed = session_json(&e, "alice").await["state"].clone();
    assert_ne!(
        changed, first,
        "state did not change with the upstream status"
    );

    // API responses carry the same sessionState.
    let r = e
        .post(r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{},"0"]]}"#)
        .await;
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["sessionState"], changed);
}

/// The Session state is the same hash earlier versions computed for the same Session,
/// so a client keeps its cache across an upgrade. The value was computed by the former
/// Go implementation for this exact input.
#[tokio::test]
async fn test_session_state_matches_go() {
    let e = new_env(Duration::ZERO);
    e.srv
        .register_capability(
            GATEWAY_CAPABILITY,
            &GatewayInfo {
                version: "2026.12.1".to_string(),
                protocol_version: 1,
                admin_url: format!("{BASE}/admin/"),
            },
        )
        .unwrap();
    e.srv
        .register_capability(MAIL_CAPABILITY, &json!({}))
        .unwrap();
    let mut a1 = BTreeMap::new();
    a1.insert(
        UPSTREAM_CAPABILITY.to_string(),
        raw(&UpstreamInfo {
            kind: "imap".to_string(),
            status: "authRequired".to_string(),
            status_since: Utc.with_ymd_and_hms(2026, 11, 26, 8, 0, 0).unwrap()
                + chrono::Duration::nanoseconds(123_400_000),
            code: Some(40110),
            reauth_url: Some("https://gw.example.com/admin/#/upstreams?a=1&b=<2>".to_string()),
            initial_sync: Some(InitialSync { done: 3, total: 9 }),
        }),
    );
    a1.insert(TEST_CAP.to_string(), raw(&json!({})));
    a1.insert(
        MAIL_CAPABILITY.to_string(),
        raw(&json!({"emailQuerySortOptions": ["receivedAt"], "maxMailboxDepth": null})),
    );
    let mut a2 = BTreeMap::new();
    a2.insert(
        UPSTREAM_CAPABILITY.to_string(),
        raw(&UpstreamInfo {
            kind: "gmail".to_string(),
            status: "ok".to_string(),
            status_since: Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap(),
            code: None,
            reauth_url: None,
            initial_sync: None,
        }),
    );
    let us = UserSession {
        username: "alice@example.com & <co>".to_string(),
        accounts: [
            (
                "a1".to_string(),
                Account {
                    name: "alice@example.com".to_string(),
                    is_personal: true,
                    is_read_only: false,
                    account_capabilities: a1,
                },
            ),
            (
                "a2".to_string(),
                Account {
                    name: "alice@gmail.com".to_string(),
                    is_personal: true,
                    is_read_only: true,
                    account_capabilities: a2,
                },
            ),
        ]
        .into(),
        primary_accounts: [
            (TEST_CAP.to_string(), "a1".to_string()),
            (MAIL_CAPABILITY.to_string(), "a1".to_string()),
        ]
        .into(),
        state: "src-state-7".to_string(),
    };
    e.accounts.set("usr_alice", us);
    assert_eq!(
        session_json(&e, "alice").await["state"],
        "6ef0d9561eb9404ab16ebba5"
    );
}

#[tokio::test]
async fn test_session_no_upstream() {
    let e = new_env(Duration::ZERO);
    let r = e.get("/jmap/session", "bob").await;
    assert!(
        r.status == 403 && r.ctype() == "application/problem+json",
        "got {} {} {}",
        r.status,
        r.ctype(),
        r.text()
    );
    let p = problem_of(&r.body);
    assert!(
        p["type"] == "https://czl.net/jmap/gateway/no-upstream"
            && p["code"] == 40301
            && p["msg"] == "no_upstream"
            && p["adminUrl"] == format!("{BASE}/admin/"),
        "problem: {p}"
    );
}

#[tokio::test]
async fn test_unauthorized() {
    let e = new_env(Duration::ZERO);
    for path in [
        "/jmap/session",
        "/jmap/eventsource",
        "/jmap/download/a1/u1/x",
    ] {
        let req = http::Request::get(path)
            .header(http::header::AUTHORIZATION, basic("alice", "wrong"))
            .body(Body::empty())
            .unwrap();
        let r = e.send(req).await;
        assert!(
            r.status == 401 && !r.header("www-authenticate").is_empty(),
            "{path}: {} {:?}",
            r.status,
            r.headers
        );
    }
    assert_eq!(e.get("/jmap/session", "").await.status, 401);
}

#[tokio::test]
async fn test_well_known_redirect() {
    let e = new_env(Duration::ZERO);
    let r = e.get("/.well-known/jmap", "").await;
    assert_eq!(r.status, 302);
    assert_eq!(r.header("location"), format!("{BASE}/jmap/session"));
}

struct LimitedAuth;

impl Authenticator for LimitedAuth {
    fn authenticate<'a>(
        &'a self,
        _req: &'a http::request::Parts,
    ) -> BoxFuture<'a, Result<Authenticated, AuthError>> {
        Box::pin(async { Err(AuthError::RetryAfter(42)) })
    }
}

#[tokio::test]
async fn test_rate_limited_auth_is_429() {
    let e = new_env(Duration::ZERO);
    let dir = tempfile::tempdir().unwrap();
    let srv = Server::new(Options {
        base_url: BASE.to_string(),
        data_dir: dir.path().to_path_buf(),
        auth: Arc::new(LimitedAuth),
        accounts: Arc::clone(&e.accounts) as Arc<dyn AccountSource>,
        trace_id: None,
        push_debounce: Duration::ZERO,
    })
    .unwrap();
    let r = send(
        &srv.router(),
        http::Request::get("/jmap/session")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert!(
        r.status == 429 && r.header("retry-after") == "42" && problem_of(&r.body)["code"] == 42900,
        "{} {:?} {}",
        r.status,
        r.headers,
        r.text()
    );
}
