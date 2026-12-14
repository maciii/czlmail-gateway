use std::time::Duration;

use serde_json::{Value, json};

use super::testutil::{
    Gateway, JmapClient, OWNER_EMAIL, OWNER_PW, VERSION, http_client, watch_end,
};

#[tokio::test]
async fn end_to_end_setup_app_password_session() {
    let gw = Gateway::start().await;
    let base = gw.base.clone();

    // Owner setup, then an app password for czlmail.
    let (mut adm, _) = gw.owner().await;
    let pw = adm
        .call(
            "POST",
            "/api/admin/app-passwords",
            Some(json!({"name": "Laptop"})),
        )
        .await;
    let (pw_id, password) = (
        pw["id"].as_str().unwrap().to_owned(),
        pw["password"].as_str().unwrap().to_owned(),
    );

    // Valid credentials, but no mailbox yet.
    let c = JmapClient::new(&base, OWNER_EMAIL, &password);
    let res = c.get("/.well-known/jmap").send().await.unwrap();
    assert_eq!(res.status(), 302);
    assert_eq!(res.headers()["location"], format!("{base}/jmap/session"));
    let res = c.get("/jmap/session").send().await.unwrap();
    assert_eq!(res.status(), 403);
    let p: Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(p["type"], "https://czl.net/jmap/gateway/no-upstream");
    assert_eq!(p["code"], 40301);

    // The admin password is never accepted for JMAP.
    let bad = JmapClient::new(&base, OWNER_EMAIL, OWNER_PW);
    assert_eq!(bad.get("/jmap/session").send().await.unwrap().status(), 401);

    // An open EventSource stream ends when its app password is revoked.
    let stream = c
        .get("/jmap/eventsource?types=*&closeafter=no&ping=0")
        .send()
        .await
        .unwrap();
    assert_eq!(stream.status(), 200);
    let ended = watch_end(stream);
    adm.call("DELETE", &format!("/api/admin/app-passwords/{pw_id}"), None)
        .await;
    tokio::time::timeout(Duration::from_secs(3), ended)
        .await
        .expect("eventsource still open after revoking the app password")
        .unwrap();
    assert_eq!(c.get("/jmap/session").send().await.unwrap().status(), 401);

    // Well-known files.
    let raw = http_client()
        .get(format!("{base}/.well-known/czlmail.json"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        raw.contains(&format!(r#""adminUrl":"{base}/admin/""#)),
        "{raw}"
    );
    assert!(raw.contains(&format!(r#""version":"{VERSION}""#)), "{raw}");

    gw.close().await;
}

/// The JMAP routes take bodies past axum's 2 MB default: uploads up to 50 MB, API
/// requests up to 10 MB, answered with the JMAP limit problem beyond.
#[tokio::test]
async fn body_limits_are_jmaps() {
    let gw = Gateway::start().await;
    let (mut adm, _) = gw.owner().await;
    let pw = adm
        .call(
            "POST",
            "/api/admin/app-passwords",
            Some(json!({"name": "Laptop"})),
        )
        .await;
    let c = JmapClient::new(&gw.base, OWNER_EMAIL, pw["password"].as_str().unwrap());

    // 3 MB of JSON whitespace: past axum's default, within maxSizeRequest.
    let mut body = String::from(
        r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{},"c0"]]"#,
    );
    body.push_str(&" ".repeat(3 << 20));
    body.push('}');
    let res = c
        .http
        .post(format!("{}/jmap/api", gw.base))
        .basic_auth(OWNER_EMAIL, Some(&c.password))
        .header("Content-Type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200, "{}", res.text().await.unwrap());

    // Over 10 MB: the JMAP limit problem.
    let big = " ".repeat(10_000_001);
    let res = c
        .http
        .post(format!("{}/jmap/api", gw.base))
        .basic_auth(OWNER_EMAIL, Some(&c.password))
        .header("Content-Type", "application/json")
        .body(big)
        .send()
        .await
        .unwrap();
    let p: Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(p["type"], "urn:ietf:params:jmap:error:limit", "{p}");
    assert_eq!(p["limit"], "maxSizeRequest");

    gw.close().await;
}

/// Unknown paths and methods answer the JSON 404 everywhere outside the JMAP and
/// admin handlers' own answers.
#[tokio::test]
async fn unknown_routes() {
    let gw = Gateway::start().await;
    let http = http_client();
    for (method, path) in [
        ("GET", "/nope"),
        ("POST", "/healthz"),
        ("GET", "/api/admin/nope"),
        ("PUT", "/.well-known/czlmail.json"),
    ] {
        let res = http
            .request(
                reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
                format!("{}{path}", gw.base),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 404, "{method} {path}");
        assert_eq!(
            res.text().await.unwrap(),
            r#"{"code":40400,"data":{},"msg":"not_found"}"#,
            "{method} {path}"
        );
    }
    gw.close().await;
}

/// Shutting down ends open EventSource streams instead of waiting out the grace period.
#[tokio::test]
async fn shutdown_ends_streams() {
    let gw = Gateway::start().await;
    let (mut adm, _) = gw.owner().await;
    let pw = adm
        .call(
            "POST",
            "/api/admin/app-passwords",
            Some(json!({"name": "Laptop"})),
        )
        .await;
    let c = JmapClient::new(&gw.base, OWNER_EMAIL, pw["password"].as_str().unwrap());
    let stream = c
        .get("/jmap/eventsource?types=*&closeafter=no&ping=0")
        .send()
        .await
        .unwrap();
    assert_eq!(stream.status(), 200);
    let ended = watch_end(stream);
    tokio::time::timeout(Duration::from_secs(5), gw.close())
        .await
        .expect("shutdown waited for the open stream");
    ended.await.unwrap();
}
