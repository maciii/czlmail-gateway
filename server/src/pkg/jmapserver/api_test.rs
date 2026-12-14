#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::helpers_test::*;
use super::*;

#[tokio::test]
async fn test_core_echo() {
    let e = new_env(Duration::ZERO);
    let r = e
        .post(r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{"hello":"world"},"0"]]}"#)
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    let inv = responses(&r.body);
    assert_eq!(inv.len(), 1);
    assert_eq!(inv[0].name, "Core/echo");
    assert_eq!(inv[0].call_id, "0");
    assert_eq!(inv[0].args, json!({"hello": "world"}));
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert!(
        !v["sessionState"].as_str().unwrap().is_empty(),
        "no sessionState"
    );
    assert!(v.get("createdIds").is_none());
}

/// Adds Test/list returning a fixed result and Test/echo returning its arguments.
fn register_list(srv: &Server) {
    srv.register("Test/list", TEST_CAP, |call: Call| async move {
        #[derive(serde::Deserialize)]
        struct Args {
            #[serde(rename = "accountId", default)]
            account_id: String,
        }
        let args: Args = call.decode()?;
        call.account(&args.account_id)?;
        Ok(json!({
            "accountId": args.account_id,
            "ids": ["m1", "m2"],
            "list": [
                {"id": "m1", "threadId": "t1", "keywords": ["$seen", "$flagged"]},
                {"id": "m2", "threadId": "t2", "keywords": ["$draft"]},
            ],
        }))
    });
    srv.register(
        "Test/echo",
        TEST_CAP,
        |call: Call| async move { Ok(call.args) },
    );
}

#[tokio::test]
async fn test_result_references() {
    let e = new_env(Duration::ZERO);
    register_list(&e.srv);
    let r = e
        .post(
            r##"{"using":["urn:ietf:params:jmap:core","urn:test"],"methodCalls":[
		["Test/list",{"accountId":"a1"},"c0"],
		["Test/echo",{"#ids":{"resultOf":"c0","name":"Test/list","path":"/ids"},
		              "#threads":{"resultOf":"c0","name":"Test/list","path":"/list/*/threadId"},
		              "#keywords":{"resultOf":"c0","name":"Test/list","path":"/list/*/keywords"},
		              "#first":{"resultOf":"c0","name":"Test/list","path":"/list/0/id"}},"c1"],
		["Test/echo",{"#x":{"resultOf":"c0","name":"Test/get","path":"/ids"}},"c2"],
		["Test/echo",{"#x":{"resultOf":"c0","name":"Test/list","path":"/nope"}},"c3"],
		["Test/echo",{"x":1,"#x":{"resultOf":"c0","name":"Test/list","path":"/ids"}},"c4"],
		["Test/echo",{"#x":{"resultOf":"missing","name":"Test/list","path":"/ids"}},"c5"]
	]}"##,
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    let inv = responses(&r.body);
    assert_eq!(
        serde_json::to_string(&inv[1].args).unwrap(),
        r#"{"first":"m1","ids":["m1","m2"],"keywords":["$seen","$flagged","$draft"],"threads":["t1","t2"]}"#
    );
    for (i, typ) in [
        (2, "invalidResultReference"),
        (3, "invalidResultReference"),
        (4, "invalidArguments"),
        (5, "invalidResultReference"),
    ] {
        assert!(
            inv[i].name == "error" && inv[i].args["type"] == typ,
            "call {i}: {} {}, want {typ}",
            inv[i].name,
            inv[i].args
        );
    }
}

#[tokio::test]
async fn test_method_errors() {
    let e = new_env(Duration::ZERO);
    register_list(&e.srv);
    e.srv
        .register("Test/upstream", TEST_CAP, |_call: Call| async move {
            Err(MethodError::server_unavailable(&UpstreamError {
                status: UPSTREAM_UNREACHABLE.to_string(),
                code: CODE_UPSTREAM_UNREACHABLE,
            })
            .into())
        });
    e.srv
        .register("Test/crash", TEST_CAP, |_call: Call| async move {
            Err(CallError::internal("upstream said: secret detail"))
        });
    let r = e
        .post(
            r#"{"using":["urn:ietf:params:jmap:core","urn:test"],"methodCalls":[
		["Nope/get",{},"0"],
		["Test/list",{"accountId":"zz"},"1"],
		["Test/upstream",{},"2"],
		["Test/crash",{},"3"],
		["Test/list",{"accountId":5},"4"]
	]}"#,
        )
        .await;
    let inv = responses(&r.body);
    assert_eq!(inv.len(), 5, "{}", r.text());
    for (i, typ) in [
        "unknownMethod",
        "accountNotFound",
        "serverUnavailable",
        "serverFail",
        "invalidArguments",
    ]
    .iter()
    .enumerate()
    {
        assert!(
            inv[i].name == "error"
                && inv[i].args["type"] == *typ
                && inv[i].call_id == i.to_string(),
            "call {i}: {} {}, want {typ}",
            inv[i].name,
            inv[i].args
        );
    }
    assert_eq!(
        inv[2].args["czlUpstream"],
        json!({"status": "unreachable", "code": 50210})
    );
    assert!(
        !r.text().contains("secret"),
        "internal error text leaked to the client"
    );

    // A registered method whose capability is not in `using` is unknown.
    let r = e
        .post(r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Test/echo",{},"0"]]}"#)
        .await;
    assert_eq!(responses(&r.body)[0].args["type"], "unknownMethod");
}

#[tokio::test]
async fn test_request_level_errors() {
    let e = new_env(Duration::ZERO);
    let calls: Vec<String> = (0..17)
        .map(|i| format!(r#"["Core/echo",{{}},"{i}"]"#))
        .collect();
    let cases: Vec<(&str, String, &str, &str, i64)> = vec![
        (
            "unknown capability",
            r#"{"using":["urn:ietf:params:jmap:core","urn:nope"],"methodCalls":[]}"#.into(),
            "urn:ietf:params:jmap:error:unknownCapability",
            "",
            40022,
        ),
        (
            "not json",
            r#"{"using":"#.into(),
            "urn:ietf:params:jmap:error:notJSON",
            "",
            40020,
        ),
        (
            "not request",
            r#"{"using":["urn:ietf:params:jmap:core"]}"#.into(),
            "urn:ietf:params:jmap:error:notRequest",
            "",
            40021,
        ),
        (
            "bad invocation",
            r#"{"using":[],"methodCalls":[["Core/echo",[],"0"]]}"#.into(),
            "urn:ietf:params:jmap:error:notRequest",
            "",
            40021,
        ),
        (
            "too many calls",
            format!(
                r#"{{"using":["urn:ietf:params:jmap:core"],"methodCalls":[{}]}}"#,
                calls.join(",")
            ),
            "urn:ietf:params:jmap:error:limit",
            "maxCallsInRequest",
            40023,
        ),
        (
            "too large",
            format!(
                r#"{{"using":["urn:ietf:params:jmap:core"],"methodCalls":[],"pad":"{}"}}"#,
                "x".repeat(MAX_SIZE_REQUEST)
            ),
            "urn:ietf:params:jmap:error:limit",
            "maxSizeRequest",
            40023,
        ),
    ];
    for (name, body, typ, limit, code) in cases {
        let r = e.post(body).await;
        assert!(
            r.status == 400 && r.ctype() == "application/problem+json",
            "{name}: {} {}",
            r.status,
            r.ctype()
        );
        let p = problem_of(&r.body);
        assert!(
            p["type"] == typ && p["code"] == code && (limit.is_empty() || p["limit"] == limit),
            "{name}: {p}"
        );
    }
}

#[tokio::test]
async fn test_concurrent_request_limit() {
    let logs = LogBuffer::default();
    let _guard = logs.capture();
    let e = new_env(Duration::ZERO);
    let (entered_tx, mut entered) = mpsc::channel::<()>(8);
    let (release_tx, _) = tokio::sync::broadcast::channel::<()>(1);
    let release = release_tx.clone();
    e.srv.register("Test/block", TEST_CAP, move |_call: Call| {
        let entered = entered_tx.clone();
        let mut release = release.subscribe();
        async move {
            entered.send(()).await.unwrap();
            let _ = release.recv().await;
            Ok(json!({}))
        }
    });
    const BLOCK: &str = r#"{"using":["urn:ietf:params:jmap:core","urn:test"],"methodCalls":[["Test/block",{},"0"]]}"#;
    let mut tasks = Vec::new();
    for _ in 0..MAX_CONCURRENT_REQUESTS {
        let router = e.router.clone();
        tasks.push(tokio::spawn(async move {
            let req = http::Request::post("/jmap/api")
                .header(http::header::AUTHORIZATION, basic("alice", "pwalice"))
                .body(axum::body::Body::from(BLOCK))
                .unwrap();
            send(&router, req).await
        }));
        entered.recv().await.unwrap();
    }
    let r = e.post(BLOCK).await;
    release_tx.send(()).unwrap();
    for t in tasks {
        t.await.unwrap();
    }
    let p = problem_of(&r.body);
    assert!(
        r.status == 400 && p["limit"] == "maxConcurrentRequests",
        "fifth request: {} {}",
        r.status,
        r.text()
    );
    // The refusal is in the log with its cause, not only as a request line.
    assert!(
        logs.logged(
            &json!({"message": "jmap problem", "status": 400, "code": 40023,
            "limit": "maxConcurrentRequests", "path": "/jmap/api"})
        ),
        "limit problem not logged:\n{}",
        logs.text()
    );
    // Slots are released afterwards.
    let r = e
        .post(r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{},"0"]]}"#)
        .await;
    assert_eq!(r.status, 200, "after release: {}", r.text());
}

#[tokio::test]
async fn test_created_ids_and_implicit_responses() {
    let e = new_env(Duration::ZERO);
    e.srv
        .register("Test/set", TEST_CAP, |call: Call| async move {
            call.set_created_id("k1", "m9");
            call.add_response("Test/implicit", json!({"updated": ["m9"]}));
            Ok(json!({"created": {"k1": {"id": "m9"}}}))
        });
    let r = e
        .post(r#"{"using":["urn:ietf:params:jmap:core","urn:test"],"createdIds":{"k0":"m0"},"methodCalls":[["Test/set",{},"s"]]}"#)
        .await;
    let inv = responses(&r.body);
    assert!(
        inv.len() == 2
            && inv[0].name == "Test/set"
            && inv[1].name == "Test/implicit"
            && inv[1].call_id == "s",
        "responses: {}",
        r.text()
    );
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["createdIds"], json!({"k0": "m0", "k1": "m9"}));
}

/// A client hanging up must not stop a method halfway: the method runs to the
/// end, keeps its concurrency slot until then, and close() waits for it.
#[tokio::test]
async fn test_method_runs_on_after_client_hangs_up() {
    let e = new_env(Duration::ZERO);
    let (entered_tx, mut entered) = mpsc::channel::<()>(1);
    let gate = Arc::new(tokio::sync::Notify::new());
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (g, d) = (Arc::clone(&gate), Arc::clone(&done));
    e.srv.register("Test/write", TEST_CAP, move |_call: Call| {
        let (entered, g, d) = (entered_tx.clone(), Arc::clone(&g), Arc::clone(&d));
        async move {
            entered.send(()).await.unwrap();
            g.notified().await;
            d.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(json!({}))
        }
    });
    const WRITE: &str = r#"{"using":["urn:ietf:params:jmap:core","urn:test"],"methodCalls":[["Test/write",{},"0"]]}"#;
    let req = http::Request::post("/jmap/api")
        .header(http::header::AUTHORIZATION, basic("alice", "pwalice"))
        .body(axum::body::Body::from(WRITE))
        .unwrap();
    let client = tokio::spawn(tower::ServiceExt::oneshot(e.router.clone(), req));
    entered.recv().await.unwrap();
    // The client goes away: hyper drops the handler future.
    client.abort();
    let _ = client.await;

    // The orphaned request still holds its slot.
    for _ in 1..MAX_CONCURRENT_REQUESTS {
        std::mem::forget(e.srv.reqs.acquire("usr_alice").unwrap());
    }
    assert!(
        e.srv.reqs.acquire("usr_alice").is_none(),
        "slot released before the method finished"
    );

    let srv = Arc::clone(&e.srv);
    let closing = tokio::spawn(async move { srv.close().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!closing.is_finished(), "close did not wait for the request");
    gate.notify_one();
    tokio::time::timeout(Duration::from_secs(5), closing)
        .await
        .expect("close waits")
        .unwrap();
    assert!(
        done.load(std::sync::atomic::Ordering::SeqCst),
        "method stopped when the client hung up"
    );
}
