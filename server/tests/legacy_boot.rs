#![cfg(feature = "offline-protocol")]
use czlmail_gateway::protocol::{
    AppPasswords, Application, Authenticator, Identity, PlainSections, Status,
};
use http::{Request, header};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
};

struct LocalIdentity;
impl Authenticator for LocalIdentity {
    fn authenticate(&self, _: &Request<Vec<u8>>, _: AppPasswords<'_>) -> Identity {
        Identity::Verified("demo".into())
    }
}

#[test]
fn original_client_boots_and_reads_inbox_on_one_owned_app() {
    let mut child = Command::new("go")
        .args([
            "run",
            "-mod=readonly",
            "-buildvcs=false",
            "./tests/testdata",
            "boot-inbox",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("GOPROXY", "off")
        .env("GOTOOLCHAIN", "local")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let corpus: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
    let root = Path::new(corpus["root"].as_str().unwrap());
    let paths = [
        root.join("gateway.sqlite"),
        root.join("upstreams/test_A-1.sqlite"),
    ];
    let bytes = paths.each_ref().map(|p| fs::read(p).unwrap());
    let mut app = Application::open(
        root,
        "https://local.invalid/base",
        "fixture-boot-v1",
        LocalIdentity,
    )
    .unwrap();
    app.admit_runner(
        "test_A-1",
        Status {
            state: "".into(),
            since_utc: "0001-01-01T00:00:00Z".into(),
            code: 0,
            progress: None,
        },
    )
    .unwrap();
    let mut sections = PlainSections::default();
    assert!(sections.insert("test_A-1", "boot-email", "1", "A\u{e9}\u{4e2d}Z".into()));
    assert!(sections.insert("test_A-1", "boot-mixed", "1.1", "A\u{e9}\u{4e2d}Z".into()));
    app.install_offline_plain_sections(sections);
    let stages = corpus["wire"].as_array().unwrap();
    assert_eq!(stages.len(), 8);
    let mut inbox_id = String::new();
    let mut cursors = None;
    for (i, s) in stages.iter().enumerate() {
        let mut raw = s["request"].as_str().unwrap().as_bytes().to_vec();
        if i == 5 {
            let mut inbound: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(
                inbound["methodCalls"][0][1]["filter"]["inMailbox"],
                inbox_id
            );
            inbound["methodCalls"][0][1]["filter"]["inMailbox"] = json!(inbox_id);
            raw = serde_json::to_vec(&inbound).unwrap();
        }
        let request = Request::builder()
            .uri(s["path"].as_str().unwrap())
            .method(s["method"].as_str().unwrap())
            .body(raw)
            .unwrap();
        let response = app.route(request).unwrap();
        assert_eq!(
            response.status().as_u16() as u64,
            s["status"].as_u64().unwrap(),
            "step {i}"
        );
        for (key, field) in [
            (header::CONTENT_TYPE, "content_type"),
            (header::CACHE_CONTROL, "cache_control"),
            (header::LOCATION, "location"),
        ] {
            assert_eq!(
                response
                    .headers()
                    .get(key)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default(),
                s[field].as_str().unwrap(),
                "step {i}"
            );
        }
        let body = if response.status().as_u16() == 302 {
            json!(std::str::from_utf8(response.body()).unwrap())
        } else {
            serde_json::from_slice(response.body()).unwrap()
        };
        assert_eq!(body, s["body"], "step {i}");
        if i == 4 {
            inbox_id = body["methodResponses"][0][1]["ids"][0]
                .as_str()
                .unwrap()
                .to_owned();
        }
        if i == 6 {
            let calls = &body["methodResponses"];
            assert_eq!(
                calls[0][1]["list"][0]["bodyValues"]["1"]["value"],
                "A\u{e9}"
            );
            assert_eq!(
                calls[0][1]["list"][0]["bodyValues"]["1"]["isTruncated"],
                true
            );
            assert_eq!(
                calls[1][1]["list"][0]["bodyValues"]["1"]["value"],
                "A\u{e9}\u{4e2d}Z"
            );
            assert_eq!(calls[2][1]["list"][0]["bodyValues"], json!({}));
        }
        if i == 7 {
            let calls = &body["methodResponses"];
            let meta = &calls[0][1]["list"][0];
            assert!(meta.get("bodyValues").is_none());
            assert_eq!(meta["textBody"][0]["partId"], "1.1");
            assert_eq!(meta["htmlBody"][0]["partId"], "1.2");
            assert_eq!(meta["attachments"][0]["name"], "fixture.pdf");
            assert_eq!(meta["attachments"][0]["size"], 58);
            assert_eq!(
                meta["attachments"][0]["cid"],
                "fixture-part@example.invalid"
            );
            assert_eq!(
                meta["bodyStructure"]["subParts"][0]["subParts"][1]["type"],
                "text/html"
            );
            let values = &calls[1][1]["list"][0]["bodyValues"];
            assert_eq!(values["1.1"]["value"], "A\u{e9}");
            assert!(values.get("1.2").is_none());
            assert!(values.get("2").is_none());
        }
        if i == 5 {
            assert_eq!(body["methodResponses"][0][1]["ids"][0], "boot-email");
            assert_eq!(
                body["methodResponses"][2][1]["list"][0]["id"],
                "boot-thread"
            );
            assert_eq!(body["methodResponses"][3][1]["list"][0]["size"], 77);
            cursors = Some((
                body["methodResponses"][1][1]["state"].clone(),
                body["methodResponses"][2][1]["state"].clone(),
            ));
        }
    }
    assert!(
        app.route(Request::post("/jmap/upload/test_A-1").body(vec![]).unwrap())
            .is_none()
    );
    drop(app);
    for (i, path) in paths.iter().enumerate() {
        assert!(fs::read(path).unwrap() == bytes[i]);
    }
    let mut input = child.stdin.take().unwrap();
    input.write_all(b"advance\n").unwrap();
    let after: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
    let post = &after[8];
    let committed = paths.each_ref().map(|p| fs::read(p).unwrap());
    assert!(bytes[1] != committed[1]);
    let mut restarted = Application::open(
        root,
        "https://local.invalid/base",
        "fixture-boot-v1",
        LocalIdentity,
    )
    .unwrap();
    restarted
        .admit_runner(
            "test_A-1",
            Status {
                state: "".into(),
                since_utc: "0001-01-01T00:00:00Z".into(),
                code: 0,
                progress: None,
            },
        )
        .unwrap();
    let (email, thread) = cursors.unwrap();
    let mut delta: Value = serde_json::from_str(post["request"].as_str().unwrap()).unwrap();
    assert_eq!(delta["methodCalls"][0][1]["sinceState"], email);
    assert_eq!(delta["methodCalls"][1][1]["sinceState"], thread);
    delta["methodCalls"][0][1]["sinceState"] = email;
    delta["methodCalls"][1][1]["sinceState"] = thread;
    let replay = restarted
        .route(
            Request::post("/jmap/api")
                .body(serde_json::to_vec(&delta).unwrap())
                .unwrap(),
        )
        .unwrap();
    assert_eq!(
        u64::from(replay.status().as_u16()),
        post["status"].as_u64().unwrap()
    );
    let body: Value = serde_json::from_slice(replay.body()).unwrap();
    assert_eq!(body, post["body"]);
    let calls = &body["methodResponses"];
    assert_eq!(calls[0][1]["created"], json!(["boot-reply"]));
    assert_eq!(calls[0][1]["updated"], json!(["boot-email"]));
    assert_eq!(calls[1][1]["updated"], json!(["boot-thread"]));
    let objects = calls[3][1]["list"].as_array().unwrap();
    let reply = objects.iter().find(|o| o["id"] == "boot-reply").unwrap();
    assert_eq!(reply["receivedAt"], "2026-12-14T08:01:00Z");
    assert_eq!(reply["sentAt"], "2026-12-14T16:00:00+08:00");
    assert_eq!(reply["to"][0]["name"], Value::Null);
    assert_eq!(calls[4][1]["created"], json!([]));
    assert_eq!(calls[4][1]["newState"], calls[0][1]["newState"]);
    drop(restarted);
    for (i, path) in paths.iter().enumerate() {
        assert!(fs::read(path).unwrap() == committed[i]);
    }
    input.write_all(b"reopen\n").unwrap();
    assert_eq!(lines.next().unwrap().unwrap(), "rollback-ok");
    assert!(child.wait().unwrap().success());
}
