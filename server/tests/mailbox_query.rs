#![cfg(feature = "offline-protocol")]
use czlmail_gateway::protocol::{AppPasswords, Authenticator, Identity, ReadGateway, Status};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
};

struct Auth;
impl Authenticator for Auth {
    fn authenticate(&self, _: &http::Request<Vec<u8>>, _: AppPasswords<'_>) -> Identity {
        Identity::Verified("demo".into())
    }
}

fn checked_wire(mode: &str, count: usize) -> Value {
    let mut child = Command::new("go")
        .args([
            "run",
            "-mod=readonly",
            "-buildvcs=false",
            "./tests/testdata",
            mode,
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("GOPROXY", "off")
        .env("GOTOOLCHAIN", "local")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let fixture: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
    let root = Path::new(fixture["root"].as_str().unwrap());
    let paths = [
        root.join("gateway.sqlite"),
        root.join("upstreams/test_A-1.sqlite"),
    ];
    let original = paths.each_ref().map(|p| fs::read(p).unwrap());
    let cases = fixture["wire"].as_array().unwrap();
    assert_eq!(cases.len(), count);
    for _ in 0..2 {
        let mut gateway = ReadGateway::open(root, "https://local.invalid/base", Auth).unwrap();
        gateway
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
        for (i, c) in cases.iter().enumerate() {
            let request = http::Request::post("/jmap/api")
                .body(c["input"].as_str().unwrap().as_bytes().to_vec())
                .unwrap();
            let response = gateway.route(request).unwrap();
            assert_eq!(response.status(), 200);
            let expected = c["response"]["methodResponses"].as_array().unwrap();
            let got = response.body()["methodResponses"].as_array().unwrap();
            assert_eq!(got.len(), expected.len());
            for (n, (a, b)) in got.iter().zip(expected).enumerate() {
                assert_eq!(a, b, "case {i}, call {n}");
            }
            assert_eq!(response.body(), &c["response"], "case {i}");
            let headers = c["headers"].as_object().unwrap();
            assert_eq!(response.headers().len(), headers.len(), "case {i}");
            for (name, values) in headers {
                assert_eq!(
                    response.headers()[name].to_str().unwrap(),
                    values[0].as_str().unwrap(),
                    "case {i}"
                );
            }
        }
        if mode == "email-query" {
            let input = json!({"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Email/query",{"accountId":"test_A-1","filter":{"body":"synthetic"}},"provider"]]});
            let req = http::Request::post("/jmap/api")
                .body(serde_json::to_vec(&input).unwrap())
                .unwrap();
            let response = gateway.route(req).unwrap();
            assert_eq!(
                response.body()["methodResponses"][0][1]["type"],
                "unsupportedFilter"
            );
        }
        drop(gateway);
        for (i, path) in paths.iter().enumerate() {
            assert!(fs::read(path).unwrap() == original[i]);
        }
    }
    child.stdin.take().unwrap().write_all(b"reopen\n").unwrap();
    assert_eq!(lines.next().unwrap().unwrap(), "rollback-ok");
    assert!(child.wait().unwrap().success());
    fixture["wire"].clone()
}

#[test]
fn go_mailbox_queries_use_the_same_authenticated_catalog_and_index() {
    let cases = checked_wire("mailbox-query", 4);
    let batch = &cases[3]["response"]["methodResponses"];
    assert_eq!(batch[0][1]["ids"], json!(["bin", "trash", "m1"]));
    assert_eq!(batch[2][1]["type"], "cannotCalculateChanges");
}

#[test]
fn go_thread_reads_with_changes_and_follow_on_metadata() {
    let cases = checked_wire("thread-get", 3);
    let grouped = &cases[0]["response"]["methodResponses"];
    let results = &grouped[0][1];
    assert_eq!(
        results["list"][0],
        json!({"id":"t1","emailIds":["a-equal","b-equal","c-final"]})
    );
    assert_eq!(results["list"][1]["id"], "thread-other");
    assert_eq!(
        results["notFound"],
        json!(["thread-orphan", "", "#knownThread"])
    );
    let members = grouped[1][1]["list"].as_array().unwrap();
    assert_eq!(
        members
            .iter()
            .map(|m| m["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["a-equal", "b-equal", "c-final"]
    );
    assert_eq!(members[0]["threadId"], "t1");
    assert_eq!(grouped[2][1]["list"], json!([{"id":"t1"}]));
    let limits = &cases[1]["response"]["methodResponses"];
    assert_eq!(limits[0][1]["notFound"].as_array().unwrap().len(), 499);
    assert_eq!(limits[1][1]["type"], "requestTooLarge");
    assert_eq!(limits[6][1]["type"], "invalidArguments");
    let changes = &cases[2]["response"]["methodResponses"];
    assert_eq!(changes[0][0], "Thread/changes");
    assert_eq!(changes[1][0], "Thread/get");
    assert_eq!(changes[2][0], "Thread/get");
}

#[test]
fn go_local_email_queries_cover_index_filters_and_pages() {
    let cases = checked_wire("email-query", 3);
    let first = &cases[0]["response"]["methodResponses"];
    assert_eq!(first[1][1]["position"], 100);
    assert!(first[1][1].get("total").is_none());
    assert_eq!(first[2][1]["position"], first[2][1]["total"]);
    let filtered = &cases[1]["response"]["methodResponses"];
    assert_eq!(filtered[0][1]["ids"], json!(["b-equal", "a-equal"]));
    let last = &cases[2]["response"]["methodResponses"];
    assert_eq!(last[0][1]["ids"], json!(["b-equal"]));
    assert_eq!(last[1][1]["list"][0]["threadId"], "t1");
    assert_eq!(last[2][1]["type"], "cannotCalculateChanges");
}

#[test]
fn go_admin_reads_share_main_store_without_jmap_basic() {
    use czlmail_gateway::protocol::{AdminSession, AdminSessionPort};
    struct Port;
    impl AdminSessionPort for Port {
        fn resolve(&self, req: &http::Request<Vec<u8>>) -> AdminSession {
            match req.extensions().get::<String>().map(String::as_str) {
                Some("demo") => AdminSession::VerifiedUser("demo".into()),
                Some("other") => AdminSession::VerifiedUser("other".into()),
                Some("store") => AdminSession::StoreFailure,
                _ => AdminSession::Denied,
            }
        }
    }
    let mut child = Command::new("go")
        .args([
            "run",
            "-mod=readonly",
            "-buildvcs=false",
            "./tests/testdata",
            "admin-reads",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("GOPROXY", "off")
        .env("GOTOOLCHAIN", "local")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let fixture: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
    let root = Path::new(fixture["root"].as_str().unwrap());
    let path = root.join("gateway.sqlite");
    let bytes = fs::read(&path).unwrap();
    let mut gateway = ReadGateway::open(root, "https://local.invalid/base", Auth).unwrap();
    let me = || http::Request::get("/api/admin/me").body(vec![]).unwrap();
    assert!(gateway.route(me()).is_none());
    gateway.install_admin_reads(Port);
    assert_eq!(gateway.route(me()).unwrap().status(), 401);
    let cases = fixture["wire"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    for c in cases {
        let req = http::Request::get(c["path"].as_str().unwrap())
            .extension(c["case"].as_str().unwrap().to_owned())
            .body(vec![])
            .unwrap();
        let res = gateway.route(req).unwrap();
        assert_eq!(
            u64::from(res.status().as_u16()),
            c["status"].as_u64().unwrap()
        );
        assert_eq!(res.body(), &c["body"]);
        let headers = c["headers"].as_object().unwrap();
        assert_eq!(res.headers().len(), headers.len());
        for (name, v) in headers {
            assert_eq!(
                res.headers()[name].to_str().unwrap(),
                v[0].as_str().unwrap()
            );
        }
    }
    assert_eq!(cases[3]["body"]["data"][0]["id"], "device-new");
    assert_eq!(cases[4]["body"]["data"], json!([]));
    assert!(
        gateway
            .route(
                http::Request::post("/api/admin/app-passwords")
                    .body(vec![])
                    .unwrap()
            )
            .is_none()
    );
    drop(gateway);
    assert!(fs::read(path).unwrap() == bytes);
    child.stdin.take().unwrap().write_all(b"reopen\n").unwrap();
    assert_eq!(lines.next().unwrap().unwrap(), "rollback-ok");
    assert!(child.wait().unwrap().success());
}
