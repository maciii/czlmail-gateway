//! Cross-runtime oracle. All paths come from a new temporary Go fixture,
//! never from the deployed gateway's environment.
use czlmail_gateway::mailindex::{Error, Index, Object};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

#[test]
fn read_go_index_restart_and_return_to_go() {
    let mut child = Command::new("go")
        .args([
            "run",
            "-mod=readonly",
            "-buildvcs=false",
            "./tests/testdata",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("GOPROXY", "off")
        .env("GOTOOLCHAIN", "local")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("Go 1.26 and the original module cache are required");

    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let fixture: Value =
        serde_json::from_str(&lines.next().expect("Go fixture failed").unwrap()).unwrap();
    let root = Path::new(fixture["root"].as_str().unwrap());
    let files = [
        root.join("gateway.sqlite"),
        root.join("upstreams/test_A-1.sqlite"),
    ];
    let original = files.each_ref().map(|p| fs::read(p).unwrap());
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 180);
    let mut successes = 0;
    for _ in 0..2 {
        let mut index = Index::open(root, "test_A-1").unwrap();
        for case in cases {
            let name = case["object"].as_str().unwrap();
            let object = match name {
                "Email" => Object::Email,
                "Mailbox" => Object::Mailbox,
                "Thread" => Object::Thread,
                _ => panic!("unknown object"),
            };
            let args = &case["args"];
            let result = index.changes(
                object,
                args["sinceState"].as_str().unwrap(),
                args["maxChanges"].as_i64(),
            );
            let got = match result {
                Ok(value) => {
                    successes += 1;
                    json!([format!("{name}/changes"), value, "c1"])
                }
                Err(err) => json!(["error", err.method_error(), "c1"]),
            };
            assert_eq!(got, case["response"], "{name} {args}");
        }
        drop(index);
        #[cfg(feature = "offline-protocol")]
        compare_http(root, &fixture);
        #[cfg(feature = "offline-protocol")]
        compare_catalog(root, &fixture);
        for (i, path) in files.iter().enumerate() {
            assert!(fs::read(path).unwrap() == original[i], "database changed");
        }
    }
    assert_eq!(successes, 140); // 70 successes and 110 method errors per pass.
    for invalid in ["", "../other", "a.b", "账户", &"x".repeat(65)] {
        assert!(matches!(
            Index::open(root, invalid),
            Err(Error::InvalidAccount)
        ));
    }
    assert!(Index::open(root, "missing").is_err());
    assert!(!root.join("upstreams/missing.sqlite").exists());
    child.stdin.take().unwrap().write_all(b"reopen\n").unwrap();
    assert_eq!(lines.next().unwrap().unwrap(), "rollback-ok");
    assert!(child.wait().unwrap().success());
}

#[cfg(feature = "offline-protocol")]
fn compare_http(root: &Path, fixture: &Value) {
    use czlmail_gateway::protocol::{Fixture, Scenario};
    let vectors = fixture["wire"].as_array().unwrap();
    assert_eq!(vectors.len(), 24);
    for vector in vectors {
        let scenario = match vector["scenario"].as_str().unwrap() {
            "mailbox" => Scenario::Mailbox,
            "empty" => Scenario::Empty,
            "rejected" => Scenario::Rejected,
            "throttled" => Scenario::Throttled(13),
            _ => panic!("unexpected scenario"),
        };
        let mut adapter = Fixture::new(root, scenario).unwrap();
        let input = vector["input"].as_str().unwrap();
        let (method, path) = if input.is_empty() {
            ("GET", "/jmap/session")
        } else {
            ("POST", "/jmap/api")
        };
        let request = http::Request::builder()
            .method(method)
            .uri(path)
            .body(input.as_bytes().to_vec())
            .unwrap();
        let result = adapter.route(request).unwrap();
        assert_eq!(
            result.status().as_u16(),
            vector["status"].as_u64().unwrap() as u16,
            "{input}"
        );
        let headers = vector["headers"].as_object().unwrap();
        assert_eq!(result.headers().len(), headers.len());
        for (name, values) in headers {
            assert_eq!(
                result.headers()[name].to_str().unwrap(),
                values[0].as_str().unwrap()
            );
        }
        assert_eq!(result.body(), &vector["result"], "{input}");
    }
}

#[cfg(feature = "offline-protocol")]
fn compare_catalog(root: &Path, fixture: &Value) {
    use czlmail_gateway::protocol::{AppPasswords, Authenticator, Identity, ReadGateway, Status};
    struct Ports;
    impl Authenticator for Ports {
        fn authenticate(&self, _: &http::Request<Vec<u8>>, _: AppPasswords<'_>) -> Identity {
            Identity::Verified("demo".into())
        }
    }
    let vectors = fixture["catalog"].as_array().unwrap();
    assert_eq!(vectors.len(), 3);
    for v in vectors {
        let running = v["running"].as_bool().unwrap();
        let mut gateway = ReadGateway::open(root, "https://local.invalid/base", Ports).unwrap();
        if running {
            gateway
                .admit_runner(
                    "test_A-1",
                    Status {
                        state: "syncing".into(),
                        since_utc: "2026-03-01T17:02:03.123456789Z".into(),
                        code: 0,
                        progress: None,
                    },
                )
                .unwrap();
        }
        let body = v["input"].as_str().unwrap();
        let request = if body.is_empty() {
            http::Request::get("/jmap/session")
        } else {
            http::Request::post("/jmap/api")
        };
        let response = gateway
            .route(request.body(body.as_bytes().to_vec()).unwrap())
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.body(), &v["result"]);
        let headers = v["headers"].as_object().unwrap();
        assert_eq!(response.headers().len(), headers.len());
        for (name, values) in headers {
            assert_eq!(
                response.headers()[name].to_str().unwrap(),
                values[0].as_str().unwrap()
            )
        }
        if body.is_empty() {
            assert_eq!(
                response.body()["accounts"]["test_A-1"]["accountCapabilities"]["https://czl.net/jmap/upstream"]
                    ["statusSince"],
                "2026-03-01T17:02:03.123456789Z"
            );
        }
        if !running {
            assert_eq!(
                response.body()["methodResponses"][0][1]["czlUpstream"],
                json!({"status":"unreachable","code":50210})
            );
        } else if !body.is_empty() {
            let rows = &response.body()["methodResponses"];
            assert_eq!(rows[1][0], "Mailbox/get");
            assert_eq!(rows[2][0], "Email/get");
            assert_eq!(rows[3][0], "Email/changes");
            assert_eq!(rows[4][1]["type"], "accountNotFound");
        }
    }
}
