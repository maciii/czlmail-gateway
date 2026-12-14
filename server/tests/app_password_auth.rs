#![cfg(feature = "offline-protocol")]
use czlmail_gateway::protocol::{AppPasswords, Authenticator, HashBudget, Identity, ReadGateway};
use http::Request;
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
};

struct Synthetic<'a> {
    case: &'a Value,
    received: RefCell<Option<Value>>,
}
impl Authenticator for Synthetic<'_> {
    fn authenticate(&self, _: &Request<Vec<u8>>, passwords: AppPasswords<'_>) -> Identity {
        let user = self.case["username"].as_str().unwrap();
        let password = self.case["password"].as_str().unwrap();
        let checked = passwords.verify(user, password).unwrap();
        if let Some(verified) = checked {
            self.received.replace(Some(json!({"user":verified.user_public_id(),"device":verified.app_password_public_id()})));
            Identity::VerifiedApp(verified)
        } else {
            self.received.replace(Some(Value::Null));
            Identity::Rejected
        }
    }
}
impl Authenticator for &Synthetic<'_> {
    fn authenticate(&self, r: &Request<Vec<u8>>, passwords: AppPasswords<'_>) -> Identity {
        (*self).authenticate(r, passwords)
    }
}

#[test]
fn go_app_passwords_use_same_owner_and_read_only_session() {
    let mut child = Command::new("go")
        .args([
            "run",
            "-mod=readonly",
            "-buildvcs=false",
            "./tests/testdata",
            "app-auth",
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
    let db = root.join("gateway.sqlite");
    let original = fs::read(&db).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 13);
    let budget = HashBudget::new(std::num::NonZeroUsize::MIN);
    for _ in 0..2 {
        for (i, case) in cases.iter().enumerate() {
            let synthetic = Synthetic {
                case,
                received: RefCell::new(None),
            };
            let gateway = ReadGateway::open_with_hash_budget(
                root,
                "https://local.invalid/base",
                &synthetic,
                budget.clone(),
            )
            .unwrap();
            let response = gateway
                .route(Request::get("/jmap/session").body(vec![]).unwrap())
                .unwrap();
            drop(gateway);
            let expected = case["accepted"].clone();
            assert_eq!(
                synthetic.received.into_inner().unwrap(),
                expected,
                "case {i}"
            );
            if i < 2 {
                assert_eq!(response.status(), 200);
                assert_eq!(response.body()["username"], "demo@example.invalid");
                assert!(response.body()["accounts"].get("test_A-1").is_some());
            } else {
                assert_eq!(response.status(), 401);
            }
        }
    }
    compare_http(root, &fixture["wire"]);
    assert!(fs::read(db).unwrap() == original);
    child.stdin.take().unwrap().write_all(b"reopen\n").unwrap();
    assert_eq!(lines.next().unwrap().unwrap(), "rollback-ok");
    assert!(child.wait().unwrap().success());
}

fn compare_http(root: &Path, wire: &Value) {
    use czlmail_gateway::protocol::{Admission, BasicAdmission, BasicAuthenticator};
    use http::{Extensions, header::AUTHORIZATION};
    struct Local;
    impl BasicAdmission for Local {
        type Permit = ();
        fn admit(&self, _: &Extensions, user: &str) -> Admission<()> {
            assert_eq!(user, "demo@example.invalid");
            Admission::Allow(())
        }
    }
    let gateway = ReadGateway::open(
        root,
        "https://local.invalid/base",
        BasicAuthenticator::new(Local),
    )
    .unwrap();
    let cases = wire.as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for (i, c) in cases.iter().enumerate() {
        let mut req = Request::builder()
            .method(c["method"].as_str().unwrap())
            .uri(c["path"].as_str().unwrap());
        let header = c["authorization"].as_str().unwrap();
        if !header.is_empty() {
            req = req.header(AUTHORIZATION, header);
        }
        let request = req
            .body(c["body"].as_str().unwrap().as_bytes().to_vec())
            .unwrap();
        let mut calls = Vec::new();
        let response=gateway.route_with_method_context(request,|ctx|{
            calls.push(json!({"user":ctx.user_public_id,"device":ctx.app_password_public_id,"method":ctx.method,"id":ctx.call_id}));
        }).unwrap();
        assert_eq!(
            response.status().as_u16(),
            c["status"].as_u64().unwrap() as u16,
            "case {i}"
        );
        assert_eq!(response.body(), &c["response"], "case {i}");
        assert_eq!(json!(calls), c["calls"], "case {i}");
        let headers = c["headers"].as_object().unwrap();
        assert_eq!(response.headers().len(), headers.len(), "case {i}");
        for (name, values) in headers {
            assert_eq!(
                response.headers()[name],
                values[0].as_str().unwrap(),
                "case {i}"
            );
        }
    }

    struct Retry;
    impl BasicAdmission for Retry {
        type Permit = ();
        fn admit(&self, _: &Extensions, _: &str) -> Admission<()> {
            Admission::RetryAfter(13)
        }
    }
    let gateway = ReadGateway::open(
        root,
        "https://local.invalid/base",
        BasicAuthenticator::new(Retry),
    )
    .unwrap();
    let request = Request::get("/jmap/session")
        .header(AUTHORIZATION, cases[0]["authorization"].as_str().unwrap())
        .body(vec![])
        .unwrap();
    let response = gateway
        .route_with_method_context(request, |_| {
            panic!("throttled call reached method dispatch")
        })
        .unwrap();
    assert_eq!(response.status(), 429);
    assert_eq!(response.headers()["retry-after"], "13");
}
