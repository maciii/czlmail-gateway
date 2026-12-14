#![cfg(feature = "offline-protocol")]
use czlmail_gateway::protocol::{
    Admission, AdmissionClock, BasicAdmission, BasicLimiter, TrustedPeer, VerificationOutcome,
};
use http::Extensions;
use serde_json::{Value, json};
use std::{cell::Cell, fs, path::PathBuf, process::Command, time::Duration};

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Clock<'a>(&'a Cell<Duration>);
impl AdmissionClock for Clock<'_> {
    fn now(&self) -> Duration {
        self.0.get()
    }
}

#[test]
fn original_go_dual_buckets_match_offline_admission() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap();
    let tmp = Temp(std::env::temp_dir().join(format!(
            "gateway-admission-oracle-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
    fs::create_dir(&tmp.0).unwrap();
    let path = tmp.0.join("oracle.json");
    let source = root.join("server/tests/testdata/rate/basic_rate_test.go");
    let overlay = tmp.0.join("overlay.json");
    fs::write(&overlay,serde_json::to_vec(&json!({"Replace":{root.join("service/rust_basic_rate_oracle_test.go").to_str().unwrap():source}})).unwrap()).unwrap();
    let go = Command::new("go")
        .current_dir(&root)
        .env("GOTOOLCHAIN", "local")
        .env("GOPROXY", "off")
        .env("CZL_BASIC_ORACLE", &path)
        .arg("test")
        .arg(format!("-overlay={}", overlay.display()))
        .args([
            "-mod=readonly",
            "-buildvcs=false",
            "-vet=off",
            "-count=1",
            "-run",
            "^TestRustBasicAdmissionOracle$",
            "./service",
        ])
        .output()
        .unwrap();
    assert!(
        go.status.success(),
        "original Go oracle did not run: {}",
        String::from_utf8_lossy(&go.stderr)
    );
    let scenarios: Vec<Vec<Value>> = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(scenarios.len(), 2);
    assert!(
        scenarios
            .iter()
            .all(|s| s.iter().any(|r| r["retry"] == 60) && s.iter().any(|r| r["retry"] == 1))
    );
    for scenario in scenarios {
        let now = Cell::new(Duration::ZERO);
        let limiter = BasicLimiter::new(Clock(&now));
        assert!(matches!(
            limiter.admit(&Extensions::new(), "one@example.invalid"),
            Admission::Reject
        ));
        for (index, step) in scenario.iter().enumerate() {
            now.set(Duration::from_millis(step["ms"].as_u64().unwrap()));
            let mut extensions = Extensions::new();
            extensions.insert(TrustedPeer::from_transport(
                step["ip"].as_str().unwrap().parse().unwrap(),
            ));
            let key = step["user"].as_str().unwrap().trim().to_ascii_lowercase();
            let expect = step["retry"].as_u64().unwrap();
            match limiter.admit(&extensions, &key) {
                Admission::Allow(permit) => {
                    assert_eq!(expect, 0, "step {index}");
                    let outcome = match step["outcome"].as_str().unwrap() {
                        "accepted" => VerificationOutcome::Accepted,
                        "denied" => VerificationOutcome::Denied,
                        "storeFailure" => VerificationOutcome::StoreFailure,
                        _ => panic!("bad synthetic outcome"),
                    };
                    limiter.settle(permit, outcome)
                }
                Admission::RetryAfter(seconds) => {
                    assert_eq!(u64::from(seconds), expect, "step {index}")
                }
                Admission::Reject => {
                    panic!("valid synthetic transport context rejected at step {index}")
                }
            }
        }
    }
}
