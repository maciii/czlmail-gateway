#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Email/get on real-shaped messages must give exactly what clients have
//! been getting: tests/testdata/mail holds messages and the Email objects the
//! gateway produced for them, through both the locally parsed path (no
//! BODYSTRUCTURE in the index) and the BODYSTRUCTURE path.

use std::path::PathBuf;
use std::sync::Arc;

use chrono::{TimeZone, Utc};
use serde_json::{Value, json};

use super::message::Message;
use super::testutil::FakeUpstream;
use super::{Account, Cache, Service};
use crate::service::mailindex::{IndexEmail, Store};

const HEADER_PROPS: &[&str] = &[
    "headers",
    "header:Subject:asText",
    "header:Subject",
    "header:From:asAddresses",
    "header:To:asGroupedAddresses",
    "header:Cc:asAddresses:all",
    "header:Message-ID:asMessageIds",
    "header:References:asMessageIds",
    "header:Date:asDate",
    "header:X-D1:asDate",
    "header:X-D2:asDate",
    "header:X-D3:asDate",
    "header:X-D4:asDate",
    "header:X-D5:asDate",
    "header:X-D6:asDate",
    "header:List-Unsubscribe:asURLs",
    "header:X-Folded",
    "header:X-Folded:asText",
    "header:Received:all",
    "header:Reply-To:asAddresses",
    "header:Sender:asAddresses",
    "header:Comments:asText",
    "header:X-Empty",
    "header:X-Utf8:asText",
    "header:X-Missing:all",
    "header:X-Missing:asText",
];

fn row(raw: &[u8], structure: &str) -> IndexEmail {
    IndexEmail {
        id: "efixture".to_string(),
        thread_id: "tfixture".to_string(),
        received_at: Utc.with_ymd_and_hms(2026, 2, 3, 4, 5, 6).unwrap(),
        size: raw.len() as i64,
        keywords: r#"{"$seen":true}"#.to_string(),
        from: "[]".to_string(),
        to: "[]".to_string(),
        cc: "[]".to_string(),
        bcc: "[]".to_string(),
        sender: "[]".to_string(),
        reply_to: "[]".to_string(),
        in_reply_to: "[]".to_string(),
        references: "[]".to_string(),
        body_structure: structure.to_string(),
        ..IndexEmail::default()
    }
}

/// Reports the first difference between two JSON values, with its path.
fn diff(path: &str, want: &Value, got: &Value) -> Option<String> {
    match (want, got) {
        (Value::Object(w), Value::Object(g)) => {
            for k in w.keys().chain(g.keys()) {
                let (wv, gv) = (
                    w.get(k).unwrap_or(&Value::Null),
                    g.get(k).unwrap_or(&Value::Null),
                );
                if w.contains_key(k) != g.contains_key(k) {
                    return Some(format!("{path}/{k}: want {wv}, got {gv} (presence)"));
                }
                if let Some(d) = diff(&format!("{path}/{k}"), wv, gv) {
                    return Some(d);
                }
            }
            None
        }
        (Value::Array(w), Value::Array(g)) if w.len() == g.len() => w
            .iter()
            .zip(g)
            .enumerate()
            .find_map(|(i, (a, b))| diff(&format!("{path}/{i}"), a, b)),
        _ if want == got => None,
        _ => Some(format!("{path}: want {want}, got {got}")),
    }
}

#[tokio::test]
async fn email_get_matches_fixtures() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/testdata/mail");
    let tmp = tempfile::tempdir().unwrap();
    let idx = Arc::new(Store::open(tmp.path(), "acct").await.unwrap());
    let cache = Arc::new(Cache::new(tmp.path().join("cache"), 0).await.unwrap());
    let ups = Arc::new(super::testutil::FakeUpstreams::default());
    let s = Service::new(super::Options {
        upstreams: ups,
        uploads: None,
        cache: Some(cache),
        on_new_mail: None,
    })
    .await
    .unwrap();
    let mut all_props: Vec<&str> = super::email_get::EMAIL_PROPERTIES.to_vec();
    all_props.extend_from_slice(HEADER_PROPS);
    let mut body_props: Vec<&str> = super::body::BODY_PART_PROPERTIES.to_vec();
    body_props.extend_from_slice(&[
        "header:Content-Type",
        "header:Content-Disposition:asText",
        "header:Content-ID:asMessageIds",
    ]);
    let full =
        json!({"properties": all_props, "bodyProperties": body_props, "fetchAllBodyValues": true});
    let trunc =
        json!({"fetchTextBodyValues": true, "fetchHTMLBodyValues": true, "maxBodyValueBytes": 20});

    let mut names: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "eml"))
        .collect();
    names.sort();
    assert!(names.len() >= 15, "fixtures: {names:?}");
    let mut failures = Vec::new();
    for path in &names {
        let raw = std::fs::read(path).unwrap();
        let want: Value =
            serde_json::from_slice(&std::fs::read(path.with_extension("json")).unwrap()).unwrap();
        let structure = want["bodyStructure"].as_str().unwrap().to_string();
        let up = FakeUpstream::new(Arc::clone(&idx));
        up.raws
            .lock()
            .unwrap()
            .insert("efixture".to_string(), raw.clone());
        let a = Account {
            id: "acct".to_string(),
            up,
            idx: Arc::clone(&idx),
            down: None,
        };
        for (key, bs, args) in [
            ("raw", "", &full),
            ("structure", structure.as_str(), &full),
            ("truncated", "", &trunc),
        ] {
            let mut m = Message {
                row: row(&raw, bs),
                mailboxes: vec!["mfixture".to_string()],
                body: None,
                raw: None,
            };
            let got = Value::Object(
                s.build_email_for_test(&a, &mut m, args.clone())
                    .await
                    .unwrap(),
            );
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if let Some(d) = diff(&format!("{name}:{key}"), &want[key], &got) {
                failures.push(d);
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} differences:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
