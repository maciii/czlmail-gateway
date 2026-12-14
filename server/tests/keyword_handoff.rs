//! Write scope is confined to the disposable duplicate of a Go-created fixture.
#[path = "../src/mailindex/keyword_tx.rs"]
mod keyword_tx;

use czlmail_gateway::mailindex::{Index, Object};
use rusqlite::{Connection, OpenFlags, types::Value as SqlValue};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

fn open(root: &Path) -> Connection {
    let db = Connection::open_with_flags(
        root.join("upstreams/test_A-1.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA synchronous=NORMAL;",
    )
    .unwrap();
    assert_eq!(
        db.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "wal"
    );
    db
}

fn rows(db: &Connection, sql: &str) -> Vec<Vec<SqlValue>> {
    let mut q = db.prepare(sql).unwrap();
    let n = q.column_count();
    q.query_map([], |r| {
        (0..n)
            .map(|i| r.get(i))
            .collect::<rusqlite::Result<Vec<_>>>()
    })
    .unwrap()
    .collect::<rusqlite::Result<Vec<_>>>()
    .unwrap()
}

fn schema(db: &Connection) -> Vec<Vec<SqlValue>> {
    rows(db, "SELECT * FROM sqlite_schema ORDER BY type,name")
}

fn snapshot(db: &Connection, floor: i64) -> Vec<Vec<Vec<SqlValue>>> {
    assert_eq!(
        rows(db, "PRAGMA integrity_check"),
        vec![vec![SqlValue::Text("ok".into())]]
    );
    assert!(rows(db, "PRAGMA foreign_key_check").is_empty());
    let mut out = vec![
        schema(db),
        rows(db, "PRAGMA user_version"),
        rows(db, "PRAGMA schema_version"),
    ];
    for table in rows(
        db,
        "SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name",
    ) {
        let SqlValue::Text(name) = &table[0] else {
            panic!()
        };
        assert!(name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'));
        let mut data = rows(db, &format!("SELECT rowid,* FROM {name} ORDER BY rowid"));
        // Only independent wall clocks differ; Go separately checks the new
        // datetimes deserialize, are fresh and equal across a transaction.
        if name == "index_meta" || name == "changelog" {
            let field = if name == "index_meta" {
                "updated_at"
            } else {
                "created_at"
            };
            let cols = rows(db, &format!("PRAGMA table_info({name})"));
            let index = 1 + cols
                .iter()
                .position(|r| r[1] == SqlValue::Text(field.into()))
                .unwrap();
            for row in &mut data {
                let SqlValue::Integer(seq) = row[0] else {
                    panic!()
                };
                if name == "index_meta" || seq > floor {
                    row[index] = SqlValue::Null;
                }
            }
        }
        out.push(data);
    }
    out
}

fn verify(root: &Path, cases: &Value) {
    let mut index = Index::open(root, "test_A-1").unwrap();
    let cases = cases.as_array().unwrap();
    assert_eq!(cases.len(), 18);
    for c in cases {
        let typ = c["object"].as_str().unwrap();
        let object = match typ {
            "Mailbox" => Object::Mailbox,
            "Email" => Object::Email,
            "Thread" => Object::Thread,
            _ => panic!(),
        };
        let args = &c["args"];
        let value = match index.changes(
            object,
            args["sinceState"].as_str().unwrap(),
            args["maxChanges"].as_i64(),
        ) {
            Ok(payload) => json!([format!("{typ}/changes"), payload, "c1"]),
            Err(e) => json!(["error", e.method_error(), "c1"]),
        };
        assert_eq!(value, c["response"]);
    }
}

#[test]
fn rust_write_go_resume() {
    let mut child = Command::new("go")
        .args([
            "run",
            "-mod=readonly",
            "-buildvcs=false",
            "./tests/testdata",
            "keywords",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("GOPROXY", "off")
        .env("GOTOOLCHAIN", "local")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut next = || serde_json::from_str::<Value>(&out.next().unwrap().unwrap()).unwrap();
    let info = next();
    let root = Path::new(info["root"].as_str().unwrap());
    let control = root.join("go");
    let floor = info["floor"].as_i64().unwrap();
    let main = fs::read(root.join("gateway.sqlite")).unwrap();
    let db = open(root);
    let original = schema(&db);
    let original_meta = rows(&db, "SELECT * FROM index_meta");
    let before = snapshot(&db, floor);
    drop(db);
    assert_eq!(info["count"], 8);
    for step in 0..8 {
        let case = next();
        let op = &case["op"];
        let kw = op["Keywords"]
            .as_object()
            .unwrap()
            .iter()
            .filter(|(_, v)| v.as_bool().unwrap())
            .map(|(k, _)| k.as_str())
            .collect();
        let mut db = open(root);
        let mutate = |db: &mut Connection| {
            keyword_tx::set_keywords(
                db,
                "m1",
                op["UID"].as_u64().unwrap().try_into().unwrap(),
                &kw,
                op["ModSeq"].as_u64().unwrap(),
            )
        };
        if step == 0 {
            db.execute_batch(
                "CREATE TEMP TRIGGER fail_commit BEFORE UPDATE ON index_meta
                BEGIN SELECT RAISE(ABORT,'synthetic write interruption'); END;",
            )
            .unwrap();
            assert!(mutate(&mut db).is_err());
            drop(db);
            db = open(root);
            assert_eq!(snapshot(&db, floor), before);
            assert_eq!(rows(&db, "SELECT * FROM index_meta"), original_meta);
        }
        // Pin an old read snapshot during the commit. A new reader must see
        // committed rows in the WAL before the last handle closes.
        let reader = open(root);
        reader.execute_batch("BEGIN").unwrap();
        let prior = rows(&reader, "SELECT * FROM index_meta");
        let changed = mutate(&mut db).unwrap();
        assert_eq!(rows(&reader, "SELECT * FROM index_meta"), prior);
        assert!(
            root.join("upstreams/test_A-1.sqlite-wal")
                .metadata()
                .unwrap()
                .len()
                > 32
        );
        verify(root, &case["cases"]);
        #[cfg(feature = "offline-protocol")]
        verify_metadata(root, &case["metadata"]);
        reader.execute_batch("ROLLBACK").unwrap();
        drop(reader);
        assert_eq!(json!(changed), case["changed"]);
        drop(db);
        let reopened = open(root);
        assert_eq!(schema(&reopened), original);
        assert_eq!(snapshot(&reopened, floor), snapshot(&open(&control), floor));
        drop(reopened);
        assert!(fs::read(root.join("gateway.sqlite")).unwrap() == main);
        verify(root, &case["cases"]);
        #[cfg(feature = "offline-protocol")]
        verify_metadata(root, &case["metadata"]);
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"committed\n")
            .unwrap();
    }
    let reverse = next();
    assert_eq!(next(), "rollback-ok");
    assert_eq!(
        snapshot(&open(root), floor),
        snapshot(&open(&control), floor)
    );
    verify(root, &reverse);
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
}

#[cfg(feature = "offline-protocol")]
fn verify_metadata(root: &Path, vectors: &Value) {
    use czlmail_gateway::protocol::{Fixture, Scenario};
    let vectors = vectors.as_array().unwrap();
    assert_eq!(vectors.len(), 7);
    let mut adapter = Fixture::new(root, Scenario::Mailbox).unwrap();
    for v in vectors {
        let request = http::Request::post("/jmap/api")
            .body(v["input"].as_str().unwrap().as_bytes().to_vec())
            .unwrap();
        let res = adapter.route(request).unwrap();
        assert_eq!(res.status(), 200);
        assert_eq!(res.body(), &v["result"]);
        let headers = v["headers"].as_object().unwrap();
        assert_eq!(res.headers().len(), headers.len());
        for (key, values) in headers {
            assert_eq!(
                res.headers()[key].to_str().unwrap(),
                values[0].as_str().unwrap()
            );
        }
    }
    assert_eq!(
        vectors[2]["result"]["methodResponses"][0][1]["notFound"]
            .as_array()
            .unwrap()
            .len(),
        499
    );
    // Full Go/Rust payload equality is checked above. Pin the Go oracle's
    // decode -> size -> property-name precedence as a separate invariant.
    let validation = &vectors[6]["result"]["methodResponses"];
    for (i, tag, kind) in [
        (7usize, "over-bad-id", "invalidArguments"),
        (8, "over-bad-property", "invalidArguments"),
        (9, "over-unknown-property", "requestTooLarge"),
    ] {
        assert_eq!(validation[i][2], tag);
        assert_eq!(validation[i][1]["type"], kind);
    }
    let folders = &vectors[4]["result"]["methodResponses"];
    assert_eq!(folders[0][0], "Mailbox/get");
    let all = folders[0][1]["list"].as_array().unwrap();
    assert_eq!(all.len(), 7);
    assert_eq!(all[0]["id"], "m1");
    let by_id = |id: &str| all.iter().find(|b| b["id"] == id).unwrap();
    assert_eq!(by_id("m1")["totalEmails"], 1);
    assert_eq!(by_id("m1")["myRights"]["mayRename"], false);
    assert_eq!(by_id("parent")["myRights"]["mayReadItems"], false);
    assert_eq!(by_id("system")["myRights"]["mayReadItems"], true);
    assert_eq!(by_id("work")["name"], "Work");
    assert_eq!(by_id("work")["unreadThreads"], 0);
    assert_eq!(by_id("trash")["unreadThreads"], 1);
    assert_eq!(by_id("bin")["unreadThreads"], 1);
    assert_eq!(folders[1][1]["list"].as_array().unwrap().len(), 2);
    assert_eq!(
        folders[1][1]["notFound"],
        json!(["hidden", "missing", "#noid", "#another"])
    );
    let first = &vectors[0]["result"]["methodResponses"][0];
    assert_eq!(first[0], "Email/get");
    let kw = &first[1]["list"][0]["keywords"];
    let unread = i64::from(kw["$seen"] != true && kw["$draft"] != true);
    assert_eq!(by_id("m1")["unreadEmails"], unread);
    assert_eq!(by_id("archive")["unreadThreads"], unread);
    assert_eq!(by_id("archive")["unreadEmails"], 0);
    assert_eq!(first[1]["list"][0]["mailboxIds"], json!({"m1":true}));
    assert_eq!(first[1]["list"][1]["mailboxIds"], json!({"archive":true}));
    assert_eq!(first[1]["notFound"], json!(["orphan", "unknown", "#noid"]));
}
