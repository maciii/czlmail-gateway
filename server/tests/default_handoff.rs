//! Unrouted synthetic transaction candidate. This test binary is the only
//! caller; it cannot open data roots other than its original Go fixture.
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
};

#[path = "support/catalogue_write_fixture.rs"]
mod catalogue_write_fixture;
use catalogue_write_fixture::{CatalogueActor,CatalogueLifecycle,DefaultChanged,FixtureCatalogue,FixtureOwner};
struct Seen { second: Connection, events: Vec<(DefaultChanged,Value)> }
impl CatalogueLifecycle for Seen {
    fn default_changed(&mut self,event:DefaultChanged){
        self.events.push((event,project(&self.second)));
    }
}
fn project(db: &Connection) -> Value {
    let mut q = db
        .prepare(
            "SELECT public_id,user_id,is_default,
        CASE WHEN updated_at > '2000-01-01 00:00:00+00:00' THEN 1 ELSE 0 END
        FROM upstreams ORDER BY id",
        )
        .unwrap();
    let rows = q
        .query_map([], |r| {
            Ok(
                json!({"id":r.get::<_,String>(0)?,"owner":r.get::<_,u64>(1)?,
        "default":r.get::<_,bool>(2)?,"touched":r.get::<_,bool>(3)?}),
            )
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    json!(rows)
}

#[test]
fn go_default_change_matches_rust_transaction_and_resumes() {
    let owner=FixtureOwner::new().unwrap();
    let mut child = Command::new("go")
        .args([
            "run",
            "-mod=readonly",
            "-buildvcs=false",
            "./tests/testdata",
            "default-writes",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("GOPROXY", "off")
        .env("GOTOOLCHAIN", "local")
        .env("TMPDIR",owner.dir()).env("TEMP",owner.dir()).env("TMP",owner.dir())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let data: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
    let root=Path::new(data["fixture"].as_str().unwrap());
    let fixture=owner.claim_child(root).unwrap();
    let file=fixture.db_file();
    let second=Connection::open_with_flags(&file,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW).unwrap();
    let mut writer=FixtureCatalogue::open(&fixture,Seen{second,events:Vec::new()}).unwrap();
    let cases = data["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for (i, c) in cases.iter().enumerate() {
        let snapshots=project(&writer.lifecycle().second);
        let begin=writer.lifecycle().events.len();
        let actor=CatalogueActor::from_verified_principal(c["actor"].as_str().unwrap().into());
        let got=writer.set_default(&actor,c["target"].as_str().unwrap(),
            ["2027-01-01 00:00:00+00:00","2027-01-01 00:00:01+00:00"]);
        let events=&writer.lifecycle().events[begin..];
        let got = match got {
            Ok(true) => "committed",
            Ok(false) => "not_found",
            Err(_) => "store_failure",
        };
        assert_eq!(got, c["result"].as_str().unwrap(), "outcome {i}");
        assert_eq!(project(&writer.lifecycle().second), c["rows"], "store {i}");
        if got == "committed" {
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].1,c["rows"],"commit hook visibility {i}");
            assert_eq!(events[0].0.account_public_id, c["target"].as_str().unwrap());
            let owner = if i == 5 {
                "fixture-owner"
            } else {
                "fixture-member"
            };
            assert_eq!(events[0].0.owner_public_id, owner);
        } else {
            assert!(events.is_empty());
            assert_eq!(project(&writer.lifecycle().second), snapshots, "denial/rollback {i}");
        }
    }
    drop(writer);
    child.stdin.take().unwrap().write_all(b"reopen\n").unwrap();
    assert_eq!(lines.next().unwrap().unwrap(), "rollback-ok");
    assert!(child.wait().unwrap().success());
}
