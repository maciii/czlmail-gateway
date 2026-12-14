#![cfg(feature = "offline-protocol")]
use czlmail_gateway::protocol::{AppPasswords, Authenticator, Identity, ReadGateway, Status};
use http::Request;
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};
const MAIL: &str = "urn:ietf:params:jmap:mail";
struct Root(PathBuf);
impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn seed() -> Root {
    let path = std::env::temp_dir().join(format!(
        "gateway-catalog-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&path).unwrap();
    let root = Root(path);
    fs::create_dir(root.0.join("upstreams")).unwrap();
    let db = Connection::open(root.0.join("gateway.sqlite")).unwrap();
    db.execute_batch("CREATE TABLE users(id INTEGER PRIMARY KEY,public_id TEXT,email TEXT,disabled INT);
    INSERT INTO users VALUES (1,'customer','one@example.invalid',0),(2,'neighbour','two@example.invalid',0),(3,'empty','three@example.invalid',0);
    CREATE TABLE upstreams(id INTEGER PRIMARY KEY,user_id INT,public_id TEXT,name TEXT,kind TEXT,is_default INT,paused INT,
        status TEXT NOT NULL DEFAULT 'syncing',status_code INT DEFAULT 0,status_since TEXT);
    INSERT INTO upstreams(id,user_id,public_id,name,kind,is_default,paused) VALUES (1,1,'first','A&B','imap',1,0),(2,2,'other','Private','imap',0,0),(3,1,'second','Two','gmail',0,0),(4,1,'paused','Paused','imap',0,1),(5,1,'waiting','Wait','imap',0,0),(6,1,'absent','Not running','imap',0,0);
    UPDATE upstreams SET status_since='2026-03-02 01:02:03.123456789+08:00' WHERE public_id='absent';").unwrap();
    for id in ["first", "second", "other", "waiting"] {
        let db = Connection::open(root.0.join("upstreams").join(format!("{id}.sqlite"))).unwrap();
        db.execute_batch("CREATE TABLE index_meta(id INTEGER PRIMARY KEY,generation INT,mailbox_seq INT,ready INT);
            CREATE TABLE mailboxes(id TEXT,name TEXT,delimiter TEXT,parent_id TEXT,role TEXT,sort_order INT,subscribed INT,no_select INT,virtual INT,label TEXT,hidden INT);").unwrap();
        db.execute(
            "INSERT INTO index_meta VALUES (1,33,4,?)",
            [id != "waiting"],
        )
        .unwrap();
        db.execute(
            "INSERT INTO mailboxes(id,name,hidden,virtual) VALUES('inbox',?,0,0)",
            [id],
        )
        .unwrap();
    }
    root
}
struct Auth(&'static str);
impl Authenticator for Auth {
    fn authenticate(&self, _: &Request<Vec<u8>>, _: AppPasswords<'_>) -> Identity {
        match self.0 {
            "no" => Identity::Rejected,
            "limited" => Identity::Throttled(15),
            id => Identity::Verified(id.into()),
        }
    }
}
fn status(state: &str) -> Status {
    Status {
        state: state.into(),
        since_utc: "2026-01-01T00:00:00Z".into(),
        code: 0,
        progress: None,
    }
}
fn app(root: &Path, id: &'static str) -> ReadGateway<Auth> {
    let mut gateway = ReadGateway::open(root, "https://local.invalid/base/", Auth(id)).unwrap();
    for id in ["second", "waiting"] {
        gateway
            .admit_runner(id, status(if id == "waiting" { "syncing" } else { "ok" }))
            .unwrap();
    }
    gateway
}
fn api(body: Value) -> Request<Vec<u8>> {
    Request::post("/jmap/api")
        .body(serde_json::to_vec(&body).unwrap())
        .unwrap()
}
fn get() -> Request<Vec<u8>> {
    Request::get("/jmap/session").body(Vec::new()).unwrap()
}
#[test]
fn same_session_selects_each_index_after_result_reference_and_reloads_owner() {
    let root = seed();
    let mut app = app(&root.0, "customer");
    let _lease = app.admit_runner("first", status("ok")).unwrap();
    let view = app.route(get()).unwrap().into_body();
    assert_eq!(view["username"], "one@example.invalid");
    assert_eq!(view["apiUrl"], "https://local.invalid/base/jmap/api");
    assert_eq!(view["primaryAccounts"][MAIL], "first");
    assert!(view["accounts"].get("other").is_none());
    assert_eq!(
        view["accounts"]["second"]["accountCapabilities"][MAIL]["maxMailboxesPerEmail"],
        Value::Null
    );
    let request = json!({"using":[MAIL,"urn:ietf:params:jmap:core"],"methodCalls":[
      ["Core/echo",{"box":"second"},"a"],
      ["Mailbox/get",{"#accountId":{"resultOf":"a","name":"Core/echo","path":"/box"},"properties":["name"]},"b"],
      ["Mailbox/get",{"accountId":"first","properties":["name"]},"c"],
      ["Mailbox/get",{"accountId":"other"},"d"],
      ["Email/changes",{"accountId":"paused","sinceState":"33-4"},"e"],
      ["Mailbox/get",{"accountId":"waiting"},"f"],
      ["Email/get",{"accountId":"other","properties":["id"]},"g"],
      ["Mailbox/get",{"accountId":"absent"},"h"],
      ["Mailbox/query",{"accountId":"paused"},"i"],
      ["Mailbox/queryChanges",{"accountId":"paused"},"j"]
    ]});
    let result = app.route(api(request.clone())).unwrap().into_body();
    assert_eq!(result["sessionState"], view["state"]);
    let rows = &result["methodResponses"];
    assert_eq!(rows[1][1]["list"][0]["name"], "second");
    assert_eq!(rows[2][1]["list"][0]["name"], "first");
    assert_eq!(rows[3][1]["type"], "accountNotFound");
    assert_eq!(rows[4][1]["czlUpstream"]["code"], 42310);
    assert_eq!(rows[5][1]["czlUpstream"]["code"], 50310);
    assert_eq!(rows[6][1]["type"], "accountNotFound");
    assert_eq!(rows[8][1]["czlUpstream"]["code"], 42310);
    assert_eq!(rows[9][1]["type"], "cannotCalculateChanges");
    assert_eq!(
        rows[7][1]["czlUpstream"],
        json!({"status":"unreachable","code":50210})
    );
    for id in ["absent", "waiting"] {
        let upstream =
            &view["accounts"][id]["accountCapabilities"]["https://czl.net/jmap/upstream"];
        assert_eq!(upstream["status"], "syncing");
        assert_eq!(upstream["code"], 50310);
    }
    assert!(!root.0.join("upstreams/paused.sqlite").exists());
    assert!(!root.0.join("upstreams/absent.sqlite").exists());
    let db = Connection::open(root.0.join("gateway.sqlite")).unwrap();
    db.execute("DELETE FROM upstreams WHERE public_id='first'", [])
        .unwrap();
    let after = app.route(api(request)).unwrap().into_body();
    assert_ne!(after["sessionState"], view["state"]);
    assert_eq!(after["methodResponses"][2][1]["type"], "accountNotFound");
}
#[test]
fn auth_envelope_and_catalog_error_order() {
    let root = seed();
    assert_eq!(
        app(&root.0, "no").route(api(json!(null))).unwrap().status(),
        401
    );
    assert_eq!(
        app(&root.0, "limited").route(get()).unwrap().headers()["retry-after"],
        "15"
    );
    assert_eq!(app(&root.0, "empty").route(get()).unwrap().status(), 403);
    let service = app(&root.0, "customer");
    assert!(
        service
            .route(Request::get("/not-mounted").body(vec![]).unwrap())
            .is_none()
    );
    Connection::open(root.0.join("gateway.sqlite"))
        .unwrap()
        .execute("DROP TABLE users", [])
        .unwrap();
    assert_eq!(service.route(api(json!(null))).unwrap().status(), 400);
    assert_eq!(
        service
            .route(api(json!({"using":[MAIL],"methodCalls":[]})))
            .unwrap()
            .status(),
        500
    );
}

#[test]
fn owner_observes_live_and_stopped_state_but_restart_reads_existing_status() {
    let root = seed();
    let mut app = app(&root.0, "customer");
    let get_view = |service: &ReadGateway<Auth>| service.route(get()).unwrap().into_body();
    let upstream = |view: &Value, id: &str| {
        view["accounts"][id]["accountCapabilities"]["https://czl.net/jmap/upstream"].clone()
    };
    assert_eq!(
        upstream(&get_view(&app), "absent")["statusSince"],
        "2026-03-01T17:02:03.123456789Z"
    );
    assert!(app.admit_runner("missing", status("ok")).is_err());
    assert!(app.admit_runner("../other", status("ok")).is_err());
    let mut live = status("authRequired");
    live.since_utc = "2026-01-01T08:00:00.000000001+08:00".into();
    let lease = app.admit_runner("first", status("ok")).unwrap();
    assert!(app.update_runner(&lease, live).unwrap());
    let changed = get_view(&app);
    let live_view = upstream(&changed, "first");
    assert_eq!(live_view["status"], "authRequired");
    assert_eq!(live_view["statusSince"], "2026-01-01T00:00:00.000000001Z");
    assert_eq!(
        live_view["reauthUrl"],
        "https://local.invalid/base/admin/upstreams/first"
    );
    let read = || {
        api(
            json!({"using":[MAIL],"methodCalls":[["Mailbox/get",{"accountId":"first","properties":["name"]},"first"]]}),
        )
    };
    // The original read remains available while index and runner are present.
    assert_eq!(
        app.route(read()).unwrap().body()["methodResponses"][0][0],
        "Mailbox/get"
    );
    assert!(app.finish_runner(&lease));
    assert_eq!(upstream(&get_view(&app), "first")["status"], "syncing");
    assert_eq!(
        app.route(read()).unwrap().body()["methodResponses"][0][1]["czlUpstream"]["code"],
        40110
    );
    app.retire_runner("first");
    assert_eq!(
        app.route(read()).unwrap().body()["methodResponses"][0][1]["czlUpstream"]["code"],
        50210
    );
    drop(app);
    let reopened =
        ReadGateway::open(&root.0, "https://local.invalid/base/", Auth("customer")).unwrap();
    assert_eq!(
        upstream(&get_view(&reopened), "absent")["statusSince"],
        "2026-03-01T17:02:03.123456789Z"
    );
    assert_eq!(
        reopened.route(read()).unwrap().body()["methodResponses"][0][1]["czlUpstream"]["code"],
        50210
    );
}

#[test]
fn paused_start_and_late_runner_callbacks_do_not_revive_old_index() {
    let root = seed();
    let mut app = app(&root.0, "customer");
    let db = Connection::open(root.0.join("gateway.sqlite")).unwrap();
    let read = || {
        api(
            json!({"using":[MAIL],"methodCalls":[["Mailbox/get",{"accountId":"first","properties":["name"]},"first"]]}),
        )
    };
    let pause = |value: bool| {
        db.execute(
            "UPDATE upstreams SET paused=? WHERE public_id='first'",
            [value],
        )
        .unwrap()
    };

    assert!(matches!(
        app.admit_runner("paused", status("ok")),
        Err(czlmail_gateway::mailindex::Error::UpstreamPaused)
    ));
    let old = app.admit_runner("first", status("ok")).unwrap();
    assert!(matches!(
        app.admit_runner("first", status("ok")),
        Err(czlmail_gateway::mailindex::Error::RunnerActive)
    ));
    pause(true);
    app.retire_runner("first");
    pause(false);
    // Even when no client saw the paused row, the commit hook withdrew the lease.
    assert_eq!(
        app.route(read()).unwrap().body()["methodResponses"][0][1]["czlUpstream"]["code"],
        50210
    );
    assert!(!app.update_runner(&old, status("authRequired")).unwrap());
    assert!(app.admit_runner("first", status("ok")).is_err());
    assert!(app.finish_runner(&old));
    let replacement = app.admit_runner("first", status("ok")).unwrap();
    assert!(!app.update_runner(&old, status("authRequired")).unwrap());
    assert!(!app.finish_runner(&old));
    assert_eq!(
        app.route(read()).unwrap().body()["methodResponses"][0][0],
        "Mailbox/get"
    );
    assert!(
        app.update_runner(&replacement, status("authRequired"))
            .unwrap()
    );
    assert!(app.finish_runner(&replacement));
    assert_eq!(
        app.route(read()).unwrap().body()["methodResponses"][0][1]["czlUpstream"]["code"],
        40110
    );
}

#[test]
fn reading_paused_row_retires_lease_even_without_observer() {
    let root = seed();
    let mut app = app(&root.0, "customer");
    let lease = app.admit_runner("first", status("ok")).unwrap();
    let db = Connection::open(root.0.join("gateway.sqlite")).unwrap();
    db.execute("UPDATE upstreams SET paused=1 WHERE public_id='first'", [])
        .unwrap();
    let session = app.route(get()).unwrap().into_body();
    assert_eq!(
        session["accounts"]["first"]["accountCapabilities"]["https://czl.net/jmap/upstream"]["status"],
        "paused"
    );
    db.execute("UPDATE upstreams SET paused=0 WHERE public_id='first'", [])
        .unwrap();
    assert!(!app.update_runner(&lease, status("authRequired")).unwrap());
    assert!(app.finish_runner(&lease));
    let read = api(
        json!({"using":[MAIL],"methodCalls":[["Mailbox/get",{"accountId":"first","properties":["name"]},"first"]]}),
    );
    assert_eq!(
        app.route(read).unwrap().body()["methodResponses"][0][1]["czlUpstream"]["code"],
        50210
    );
}
