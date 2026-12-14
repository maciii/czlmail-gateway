//! Synthetic Email/set keyword-only rehearsal. Not a library module or route.
#![cfg(feature = "offline-protocol")]
#[path = "support/keyword_fixture_application.rs"]
mod keyword_fixture_application;
#[path = "../src/mailindex/keyword_tx.rs"]
mod keyword_tx;
use czlmail_gateway::protocol::keyword_update::{
    KeywordMethodError, KeywordObjectError, KeywordWorkerError,
};
use czlmail_gateway::protocol::keyword_writer::{KeywordBackend, KeywordWriter, Located, ObservedKeywords, Placement, ScopedKeywordOwner, StoreMode};
use czlmail_gateway::protocol::keyword_index::{AccountKeywordProvider, OwnedKeywordIndex};
use czlmail_gateway::protocol::{mailbox_index::{MailboxProvider, SqliteMailboxPort}, mailbox_set::MailboxFailure};
use http::{Request, StatusCode};
use keyword_fixture_application::FixtureApplication;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

struct Harness {
    canonical: PathBuf,
    child_path: PathBuf,
}

// Go's original SQLite connection builds a DSN by appending a query to
// its native path. Give it the normal path spelling, not the Windows
// verbatim prefix returned by canonicalize. Keep the canonical identity
// separately for the fixture ownership check.
fn ordinary_child_path(path: &Path) -> bool {
    let Some(s) = path.to_str() else { return false };
    if !path.is_absolute()
        || s.bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b'?' | b'#' | b'%'))
        || path.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return false;
    }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
            && s.as_bytes().get(1) == Some(&b':')
            && !s.as_bytes()[2..].contains(&b':')
    }
    #[cfg(not(windows))]
    {
        !s.contains(':')
    }
}
impl Harness {
    fn new() -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "gateway-keyword-set-{}-{unique}",
            std::process::id()
        ));
        assert!(
            ordinary_child_path(&p),
            "fixture temp path must be a normal absolute native path"
        );
        fs::create_dir(&p).unwrap();
        let canonical = p.canonicalize().unwrap();
        Self {
            canonical,
            child_path: p,
        }
    }
    fn go_temp(&self) -> &Path {
        assert!(ordinary_child_path(&self.child_path));
        assert!(
            fs::symlink_metadata(&self.child_path)
                .unwrap()
                .file_type()
                .is_dir()
        );
        assert_eq!(self.child_path.canonicalize().unwrap(), self.canonical);
        &self.child_path
    }
    fn claim(&self, supplied: &Path) -> Fixture<'_> {
        assert!(fs::symlink_metadata(supplied).unwrap().file_type().is_dir());
        let dir = supplied.canonicalize().unwrap();
        assert_eq!(dir.parent(), Some(self.canonical.as_path()));
        assert!(
            dir.file_name()
                .and_then(|v| v.to_str())
                .unwrap()
                .starts_with("gateway-fixture-")
        );
        let subject = exact(&dir.join("rust-subject"), true);
        let catalog = exact(&subject.join("gateway.sqlite"), false);
        let folder = exact(&subject.join("upstreams"), true);
        let db = exact(&folder.join("test_A-1.sqlite"), false);
        Fixture {
            _owner: self,
            root: subject,
            catalog,
            db,
            worker_calls: Cell::new(0),
            writer: KeywordWriter::default(),
        }
    }
}
impl Drop for Harness {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.child_path);
    }
}
fn exact(path: &Path, is_dir: bool) -> PathBuf {
    let f = fs::symlink_metadata(path).unwrap().file_type();
    assert!(if is_dir { f.is_dir() } else { f.is_file() });
    let resolved = path.canonicalize().unwrap();
    assert_eq!(resolved, path);
    resolved
}

const ACCOUNT: &str = "test_A-1";
struct Fixture<'a> {
    _owner: &'a Harness,
    root: PathBuf,
    catalog: PathBuf,
    db: PathBuf,
    worker_calls: Cell<usize>,
    writer: KeywordWriter,
}
impl Fixture<'_> {
    fn scope(&self, actor: &str, account: &str) -> rusqlite::Result<bool> {
        if account != ACCOUNT {
            return Ok(false);
        }
        let db = Connection::open_with_flags(
            &self.catalog,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")?;
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM upstreams u JOIN users a ON u.user_id=a.id
        WHERE a.public_id=? AND a.disabled=0 AND u.public_id=? AND u.paused=0)",
            params![actor, account],
            |r| r.get(0),
        )
    }
    fn open(&self, write: bool) -> rusqlite::Result<Connection> {
        let access = if write {
            OpenFlags::SQLITE_OPEN_READ_WRITE
        } else {
            OpenFlags::SQLITE_OPEN_READ_ONLY
        };
        let db = Connection::open_with_flags(&self.db, access | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;")?;
        Ok(db)
    }
    // Exact bounded subset: one message, keyword replacements/pointers only;
    // the only worker is the already compared fixture SQLite transaction.
    fn set(&self, actor: &str, args: &Value) -> Result<Value, Value> {
        let unsupported = || json!({"type":"unknownMethod"});
        let account = args["accountId"].as_str().ok_or_else(unsupported)?;
        let failure = |_| json!({"type":"serverFail"});
        if !self.scope(actor, account).map_err(failure)? {
            return Err(json!({"type":"accountNotFound"}));
        }
        let updates = args["update"]
            .as_object()
            .filter(|m| m.len() == 1)
            .ok_or_else(unsupported)?;
        if !args["create"].is_null() || !args["destroy"].is_null() {
            return Err(unsupported());
        }
        let (id, patch) = updates.iter().next().unwrap();
        let property = &args["ifInState"];
        if !property.is_null() && !property.is_string() {
            return Err(unsupported());
        }
        let patch = patch.as_object().ok_or_else(unsupported)?;
        let mut port = FixtureKeywordPort {
            db: self.open(true).map_err(failure)?,
            calls: &self.worker_calls,
        };
        let update =
            self.writer.update(&mut port, id, property.as_str(), patch).map_err(|e| match e {
                KeywordMethodError::StateMismatch => json!({"type":"stateMismatch"}),
                KeywordMethodError::Unsupported => unsupported(),
                KeywordMethodError::Worker(_) => json!({"type":"serverFail"}),
            })?;
        let mut response = json!({"accountId":account,"oldState":update.old_state,"newState":update.new_state,"created":null,"updated":null,
            "destroyed":null,"notCreated":null,"notUpdated":null,"notDestroyed":null});
        if let Some(problem) = update.problem {
            let val = match problem {
                KeywordObjectError::NotFound => json!({"type":"notFound"}),
                KeywordObjectError::Refused => {
                    json!({"type":"forbidden","description":"the mail server refused the change"})
                }
                KeywordObjectError::Invalid {
                    property,
                    description,
                } => {
                    json!({"type":"invalidProperties","properties":[property],"description":description})
                }
            };
            response["notUpdated"] = json!({id:val});
        } else {
            response["updated"] = json!({id:Value::Null});
        }
        Ok(response)
    }
    fn snapshot(&self) -> Value {
        let db = self.open(false).unwrap();
        let (keywords, seen, flagged): (String, bool, bool) = db
            .query_row(
                "SELECT keywords,seen,flagged FROM emails WHERE id='e1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        json!({"states":{"Email":state(&db,"email_seq").unwrap(),"Mailbox":state(&db,"mailbox_seq").unwrap(),
   "Thread":state(&db,"thread_seq").unwrap()},"keywords":keywords,"seen":seen,"flagged":flagged})
    }
}

fn state(db: &Connection, column: &str) -> rusqlite::Result<String> {
    let sql = match column {
        "email_seq" => "SELECT generation||'-'||email_seq FROM index_meta WHERE id=1 AND ready",
        "mailbox_seq" => "SELECT generation||'-'||mailbox_seq FROM index_meta WHERE id=1 AND ready",
        "thread_seq" => "SELECT generation||'-'||thread_seq FROM index_meta WHERE id=1 AND ready",
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    db.query_row(sql, [], |r| r.get(0))
}
// Reuses the fixture transaction as an acknowledgement double. It owns no
// provider socket or path and can only be created after the harness scope.
struct FixtureKeywordPort<'a> {
    db: Connection,
    calls: &'a Cell<usize>,
}
impl FixtureKeywordPort<'_> {
    fn record(&self, message: &str) -> Result<Option<(u32, BTreeSet<String>)>, KeywordWorkerError> {
        let row: Option<(u32, String)> = self.db.query_row(
            "SELECT m.uid,e.keywords FROM emails e JOIN memberships m ON e.id=m.email_id JOIN mailboxes b ON b.id=m.mailbox_id
             WHERE e.id=? AND e.orphaned_from='' AND m.mailbox_id='m1' AND b.hidden=0",
            [message], |r| Ok((r.get(0)?,r.get(1)?)),
        ).optional().map_err(|_|KeywordWorkerError::Storage)?;
        Ok(row.map(|(uid, raw)| {
            let words = serde_json::from_str::<std::collections::BTreeMap<String, bool>>(&raw)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|(key, on)| on.then_some(key))
                .collect();
            (uid, words)
        }))
    }
}
impl KeywordBackend for FixtureKeywordPort<'_> {
    fn state(&mut self) -> Result<String, KeywordWorkerError> {
        state(&self.db, "email_seq").map_err(|_| KeywordWorkerError::Storage)
    }
    fn ready(&mut self) -> Result<(), KeywordWorkerError> {
        Ok(())
    }
    fn locate(&mut self, message: &str) -> Result<Option<Located>, KeywordWorkerError> {
        // A synthetic fixed epoch; this double never selects a real folder.
        self.record(message).map(|r| r.map(|(uid, keywords)| Located {
            placement: Placement { mailbox: "m1".into(), uid, uid_validity: 1 },
            keywords,
        }))
    }
    fn select(&mut self, target: &Placement) -> Result<(), KeywordWorkerError> {
        assert_eq!(target.mailbox, "m1");
        assert_eq!(target.uid_validity, 1);
        self.calls.set(self.calls.get() + 1);
        Ok(())
    }
    fn store(
        &mut self,
        target: &Placement,
        _mode: StoreMode,
        flags: &[String],
        fetched: &mut dyn FnMut(u32, u64),
    ) -> Result<(), KeywordWorkerError> {
        assert!(!flags.is_empty());
        // Like the Go double, this provider supplies no matching MODSEQ.
        fetched(target.uid.wrapping_add(1), 9000);
        Ok(())
    }
    fn commit(
        &mut self,
        message: &str,
        target: &Placement,
        keywords: &BTreeSet<String>,
        modseq: u64,
    ) -> Result<(), KeywordWorkerError> {
        let (uid, _) = self.record(message)?.ok_or(KeywordWorkerError::Missing)?;
        assert_eq!(uid, target.uid);
        assert_eq!(modseq, 0);
        let next = keywords.iter().map(String::as_str).collect();
        keyword_tx::set_keywords(&mut self.db, "m1", uid, &next, modseq)
            .map_err(|_| KeywordWorkerError::Storage)?;
        Ok(())
    }
    fn reconcile(&mut self, _: &Placement) {
        panic!("unexpected ambiguous write in the successful synthetic sequence");
    }
}

struct RepairCounters {
    scheduled: Cell<usize>,
    stores: RefCell<Vec<StoreMode>>,
}

struct DetachedProvider<'a> {
    counters: &'a RepairCounters,
    startup_state: Option<String>,
    observation: ObservedKeywords,
    wrong_epoch_first: bool,
}

impl AccountKeywordProvider for DetachedProvider<'_> {
    fn startup_state(&mut self) -> Result<String, KeywordWorkerError> {
        self.startup_state.take().ok_or(KeywordWorkerError::Unavailable)
    }
    fn ready(&mut self) -> Result<(), KeywordWorkerError> {
        Ok(())
    }
    fn select(&mut self, target: &Placement) -> Result<(), KeywordWorkerError> {
        assert_eq!(*target, self.observation.placement);
        Ok(())
    }
    fn store(
        &mut self, target: &Placement, mode: StoreMode, flags: &[String],
        _: &mut dyn FnMut(u32, u64),
    ) -> Result<(), KeywordWorkerError> {
        assert_eq!(*target, self.observation.placement);
        self.counters.stores.borrow_mut().push(mode);
        match mode {
            StoreMode::Add => {
                assert!(flags == ["repair"] || flags == ["afterrepair"]);
                Ok(())
            }
            StoreMode::Remove => {
                assert!(flags.iter().any(|f| f == "\\Seen"));
                Err(KeywordWorkerError::Unavailable)
            }
        }
    }
    fn fetch(&mut self, target: &Placement) -> Result<ObservedKeywords, KeywordWorkerError> {
        assert_eq!(*target, self.observation.placement);
        let mut placement = self.observation.placement.clone();
        if std::mem::take(&mut self.wrong_epoch_first) {
            placement.uid_validity += 1;
        }
        Ok(ObservedKeywords {
            placement,
            keywords: self.observation.keywords.clone(),
            modseq: self.observation.modseq,
        })
    }
    fn queue_reconciliation(&mut self, target: &Placement) {
        assert_eq!(*target, self.observation.placement);
        self.counters.scheduled.set(self.counters.scheduled.get() + 1);
    }
}

// In-process provider for the detached Go fixture only. It refuses every
// non-owned fixture id, performs real SQLite writes on the disposable copy,
// and never talks to a mailbox service.
struct DetachedMailboxProvider {
    conn: Connection,
    next: u16,
}

impl DetachedMailboxProvider {
    fn bump(tx: &rusqlite::Transaction<'_>, id: &str, kind: &str) -> rusqlite::Result<()> {
        let seq: i64 = tx.query_row("SELECT seq + 1 FROM index_meta WHERE id=1", [], |r| r.get(0))?;
        tx.execute(
            "INSERT INTO changelog(seq,type,object_id,kind,created_at)
             VALUES(?,'Mailbox',?,?, '2026-12-14 00:00:00+00:00')",
            params![seq, id, kind],
        )?;
        tx.execute("UPDATE index_meta SET seq=?,mailbox_seq=? WHERE id=1", params![seq,seq])?;
        Ok(())
    }
    fn path(
        tx: &rusqlite::Transaction<'_>, parent: &str, leaf: &str,
    ) -> rusqlite::Result<String> {
        if parent.is_empty() { return Ok(leaf.into()); }
        let base: String = tx.query_row("SELECT name FROM mailboxes WHERE id=?", [parent], |r| r.get(0))?;
        Ok(format!("{base}/{leaf}"))
    }
}

impl MailboxProvider for DetachedMailboxProvider {
    fn ready(&mut self) -> Result<(), MailboxFailure> { Ok(()) }

    fn create_confirmed(&mut self, parent: &str, name: &str) -> Result<String, MailboxFailure> {
        if !parent.is_empty() && !parent.starts_with("rehearsal-") { return Err(MailboxFailure::Denied); }
        self.next = self.next.checked_add(1).ok_or(MailboxFailure::Internal)?;
        let id = format!("rehearsal-{}", self.next);
        let result = (|| -> rusqlite::Result<()> {
            let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let path = Self::path(&tx, parent, name)?;
            tx.execute(
                "INSERT INTO mailboxes(id,name,delimiter,parent_id,role,attrs,no_select,subscribed,
                  sort_order,upstream_id,hidden,virtual,label,uid_validity,uid_next,
                  highest_mod_seq,messages,unseen)
                 VALUES(?,?,'/',?,'','[]',0,1,0,'',0,0,'',1,1,0,0,0)",
                params![id,path,parent],
            )?;
            Self::bump(&tx, &id, "created")?;
            tx.commit()
        })();
        result.map(|_| id).map_err(|_| MailboxFailure::Internal)
    }

    fn rename_confirmed(&mut self, id: &str, parent: &str, name: &str) -> Result<(), MailboxFailure> {
        if !id.starts_with("rehearsal-") || !parent.is_empty() && !parent.starts_with("rehearsal-") {
            return Err(MailboxFailure::Denied);
        }
        (|| -> rusqlite::Result<()> {
            let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let path = Self::path(&tx, parent, name)?;
            if tx.execute("UPDATE mailboxes SET name=?,parent_id=? WHERE id=?", params![path,parent,id])? != 1 {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
            Self::bump(&tx, id, "updated")?;
            tx.commit()
        })().map_err(|_| MailboxFailure::Internal)
    }

    fn delete_confirmed(&mut self, id: &str) -> Result<(), MailboxFailure> {
        if !id.starts_with("rehearsal-") { return Err(MailboxFailure::Denied); }
        (|| -> rusqlite::Result<()> {
            let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            if tx.execute("DELETE FROM mailboxes WHERE id=?", [id])? != 1 {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
            Self::bump(&tx, id, "destroyed")?;
            tx.commit()
        })().map_err(|_| MailboxFailure::Internal)
    }
}

#[test]
fn go_email_set_keywords_and_reopen_match_owned_rust_subject() {
    let own = Harness::new();
    let go_temp = own.go_temp();
    let mut go = Command::new("go")
        .args([
            "run",
            "-mod=readonly",
            "-buildvcs=false",
            "./tests/testdata",
            "keyword-set-wire",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("GOPROXY", "off")
        .env("GOTOOLCHAIN", "local")
        .env("TMPDIR", go_temp)
        .env("TEMP", go_temp)
        .env("TMP", go_temp)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(go.stdout.take().unwrap()).lines();
    let mut input = go.stdin.take().unwrap();
    let mut read = || serde_json::from_str::<Value>(&lines.next().unwrap().unwrap()).unwrap();
    let intro = read();
    let fixture = own.claim(Path::new(intro["root"].as_str().unwrap()));
    let starting = fixture.snapshot();
    assert_eq!(starting, intro["before"]);
    // An unrelated synthetic account is not selected from this actor's catalogue.
    assert!(!fixture.scope("demo", "other-fixture-account").unwrap());
    assert!(!fixture.scope("other-fixture-owner", ACCOUNT).unwrap());
    let main_db = fs::read(&fixture.catalog).unwrap();
    let mut app = FixtureApplication::new(&fixture);
    app.check_admin_startup();
    let expect_view = |view: Value, state: &Value| {
        assert_eq!(view["state"], state["states"]["Email"]);
        assert_eq!(view["list"][0]["id"], "e1");
        let expected: Value = serde_json::from_str(state["keywords"].as_str().unwrap()).unwrap();
        assert_eq!(view["list"][0]["keywords"], expected);
    };
    expect_view(app.email_view(), &starting);
    for expected_calls in [1, 1, 1, 2, 3, 3, 3, 4] {
        let case = read();
        let request_bytes = case["input"].as_str().unwrap().as_bytes().to_vec();
        let response = app
            .route(Request::post("/jmap/api").body(request_bytes).unwrap())
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(response.body()).unwrap();
        assert!(!body["sessionState"].as_str().unwrap().is_empty());
        assert_eq!(body["methodResponses"], json!([case["method"]]));
        expect_view(app.email_view(), &case["state"]);
        assert_eq!(fixture.snapshot(), case["state"]);
        assert_eq!(case["workerCalls"], expected_calls);
        assert_eq!(fixture.worker_calls.get(), expected_calls as usize);
        input.write_all(b"committed\n").unwrap();
    }
    let resumed = read();
    assert_eq!(fixture.snapshot(), resumed);
    assert_eq!(resumed["seen"], true);
    expect_view(app.email_view(), &resumed);
    assert_eq!(fs::read(&fixture.catalog).unwrap(), main_db);
    assert_eq!(read(), "subject-closed");
    // Go has closed the detached copy but waits on stdin to preserve the scratch root.
    // Use the real Go-created table/rows for the SQLite repair, but the
    // ambiguous provider response itself is a synthetic double.
    let db = fixture.open(true).unwrap();
    assert_eq!(
        db.execute("UPDATE mailboxes SET uid_validity=19 WHERE id='m1'", []).unwrap(), 1
    );
    let (raw_seq, uid, raw): (u64, u32, String) = db.query_row(
        "SELECT m.mod_seq,m.uid,e.keywords FROM memberships m
         JOIN emails e ON e.id=m.email_id WHERE m.email_id='e1' AND m.mailbox_id='m1'",
        [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
    ).unwrap();
    let seq = std::num::NonZeroU64::new(raw_seq.checked_add(1).unwrap()).unwrap();
    let mut observed: BTreeSet<String> = serde_json::from_str::<
        std::collections::BTreeMap<String, bool>>(&raw).unwrap()
        .into_iter().filter_map(|(name, on)| on.then_some(name)).collect();
    assert!(observed.contains("$seen"));
    assert!(observed.insert("repair"));

    let counters = RepairCounters { scheduled: Cell::new(0), stores: RefCell::new(Vec::new()) };
    let provider = DetachedProvider {
        counters: &counters,
        // Test-only observation from the matching synthetic Go copy.
        startup_state: Some(resumed["states"]["Email"].as_str().unwrap().into()),
        observation: ObservedKeywords {
            placement: Placement { mailbox: "m1".into(), uid, uid_validity: 19 },
            keywords: observed.clone(),
            modseq: seq,
        },
        wrong_epoch_first: true,
    };
    let owner = ScopedKeywordOwner::after_startup_sync(OwnedKeywordIndex::new(db, provider))
        .unwrap();
    let mount = app.detached_mount(owner);
    let args = json!({"accountId":ACCOUNT, "update":{"e1":{"keywords":{"repair":true}}}});
    let err = |kind| json!(["error", {"type":kind}, "owned"]);
    assert_eq!(app.real_dispatch_keyword(args.clone(), &mount, false),
        err("unknownMethod"));
    let mut outside = args.clone();
    outside["accountId"] = json!("outside-fixture");
    assert_eq!(app.real_dispatch_keyword(outside, &mount, true),
        err("accountNotFound"));
    assert!(counters.stores.borrow().is_empty());
    assert_eq!(app.real_dispatch_keyword(args.clone(), &mount, true),
        err("serverFail"));
    assert_eq!(fixture.snapshot(), resumed);
    assert_eq!(counters.scheduled.get(), 1);
    assert_eq!(app.real_dispatch_repair(&mount), Err(KeywordWorkerError::Unavailable));
    assert_eq!(fixture.snapshot(), resumed);
    assert_eq!(app.real_dispatch_keyword(args.clone(), &mount, true),
        err("serverFail"));
    assert_eq!(app.real_dispatch_repair(&mount), Ok(true));
    assert_eq!(app.real_dispatch_repair(&mount), Ok(false));

    let noop = json!({"accountId":ACCOUNT,"update":{"e1":{"keywords/repair":true}}});
    let response = app.real_dispatch_keyword(noop, &mount, true);
    assert_eq!(response[0], "Email/set");
    assert_eq!(response[1]["oldState"], response[1]["newState"]);
    assert_eq!(response[1]["updated"], json!({"e1":null}));
    assert_eq!(fixture.worker_calls.get(), 4);
    assert_eq!(counters.stores.borrow().as_slice(), [StoreMode::Add, StoreMode::Remove]);
    let view = app.email_view();
    let expected: std::collections::BTreeMap<_, _> =
        observed.iter().map(|word| (word, true)).collect();
    assert_eq!(view["list"][0]["keywords"], json!(expected));
    assert_eq!(view["state"], fixture.snapshot()["states"]["Email"]);
    assert_ne!(view["state"], resumed["states"]["Email"]);
    assert_eq!(fs::read(&fixture.catalog).unwrap(), main_db);
    // Known-success provider response without a target FETCH: the existing
    // Go-shaped MODSEQ=0 branch still uses the guarded physical placement.
    let again = json!({"accountId":ACCOUNT,"update":{"e1":{"keywords/afterrepair":true}}});
    let response = app.real_dispatch_keyword(again.clone(), &mount, true);
    assert_eq!(response[0], "Email/set");
    assert_ne!(response[1]["oldState"], response[1]["newState"]);
    assert_eq!(app.email_view()["list"][0]["keywords"]["afterrepair"], true);
    assert_eq!(counters.stores.borrow().as_slice(), [StoreMode::Add, StoreMode::Remove, StoreMode::Add]);
    {
        let provider = DetachedMailboxProvider { conn: fixture.open(true).unwrap(), next: 0 };
        let backend = SqliteMailboxPort::new(fixture.open(false).unwrap(), provider);
        let folders = app.detached_mailboxes(backend);
        let create = json!({"accountId":ACCOUNT, "create":{
            "a-child":{"name":"Folder child","parentId":"#z-parent"},
            "z-parent":{"name":"Folder parent"}
        }});
        let response = app.real_dispatch_mailboxes(create, &folders);
        assert_eq!(response["methodResponses"][0][0], "Mailbox/set");
        let result = &response["methodResponses"][0][1];
        assert_eq!(result["created"]["z-parent"]["id"], "rehearsal-1");
        assert_eq!(result["created"]["a-child"]["id"], "rehearsal-2");
        assert_eq!(response["createdIds"]["a-child"], "rehearsal-2");
        let read = app.read_mailbox("rehearsal-2");
        assert_eq!(read["name"], "Folder child");
        assert_eq!(read["parentId"], "rehearsal-1");

        let deny = json!({"accountId":ACCOUNT,"update":{"rehearsal-1":{"parentId":"rehearsal-2"}},
            "destroy":["rehearsal-1"]});
        let response = app.real_dispatch_mailboxes(deny, &folders);
        let result = &response["methodResponses"][0][1];
        assert_eq!(result["notUpdated"]["rehearsal-1"]["type"], "invalidProperties");
        assert_eq!(result["notDestroyed"]["rehearsal-1"]["type"], "mailboxHasChild");
        assert_eq!(result["oldState"], result["newState"]);

        let rename = json!({"accountId":ACCOUNT,"update":{"rehearsal-2":{"name":"Renamed"}}});
        let response = app.real_dispatch_mailboxes(rename, &folders);
        assert_eq!(response["methodResponses"][0][1]["updated"], json!({"rehearsal-2":null}));
        assert_eq!(app.read_mailbox("rehearsal-2")["name"], "Renamed");

        let delete = json!({"accountId":ACCOUNT,"destroy":["rehearsal-2","rehearsal-2","rehearsal-1"]});
        let response = app.real_dispatch_mailboxes(delete, &folders);
        assert_eq!(response["methodResponses"][0][1]["destroyed"], json!(["rehearsal-2","rehearsal-1"]));
        assert!(app.read_mailbox("rehearsal-2").is_null());
    }
    app.retire();
    assert_eq!(app.real_dispatch_keyword(again, &mount, true), err("unknownMethod"));
    assert_eq!(app.real_dispatch_repair(&mount), Err(KeywordWorkerError::Unavailable));
    drop(mount);
    app.close();
    drop(input);
    assert!(go.wait().unwrap().success());
}
