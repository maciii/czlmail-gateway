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
use czlmail_gateway::{protocol::blob_routes::{DetachedBlobs, UploadIdentitySource},uploads::{OwnedUploads, UploadError, go_id}};
use czlmail_gateway::protocol::events::{DetachedEventHub, ScopedEventEmitter};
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
    emitter: ScopedEventEmitter,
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
    fn on_index_commit(&mut self, states: &std::collections::BTreeMap<&'static str, String>) {
        self.emitter.committed(states).unwrap();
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

struct FixtureUploadIds;
impl UploadIdentitySource for FixtureUploadIds {
    fn next(&mut self) -> Result<(u64,[u8;10]), UploadError> {
        Ok((1720000000042,[17;10]))
    }
}

struct FixtureAppend {
    db: Connection,
}
impl czlmail_gateway::protocol::email_import::AccountAppender for FixtureAppend {
    fn ready(&mut self)->Result<(),czlmail_gateway::protocol::email_import::ImportError>{Ok(())}
    fn multiple_mailboxes(&self)->bool{false}
    fn now(&self)->chrono::DateTime<chrono::Utc>{
        chrono::DateTime::parse_from_rfc3339("2026-12-14T02:00:00Z").unwrap().with_timezone(&chrono::Utc)
    }
    fn append(&mut self,folder:&str,bytes:&[u8],words:&BTreeSet<String>,received:chrono::DateTime<chrono::Utc>)
        ->Result<czlmail_gateway::protocol::email_import::Appended,czlmail_gateway::protocol::email_import::ImportError>{
        use czlmail_gateway::protocol::email_import::{Appended,ImportError};
        assert_eq!(folder,"m1");
        assert!(bytes.starts_with(b"From: import@example.invalid"));
        let flags=serde_json::to_string(&words.iter().map(|key|(key,true))
            .collect::<std::collections::BTreeMap<_,_>>()).unwrap();
        let at=received.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
        let task=(|| ->rusqlite::Result<()>{
            let tx=self.db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute("INSERT INTO emails(id,thread_id,received_at,size,keywords,seen,orphaned_from,
                subject,preview,from_addr,to_addr,refs)
                VALUES('import-fixture','import-thread',?,?,?,1,'','Imported','Synthetic','[]','[]','[]')",
                params![at,bytes.len() as i64,flags])?;
            tx.execute("INSERT INTO memberships(mailbox_id,uid,email_id,mod_seq)
                VALUES('m1',900,'import-fixture',0)",[])?;
            let next:i64=tx.query_row("SELECT seq+1 FROM index_meta WHERE id=1",[],|r|r.get(0))?;
            tx.execute("INSERT INTO changelog(seq,type,object_id,kind,created_at)
                VALUES(?,'Email','import-fixture','created',?)",params![next,at])?;
            tx.execute("UPDATE index_meta SET seq=?,email_seq=? WHERE id=1",params![next,next])?;
            tx.commit()
        })();
        task.map(|_|Appended::Indexed("import-fixture".into())).map_err(|_|ImportError::Storage)
    }
}


struct FixtureDraftAppend{db:Connection}
impl czlmail_gateway::protocol::email_import::AccountAppender for FixtureDraftAppend{
    fn ready(&mut self)->Result<(),czlmail_gateway::protocol::email_import::ImportError>{Ok(())}
    fn multiple_mailboxes(&self)->bool{false}
    fn draft_nonce(&mut self)->Option<[u8;16]>{Some([0xa7;16])}
    fn now(&self)->chrono::DateTime<chrono::Utc>{
        chrono::DateTime::parse_from_rfc3339("2026-12-14T02:00:00Z").unwrap().to_utc()
    }
    fn append(&mut self,folder:&str,bytes:&[u8],words:&BTreeSet<String>,received:chrono::DateTime<chrono::Utc>)
        ->Result<czlmail_gateway::protocol::email_import::Appended,czlmail_gateway::protocol::email_import::ImportError>{
        use czlmail_gateway::protocol::email_import::{Appended,ImportError};
        assert_eq!(folder,"m1");
        assert!(words.contains("$draft"));
        let contents=std::str::from_utf8(bytes).unwrap();
        assert!(contents.contains("X-Fixture: safe\r\n"));
        assert!(contents.contains("multipart/mixed"));
        assert!(contents.contains("Subject: Test draft\r\n"));
        let at=received.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
        (|| ->rusqlite::Result<()>{
            let tx=self.db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute("INSERT INTO emails(id,thread_id,received_at,size,keywords,seen,orphaned_from,
                subject,preview,from_addr,to_addr,refs)
                VALUES('draft-fixture','draft-thread',?,?,'{\"$draft\":true}',0,'','Test draft','','[]','[]','[]')",
                params![at,bytes.len() as i64])?;
            tx.execute("INSERT INTO memberships(mailbox_id,uid,email_id,mod_seq) VALUES('m1',901,'draft-fixture',0)",[])?;
            let next:i64=tx.query_row("SELECT seq+1 FROM index_meta WHERE id=1",[],|r|r.get(0))?;
            tx.execute("INSERT INTO changelog(seq,type,object_id,kind,created_at)
                VALUES(?,'Email','draft-fixture','created',?)",params![next,at])?;
            tx.execute("UPDATE index_meta SET seq=?,email_seq=? WHERE id=1",params![next,next])?;
            tx.commit()
        })().map(|_|Appended::Indexed("draft-fixture".into())).map_err(|_|ImportError::Storage)
    }
}

struct FixtureBatchChange {
    db:Connection,
    observed:std::rc::Rc<RefCell<Vec<&'static str>>>,
}
impl czlmail_gateway::protocol::batch_index::AccountMutator for FixtureBatchChange{
    fn ready(&mut self)->Result<(),czlmail_gateway::protocol::batch_email::WriteError>{Ok(())}
    fn supports_labels(&self)->bool{false}
    fn move_acknowledged(&mut self,ids:&[String],target:&str)->Result<(),czlmail_gateway::protocol::batch_email::WriteError>{
        use czlmail_gateway::protocol::batch_email::WriteError;
        assert_eq!(ids,["import-fixture"]);
        assert_eq!(target,"rehearsal-1");
        self.observed.borrow_mut().push("move");
        self.db.execute("UPDATE memberships SET mailbox_id=? WHERE email_id='import-fixture'",
            [target]).map(|_|()).map_err(|_|WriteError::Storage)
    }
    fn labels_acknowledged(&mut self,_:&[String],_:&czlmail_gateway::protocol::batch_email::Delta)
        ->Result<(),czlmail_gateway::protocol::batch_email::WriteError>{
        Err(czlmail_gateway::protocol::batch_email::WriteError::Refused)
    }
    fn keywords_acknowledged(&mut self,ids:&[String],delta:&czlmail_gateway::protocol::batch_email::Delta)
        ->Result<(),czlmail_gateway::protocol::batch_email::WriteError>{
        use czlmail_gateway::protocol::batch_email::WriteError;
        assert_eq!(ids,["import-fixture"]);
        self.observed.borrow_mut().push("keywords");
        let (mailbox,uid,raw):(String,u32,String)=self.db.query_row(
            "SELECT m.mailbox_id,m.uid,e.keywords FROM memberships m JOIN emails e ON e.id=m.email_id
             WHERE m.email_id='import-fixture'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
        ).map_err(|_|WriteError::Storage)?;
        assert_eq!(mailbox,"rehearsal-1");
        let mut words:BTreeSet<String>=serde_json::from_str::<std::collections::BTreeMap<String,bool>>(&raw)
            .unwrap().into_iter().filter_map(|(k,on)|on.then_some(k)).collect();
        words.extend(delta.add.iter().cloned());
        for key in &delta.remove{words.remove(key);}
        keyword_tx::set_keywords(&mut self.db,&mailbox,uid,&words.iter().map(String::as_str).collect(),0)
            .map(|_|()).map_err(|_|WriteError::Storage)
    }
    fn destroy_acknowledged(&mut self,ids:&[String])->Result<(),czlmail_gateway::protocol::batch_email::WriteError>{
        use czlmail_gateway::protocol::batch_email::WriteError;
        assert_eq!(ids,["import-fixture"]);
        self.observed.borrow_mut().push("destroy");
        (|| -> rusqlite::Result<()> {
            let tx=self.db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute("DELETE FROM memberships WHERE email_id='import-fixture'",[])?;
            tx.execute("DELETE FROM emails WHERE id='import-fixture'",[])?;
            let seq:i64=tx.query_row("SELECT seq+1 FROM index_meta WHERE id=1",[],|r|r.get(0))?;
            tx.execute("INSERT INTO changelog(seq,type,object_id,kind,created_at)
                VALUES(?,'Email','import-fixture','destroyed','2026-12-14 00:00:00+00:00')",[seq])?;
            tx.execute("UPDATE index_meta SET seq=?,email_seq=? WHERE id=1",params![seq,seq])?;
            tx.commit()
        })().map_err(|_|WriteError::Storage)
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
    assert!(observed.insert("repair".to_owned()));

    let counters = RepairCounters { scheduled: Cell::new(0), stores: RefCell::new(Vec::new()) };
    let hub = DetachedEventHub::default();
    let (events, emitter) = app.detached_events(&hub);
    assert_eq!(events.heartbeat_interval().unwrap(), 1);
    let provider = DetachedProvider {
        emitter,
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
    assert!(events.state_frame().unwrap().is_none());
    assert_eq!(app.real_dispatch_repair(&mount), Ok(true));
    let frame = events.state_frame().unwrap().unwrap();
    let raw = frame.strip_prefix("event: state
data: ").unwrap().trim_end();
    let update: Value = serde_json::from_str(raw).unwrap();
    assert_eq!(update["@type"], "StateChange");
    assert_eq!(update["changed"][ACCOUNT]["Email"], fixture.snapshot()["states"]["Email"]);
    assert!(update["changed"][ACCOUNT]["Mailbox"].is_null());
    assert!(events.finished());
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
    // Test-only historical rows, added after the old Go comparison has
    // finished. No submission/public send method is installed.
    {
        let db = Connection::open_with_flags(&fixture.catalog,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW).unwrap();
        db.execute(
            "INSERT INTO identities(public_id,account_id,source,name,email,reply_to,bcc,
                  text_signature,html_signature) VALUES('synthetic-identity',?,'primary','Demo',
                  'demo@example.invalid','[]','[]','','')", [ACCOUNT],
        ).unwrap();
        db.execute(
            "INSERT INTO email_submissions(public_id,account_id,identity_id,email_id,thread_id,envelope,
                  send_at,undo_status,delivery_status,content_hash,created_at)
             VALUES('sent-1',?,'synthetic-identity','e1','t1','{}','2026-12-14 00:00:00+00:00',
                  'final','{}','synthetic-content','2026-12-14 00:00:00+00:00')", [ACCOUNT],
        ).unwrap();
        db.execute(
            "INSERT INTO object_changes(account_id,type,object_id,kind,created_at)
             VALUES(?,'EmailSubmission','sent-1','created','2026-12-14 00:00:00+00:00')", [ACCOUNT],
        ).unwrap();
        drop(db);
        app.enable_submission_history();
        let identity = app.read_submission("Identity/get", json!({"accountId":ACCOUNT,"properties":["email"]}));
        assert_eq!(identity[0], "Identity/get");
        assert_eq!(identity[1]["list"][0], json!({"id":"synthetic-identity","email":"demo@example.invalid"}));
        let submission = app.read_submission("EmailSubmission/get",json!({"accountId":ACCOUNT,"ids":["sent-1","elsewhere"],"properties":["emailId"]}));
        assert_eq!(submission[1]["list"][0], json!({"id":"sent-1","emailId":"e1"}));
        assert_eq!(submission[1]["notFound"], json!(["elsewhere"]));
        let changes = app.read_submission("EmailSubmission/changes", json!({"accountId":ACCOUNT,"sinceState":"0"}));
        assert_eq!(changes[1]["created"], json!(["sent-1"]));
        let query = app.read_submission("EmailSubmission/query", json!({"accountId":ACCOUNT,"filter":{"emailIds":["e1"]},"calculateTotal":true}));
        assert_eq!(query[1]["ids"], json!(["sent-1"]));
        assert_eq!(query[1]["total"], 1);
        let foreign = app.read_submission("EmailSubmission/get", json!({"accountId":"other-fixture"}));
        assert_eq!(foreign[0], "error");
        assert_eq!(foreign[1]["type"], "accountNotFound");
        let no_send = app.read_submission("EmailSubmission/set", json!({"accountId":ACCOUNT,"create":{}}));
        assert_eq!(no_send[0], "error");
        assert_eq!(no_send[1]["type"], "unknownMethod");
        use czlmail_gateway::protocol::identity_set::{AliasSource,LegacyIdentityCommands};
        struct FixtureAlias(Option<String>);
        impl AliasSource for FixtureAlias {
            fn next_id(&mut self)->Option<String>{self.0.take()}
            fn time(&mut self)->chrono::DateTime<chrono::Utc>{
                chrono::DateTime::parse_from_rfc3339("2026-12-14T00:00:00Z").unwrap().to_utc()
            }
        }
        let main = Connection::open_with_flags(&fixture.catalog,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW).unwrap();
        let alias = "iaaaaaaaaaaaaaaaaaaaa";
        let writer=app.detached_identities(LegacyIdentityCommands::owned(main,FixtureAlias(Some(alias.into()))));
        let before=identity[1]["state"].as_str().unwrap();
        let response=app.mutate_identity(json!({"accountId":ACCOUNT,"ifInState":before,"create":{
            "same":{"email":"DEMO@example.invalid","name":"Local alias"},
            "other":{"email":"elsewhere@example.invalid"}},
            "destroy":["synthetic-identity"]}),&writer);
        assert_eq!(response["methodResponses"][0][1]["created"]["same"]["id"],alias);
        assert_eq!(response["methodResponses"][0][1]["notCreated"]["other"]["type"],"forbiddenFrom");
        assert_eq!(response["methodResponses"][0][1]["notDestroyed"]["synthetic-identity"]["type"],"forbidden");
        let response=app.read_submission("Identity/changes",json!({"accountId":ACCOUNT,"sinceState":before}));
        assert_eq!(response[1]["created"],json!([alias]));
        let response=app.mutate_identity(json!({"accountId":ACCOUNT,"update":{
            (alias):{"name":"Renamed alias","replyTo":null}}}),&writer);
        assert_eq!(response["methodResponses"][0][1]["updated"],json!({(alias):null}));
        let response=app.read_submission("Identity/get",json!({"accountId":ACCOUNT,"ids":[alias]}));
        assert_eq!(response[1]["list"][0]["name"],"Renamed alias");
        let response=app.mutate_identity(json!({"accountId":ACCOUNT,"destroy":[alias]}),&writer);
        assert_eq!(response["methodResponses"][0][1]["destroyed"],json!([alias]));

    }
    {
        let blobs_dir = fixture.root.join("blobs");
        fs::create_dir(&blobs_dir).unwrap();
        let store = OwnedUploads::claim_existing(&blobs_dir).unwrap();
        let blob = DetachedBlobs::new(store, FixtureUploadIds);
        let message = b"From: import@example.invalid
Subject: Synthetic

Synthetic attachment bytes";
        let bytes = app.detached_blob(
            Request::post(format!("/jmap/upload/{ACCOUNT}/")).header("content-type","text/plain")
                .body(message.to_vec()).unwrap(), &blob,
        );
        assert_eq!(bytes.status(), StatusCode::OK);
        let result: Value = serde_json::from_slice(bytes.body()).unwrap();
        let id = result["blobId"].as_str().unwrap();
        assert_eq!(id, go_id(1720000000042, [17;10]));
        assert_eq!(result["accountId"], ACCOUNT);
        assert_eq!(result["size"], message.len());
        let owner: Value = serde_json::from_slice(
            &fs::read(blobs_dir.join(format!("{id}.json"))).unwrap()
        ).unwrap();
        assert_eq!(owner["userId"], "demo");
        assert_eq!(owner["accountId"], ACCOUNT);
        let read = app.detached_blob(Request::get(
            format!("/jmap/download/{ACCOUNT}/{id}/note.txt?type=text%2Fplain"))
            .header("range","bytes=0-8").body(Vec::new()).unwrap(), &blob);
        assert_eq!(read.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(read.body().as_slice(), &message[..9]);
        assert_eq!(read.headers()["content-disposition"], "attachment; filename=\"note.txt\"");
        assert_eq!(read.headers()["content-security-policy"], "sandbox");
        let foreign = app.detached_blob(Request::get(format!("/jmap/download/other/{id}/note.txt"))
            .body(Vec::new()).unwrap(), &blob);
        assert_eq!(foreign.status(), StatusCode::NOT_FOUND);
        let absent = app.detached_blob(Request::get(format!("/jmap/download/{ACCOUNT}/q-other/note.txt"))
            .body(Vec::new()).unwrap(), &blob);
        assert_eq!(absent.status(), StatusCode::NOT_FOUND);
        let id = id.to_owned();
        drop(blob);
        let importer = czlmail_gateway::protocol::email_import::ImportService::from_owned_parts(
            "demo".into(),ACCOUNT.into(),fixture.open(false).unwrap(),
            OwnedUploads::claim_existing(&blobs_dir).unwrap(),FixtureAppend{db:fixture.open(true).unwrap()});
        let mounted=app.detached_import(importer);
        let imported=app.import_uploaded(json!({"accountId":ACCOUNT,"emails":{"upload":{
            "blobId":id,"mailboxIds":{"m1":true},"keywords":{"$seen":true}
        }}}),&mounted);
        assert_eq!(imported["methodResponses"][0][0],"Email/import");
        let created=&imported["methodResponses"][0][1]["created"]["upload"];
        assert_eq!(created["id"],"import-fixture");
        use sha2::Digest;
        let cache=fixture.root.join("cache").join("mail").join(ACCOUNT);
        fs::create_dir_all(&cache).unwrap();
        let sha=sha2::Sha256::digest(b"import-fixture\0");
        let cached:String=sha[..16].iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join("");
        fs::write(cache.join(format!("{cached}~abcdef01")),b"fixture stored mail").unwrap();
        let req=Request::get(format!("/jmap/download/{ACCOUNT}/mimport-fixture/file.eml?type=message%2Frfc822"))
            .header(http::header::RANGE,"bytes=0-6").body(Vec::new()).unwrap();
        let media=app.download_cached(req);
        assert_eq!(media.status(),StatusCode::PARTIAL_CONTENT);
        assert_eq!(media.body().as_slice(),b"fixture");
        let foreign=Request::get("/jmap/download/elsewhere/mimport-fixture/file.eml")
            .body(Vec::new()).unwrap();
        assert_eq!(app.download_cached(foreign).status(),StatusCode::NOT_FOUND);

        assert_eq!(created["threadId"],"import-thread");
        assert_eq!(created["blobId"],"mimport-fixture");
        let absent=app.import_uploaded(json!({"accountId":ACCOUNT,"emails":{"wrong":{
            "blobId":"q-unknown","mailboxIds":{"m1":true}
        }}}),&mounted);
        assert_eq!(absent["methodResponses"][0][1]["notCreated"]["wrong"]["type"],"blobNotFound");
        let f=DetachedMailboxProvider {conn:fixture.open(true).unwrap(), next:0};
        let folders=app.detached_mailboxes(SqliteMailboxPort::new(fixture.open(false).unwrap(),f));
        let added=app.real_dispatch_mailboxes(json!({"accountId":ACCOUNT,
            "create":{"destination":{"name":"Fixture destination"}}}),&folders);
        assert_eq!(added["methodResponses"][0][1]["created"]["destination"]["id"],"rehearsal-1");
        let observed=std::rc::Rc::new(RefCell::new(Vec::new()));
        let owner=czlmail_gateway::protocol::batch_index::SqliteEmailChanges::new(
            fixture.open(false).unwrap(),FixtureBatchChange{db:fixture.open(true).unwrap(),observed:observed.clone()});
        let updates=app.detached_batch_emails(owner);
        let mut routes=czlmail_gateway::protocol::DetachedRoutes::new();
        routes.import(&mounted).unwrap();
        routes.email_batches(&updates).unwrap();
        assert_eq!(routes.email_batches(&updates),Err(czlmail_gateway::protocol::RouteError::Duplicate));
        let response=app.bundle(json!([
            ["Core/echo",{"selected":ACCOUNT},"source"],
            ["Email/set",{"#accountId":{"name":"Core/echo","resultOf":"source","path":"/selected"},
                "update":{"import-fixture":{"mailboxIds":{"rehearsal-1":true},"keywords/$flagged":true}}},"write"],
            ["Email/get",{"accountId":ACCOUNT,"ids":["import-fixture"],"properties":["keywords"]},"read"],
            ["Email/set",{"accountId":"elsewhere","destroy":["import-fixture"]},"foreign"]
        ]),&routes);
        assert_eq!(response["methodResponses"][1][1]["updated"],json!({"import-fixture":null}));
        assert_eq!(response["methodResponses"][2][1]["list"][0]["keywords"]["$flagged"],true);
        assert_eq!(response["methodResponses"][3][1]["type"],"accountNotFound");
        assert!(response.get("createdIds").is_none());
        assert_eq!(observed.borrow().as_slice(),["move","keywords"]);
        let flags:String=fixture.open(false).unwrap().query_row(
            "SELECT keywords FROM emails WHERE id='import-fixture'",[],|r|r.get(0)).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&flags).unwrap()["$flagged"],true);
        let response=app.batch_emails(json!({"accountId":ACCOUNT,
            "destroy":["import-fixture","import-fixture"]}),&updates);
        assert_eq!(response["methodResponses"][0][1]["destroyed"],json!(["import-fixture"]));
        assert_eq!(observed.borrow().as_slice(),["move","keywords","destroy"]);

        let owning=czlmail_gateway::protocol::email_import::ImportService::from_owned_parts(
            "demo".into(),ACCOUNT.into(),fixture.open(false).unwrap(),OwnedUploads::claim_existing(&blobs_dir).unwrap(),
            FixtureDraftAppend{db:fixture.open(true).unwrap()});
        let write=app.detached_full_mail(owning,
            czlmail_gateway::protocol::batch_index::SqliteEmailChanges::new(
                fixture.open(false).unwrap(),FixtureBatchChange{db:fixture.open(true).unwrap(),observed:observed.clone()}));
        let mut routes=czlmail_gateway::protocol::DetachedRoutes::new();
        routes.email_writes(&write).unwrap();
        let envelope=json!({"accountId":ACCOUNT,
            "create":{"draft":{"mailboxIds":{"m1":true},"keywords":{"$draft":true},
                "from":[{"email":"demo@example.invalid"}],"to":[{"email":"recipient@example.invalid"}],
                "subject":"Test draft","header:X-Fixture:asText":"safe", "textBody":[{"partId":"plain","type":"text/plain"}],
                "bodyValues":{"plain":{"value":"detached draft"}},
                "attachments":[{"blobId":id,"name":"fixture.eml"}]}}});
        let result=app.bundle(json!([["Email/set",envelope,"compose"],
            ["Email/get",{"accountId":ACCOUNT,"ids":["draft-fixture"],"properties":["subject"]},"read"]]),&routes);
        assert_eq!(result["methodResponses"][0][1]["created"]["draft"]["id"],"draft-fixture");
        assert_eq!(result["methodResponses"][1][1]["list"][0]["subject"],"Test draft");
        let forbidden=app.bundle(json!([["Email/set",{"accountId":ACCOUNT,"create":{"bad":{
            "mailboxIds":{"m1":true},"header:X-Fixture:asRaw":"valid\r\nInjected: invalid"}}},"bad"]]),&routes);
        assert_eq!(forbidden["methodResponses"][0][1]["notCreated"]["bad"]["type"],"invalidProperties");


    }
    {
        use sha2::{Digest,Sha256};
        let token = "a".repeat(43); // fixed, synthetic cookie, not a real session
        let digest: String = Sha256::digest(token.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        let db = Connection::open_with_flags(&fixture.catalog,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW).unwrap();
        db.execute(
            "INSERT INTO admin_sessions(token_hash,user_id,last_seen_at,expires_at)
             SELECT ?,id,'2026-12-14 00:00:00+00:00','2026-12-15 00:00:00+00:00'
             FROM users WHERE public_id='demo'", [digest],
        ).unwrap();
        drop(db);
        app.exercise_legacy_cookie_resolution(&token);
    }
    {
        use std::sync::Arc;
        use czlmail_gateway::maintenance::{DetachedMaintenance,Task};
        let db = Connection::open_with_flags(&fixture.catalog,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW).unwrap();
        db.execute("INSERT INTO admin_sessions(token_hash,user_id,last_seen_at,expires_at)
            SELECT 'synthetic-expired-hash',id,'2026-11-14 00:00:00+00:00','2026-12-10 00:00:00+00:00'
            FROM users WHERE public_id='demo'", []).unwrap();
        let tasks = Arc::new(DetachedMaintenance::from_owned_catalogue(db));
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-14T01:00:00Z").unwrap().with_timezone(&chrono::Utc);
        let run = tasks.run(Task::AdminSessions, false, now.clone(), || now.clone()).unwrap().unwrap();
        assert_eq!(run["ok"], true);
        assert_eq!(run["result"], "deleted 1");
        assert!(tasks.run(Task::AdminSessions, false, now.clone(), || now.clone()).unwrap().is_none());
        assert!(tasks.stop().unwrap());
        assert_eq!(app.task_status(tasks.clone())[0]["lastRun"], run);
    }
    {
        use czlmail_gateway::protocol::submission_set::{Acceptance,AccountDelivery,DeliveryFailure,Draft,Envelope,SentAction,SubmissionWriter};
        struct FakeDelivered { calls: std::rc::Rc<Cell<u32>>, filings:std::rc::Rc<Cell<u32>>, index:Connection }
        impl AccountDelivery for FakeDelivered {
            fn supports_post_send(&self)->bool{true}
            fn mail_state(&mut self)->Result<String,DeliveryFailure>{
                self.index.query_row("SELECT generation||'-'||email_seq FROM index_meta WHERE id=1",
                    [],|r|r.get(0)).map_err(|_|DeliveryFailure::Internal)
            }
            fn finish_sent(&mut self,email:&str,action:&SentAction)->Result<(),DeliveryFailure>{
                assert_eq!(email,"e1");
                let SentAction::Patch(p)=action else {panic!("unexpected fixture Sent action")};
                assert_eq!(p["keywords/fixture-filing"],true);
                let (mailbox,uid,raw):(String,u32,String)=self.index.query_row(
                    "SELECT m.mailbox_id,m.uid,e.keywords FROM memberships m JOIN emails e ON e.id=m.email_id
                     WHERE m.email_id=? ORDER BY m.mailbox_id LIMIT 1",[email],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
                ).map_err(|_|DeliveryFailure::Internal)?;
                let mut words:BTreeSet<String>=serde_json::from_str::<std::collections::BTreeMap<String,bool>>(&raw)
                    .unwrap().into_iter().filter_map(|(k,on)|on.then_some(k)).collect();
                words.insert("fixture-filing".into());
                let borrowed=words.iter().map(String::as_str).collect();
                keyword_tx::set_keywords(&mut self.index,&mailbox,uid,&borrowed,0)
                    .map_err(|_|DeliveryFailure::Internal)?;
                self.filings.set(self.filings.get()+1);
                Ok(())
            }

            fn load_draft(&mut self,id:&str)->Result<Draft,DeliveryFailure>{
                if id!="e1" {return Err(DeliveryFailure::MissingDraft);}
                Ok(Draft{email:"e1".into(),thread:"t1".into(),message_id:"<synthetic@example.invalid>".into(),
                    bytes:b"test only".to_vec(),from:vec!["demo@example.invalid".into()],sender:Vec::new(),
                    recipients:vec!["receiver@example.invalid".into()]})
            }
            fn uses_header_recipients(&self)->bool {false}
            fn allocate_submission_id(&mut self)->Result<String,DeliveryFailure>{Ok("sabcdefghijklmnopqrst".into())}
            fn deliver(&mut self,_:&Draft,env:&Envelope)->Result<Acceptance,DeliveryFailure>{
                assert_eq!(env.from,"demo@example.invalid");
                assert_eq!(env.recipients,["receiver@example.invalid"]);
                self.calls.set(self.calls.get()+1);
                Ok(Acceptance{sent_email:None,sent_thread:None,delivered_message_id:None})
            }
            fn now(&self)->chrono::DateTime<chrono::Utc>{
                chrono::DateTime::parse_from_rfc3339("2026-12-14T01:00:00Z").unwrap().with_timezone(&chrono::Utc)
            }
        }
        let db=Connection::open_with_flags(&fixture.catalog,
            OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NOFOLLOW).unwrap();
        let calls=std::rc::Rc::new(Cell::new(0));
        let filings=std::rc::Rc::new(Cell::new(0));
        let writer=SubmissionWriter::new(ACCOUNT.into(),db,FakeDelivered{calls:calls.clone(),
            filings:filings.clone(),index:fixture.open(true).unwrap()});
        let mount=app.detached_submission(writer);
        let arg=json!({"accountId":ACCOUNT,"create":{"first":{"identityId":"synthetic-identity","emailId":"e1"}},
            "onSuccessUpdateEmail":{"#first":{"keywords/fixture-filing":true}}});
        let sent=app.write_submission(arg.clone(),&mount);
        assert_eq!(sent["methodResponses"][0][0],"EmailSubmission/set");
        let result=&sent["methodResponses"][0][1];
        let id=result["created"]["first"]["id"].as_str().unwrap();
        assert_eq!(result["created"]["first"]["undoStatus"],"final");
        assert_eq!(sent["createdIds"]["first"],id);
        assert_eq!(sent["methodResponses"][1][0],"Email/set");
        assert_eq!(sent["methodResponses"][1][1]["updated"],json!({"e1":null}));
        assert_eq!(filings.get(),1);
        let retry=app.write_submission(arg,&mount);
        assert_eq!(retry["methodResponses"][0][1]["created"]["first"]["id"],id);
        assert_eq!(retry["methodResponses"].as_array().unwrap().len(),1);
        assert_eq!(filings.get(),1);
        assert_eq!(calls.get(),1);
        let out=app.read_submission("EmailSubmission/get", json!({"accountId":ACCOUNT,"ids":[id]}));
        assert_eq!(out[1]["list"][0]["id"],id);
        let canceled=app.write_submission(json!({"accountId":ACCOUNT,"update":{id:{"undoStatus":"canceled"}}}),&mount);
        assert_eq!(canceled["methodResponses"][0][1]["notUpdated"][id]["type"],"cannotUnsend");
    }
    app.retire();
    assert_eq!(app.real_dispatch_keyword(again, &mount, true), err("unknownMethod"));
    assert_eq!(app.real_dispatch_repair(&mount), Err(KeywordWorkerError::Unavailable));
    drop(mount);
    app.close();
    drop(input);
    assert!(go.wait().unwrap().success());
}
