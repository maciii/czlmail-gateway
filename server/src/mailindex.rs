//! Read the Go gateway's existing SQLite index. The caller is responsible for
//! authorizing the account; no path or lookup here establishes authorization.
use rusqlite::{Connection, OpenFlags, Transaction, params};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

#[cfg(feature = "offline-protocol")]
pub(crate) mod email_query;
#[cfg(feature = "offline-protocol")]
pub mod folder_sync;
#[cfg(feature = "offline-protocol")]
pub(crate) mod keyword_tx;
#[cfg(feature = "offline-protocol")]
pub(crate) mod mailbox;
#[cfg(feature = "offline-protocol")]
pub(crate) mod metadata;
#[cfg(feature = "offline-protocol")]
pub(crate) mod thread;

const MAX_CHANGES: usize = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Object {
    Mailbox,
    Email,
    Thread,
}

impl Object {
    fn name(self) -> &'static str {
        match self {
            Self::Mailbox => "Mailbox",
            Self::Email => "Email",
            Self::Thread => "Thread",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid account id")]
    InvalidAccount,
    #[error("maxChanges must be positive")]
    InvalidLimit,
    #[error("mailindex: first sync not finished")]
    NotReady,
    #[error("mailindex: cannot calculate changes")]
    CannotCalculate,
    #[error("invalid stored upstream timestamp")]
    BadTimestamp,
    #[error("upstream is paused")]
    UpstreamPaused,
    #[error("previous runner is still active")]
    RunnerActive,
    #[error("index unavailable")]
    Storage(#[from] rusqlite::Error),
}

impl Error {
    /// Never forward SQLite error strings or local paths to a client.
    pub fn method_error(&self) -> Value {
        match self {
            Self::InvalidAccount => json!({"type":"accountNotFound"}),
            Self::InvalidLimit => json!({"type":"invalidArguments","description":self.to_string()}),
            Self::NotReady => {
                json!({"type":"serverUnavailable","czlUpstream":{"status":"syncing","code":50310}})
            }
            Self::CannotCalculate => json!({"type":"cannotCalculateChanges"}),
            Self::BadTimestamp | Self::Storage(_) | Self::UpstreamPaused | Self::RunnerActive => {
                json!({"type":"serverFail"})
            }
        }
    }
}

pub struct Index {
    db: Connection,
    account_id: String,
}

impl Index {

    /// Read only the legacy metadata needed to authorize a cached section.
    /// A destroyed draft's timestamp is returned for explicit host-clock
    /// comparison; callers must not return expired bytes from a leftover file.
    #[cfg(feature="offline-protocol")]
    pub(crate) fn detached_cache_layout(&self,id:&str)->Result<Option<(String,Option<String>)>,Error>{
        use rusqlite::OptionalExtension;
        let tx=self.db.unchecked_transaction()?;
        let live:Option<String>=tx.query_row(
            "SELECT coalesce(body_structure,'') FROM emails WHERE id=? AND orphaned_from=''",
            [id],|r|r.get(0)).optional()?;
        let data=match live{
            Some(layout)=>Some((layout,None)),
            None=>tx.query_row(
                "SELECT body_structure,deleted_at FROM deleted_drafts WHERE email_id=? LIMIT 1",
                [id],|r|Ok((r.get(0)?,Some(r.get(1)?)))).optional()?,
        };
        tx.commit()?;
        Ok(data)
    }

    pub(crate) fn valid_id(id: &str) -> bool {
        (1..=64).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    }
    #[cfg(feature = "offline-protocol")]
    pub(crate) fn ready(&self) -> Result<bool, Error> {
        Ok(self
            .db
            .query_row("SELECT ready FROM index_meta WHERE id=1", [], |row| {
                row.get(0)
            })?)
    }
    /// The root is a trusted service-owned directory, not a request parameter.
    /// Do not use immutable mode: a committed WAL can contain the latest state.

    #[cfg(feature="offline-protocol")]
    pub(crate) fn open_detached_writer(root:&Path,account:&str)->Result<Connection,Error>{
        if !Self::valid_id(account){return Err(Error::InvalidAccount);}
        let path=root.join("upstreams").join(format!("{account}.sqlite"));
        let db=Connection::open_with_flags(path,
            OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
        db.pragma_update(None,"trusted_schema",false)?;
        db.busy_timeout(Duration::from_secs(5))?;
        Ok(db)
    }

    pub fn open(root: &Path, account_id: &str) -> Result<Self, Error> {
        if !Self::valid_id(account_id) {
            return Err(Error::InvalidAccount);
        }
        let path = root.join("upstreams").join(format!("{account_id}.sqlite"));
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.pragma_update(None, "query_only", true)?;
        db.pragma_update(None, "trusted_schema", false)?;
        Ok(Self {
            db,
            account_id: account_id.into(),
        })
    }

    /// Read state and changes in one consistent snapshot, including the trim
    /// watermark and any hidden mailbox exclusions.
    pub fn changes(
        &mut self,
        object: Object,
        since: &str,
        max: Option<i64>,
    ) -> Result<Value, Error> {
        let max = match max {
            Some(n) if n <= 0 => return Err(Error::InvalidLimit),
            Some(n) => n.min(MAX_CHANGES as i64) as usize,
            None => MAX_CHANGES,
        };
        let tx = self.db.transaction()?;
        let (generation, min_seq, last, ready) = tx.query_row(
            "SELECT generation, min_seq, mailbox_seq, email_seq, thread_seq, ready
             FROM index_meta WHERE id=1",
            [],
            |row| {
                let column = match object {
                    Object::Mailbox => 2,
                    Object::Email => 3,
                    Object::Thread => 4,
                };
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(column)?,
                    row.get::<_, bool>(5)?,
                ))
            },
        )?;
        if !ready {
            return Err(Error::NotReady);
        }
        let (requested, start) = parse_state(since).ok_or(Error::CannotCalculate)?;
        if requested != generation || start > last || (start < min_seq && start != last) {
            return Err(Error::CannotCalculate);
        }
        let page = read_page(&tx, object, start, last, max)?;
        let next = format!("{generation}-{}", page.cursor);
        let mut response = json!({
            "accountId": self.account_id, "oldState": since, "newState": next,
            "hasMoreChanges": page.more, "created": page.created,
            "updated": page.updated, "destroyed": page.destroyed,
        });
        if object == Object::Mailbox {
            response["updatedProperties"] =
                if page.counts_only && page.created.is_empty() && page.destroyed.is_empty() {
                    json!([
                        "totalEmails",
                        "unreadEmails",
                        "totalThreads",
                        "unreadThreads"
                    ])
                } else {
                    Value::Null
                };
        }
        tx.commit()?;
        Ok(response)
    }
}

fn parse_state(state: &str) -> Option<(i64, i64)> {
    let (generation, seq) = state.split_once('-')?;
    let seq = seq.parse::<i64>().ok()?;
    (seq >= 0).then_some((generation.parse().ok()?, seq))
}

#[derive(Default)]
struct Page {
    created: Vec<String>,
    updated: Vec<String>,
    destroyed: Vec<String>,
    counts_only: bool,
    cursor: i64,
    more: bool,
}

struct Aggregate {
    created: bool,
    destroyed: bool,
}

fn read_page(
    tx: &Transaction<'_>,
    object: Object,
    start: i64,
    last: i64,
    max: usize,
) -> Result<Page, Error> {
    let mut by_id = HashMap::<String, Aggregate>::new();
    let mut order = Vec::new();
    let mut cursor = start;
    let mut page = Page {
        counts_only: true,
        cursor: last,
        ..Page::default()
    };
    // A streaming SQLite statement spans all Go 1,000-row pages. Count first
    // appearances even when a later destroy means the object is never returned.
    let mut stmt = tx.prepare(
        "SELECT seq, object_id, kind FROM changelog
         WHERE type = ?1 AND seq > ?2 AND seq <= ?3 ORDER BY seq",
    )?;
    let mut rows = stmt.query(params![object.name(), start, last])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(1)?;
        let kind: String = row.get(2)?;
        if !by_id.contains_key(&id) {
            if order.len() >= max {
                page.more = true;
                page.cursor = cursor;
                break;
            }
            order.push(id.clone());
        }
        let item = by_id.entry(id).or_insert(Aggregate {
            created: kind == "created",
            destroyed: false,
        });
        item.destroyed |= kind == "destroyed";
        page.counts_only &= kind != "updated";
        cursor = row.get(0)?;
    }
    for id in order {
        let item = &by_id[&id];
        match (item.created, item.destroyed) {
            (true, true) => (),
            (true, false) => page.created.push(id),
            (false, true) => page.destroyed.push(id),
            (false, false) => page.updated.push(id),
        }
    }
    // Match service/mail/mailbox_get.go: visibility filtering comes after
    // maxChanges, aggregation and the counts-only calculation.
    page.counts_only &= !page.updated.is_empty();
    if object == Object::Mailbox {
        let mut stmt = tx.prepare("SELECT id FROM mailboxes WHERE hidden = 1")?;
        let hidden = stmt
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<HashSet<_>, _>>()?;
        for list in [&mut page.created, &mut page.updated, &mut page.destroyed] {
            list.retain(|id| !hidden.contains(id));
        }
    }
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_or_signed_cursor() {
        for s in [
            "",
            "1",
            "-1-0",
            "1-",
            "1--1",
            "1-2-3",
            "1-9223372036854775808",
        ] {
            assert_eq!(parse_state(s), None);
        }
        assert_eq!(parse_state("+12-01"), Some((12, 1)));
        assert_eq!(parse_state("12--0"), Some((12, 0)));
    }

    #[test]
    fn sync_errors_and_limit_precedence() -> rusqlite::Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE index_meta(id, generation, min_seq, mailbox_seq, email_seq, thread_seq, ready);
            INSERT INTO index_meta VALUES(1, 1, 0, 0, 0, 0, 0);")?;
        let mut index = Index {
            db,
            account_id: "demo".into(),
        };
        assert!(matches!(
            index.changes(Object::Email, "bad", Some(0)),
            Err(Error::InvalidLimit)
        ));
        assert_eq!(
            index
                .changes(Object::Email, "bad", None)
                .unwrap_err()
                .method_error(),
            json!({"type":"serverUnavailable","czlUpstream":{"status":"syncing","code":50310}})
        );
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn distinct_limit_and_continuation() -> Result<(), Error> {
    let db = Connection::open_in_memory()?;
    db.execute_batch(
        "CREATE TABLE index_meta(id, generation, min_seq, mailbox_seq, email_seq, thread_seq, ready);
         INSERT INTO index_meta VALUES(1, 7, 0, 0, 5001, 1, 1);
         CREATE TABLE changelog(seq INTEGER PRIMARY KEY, object_id, kind, type);
         WITH RECURSIVE nums(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM nums WHERE i<5001)
         INSERT INTO changelog SELECT i,'e'||i,'created','Email' FROM nums;"
    )?;
    let mut index = Index {
        db,
        account_id: "demo".into(),
    };
    for max in [None, Some(5000), Some(5001)] {
        let first = index.changes(Object::Email, "7-0", max)?;
        assert_eq!(first["newState"], "7-5000");
        assert_eq!(first["created"].as_array().unwrap().len(), 5000);
        assert_eq!(first["hasMoreChanges"], true);
    }
    let last = index.changes(Object::Email, "7-5000", None)?;
    assert_eq!(last["created"], json!(["e5001"]));
    assert_eq!(last["hasMoreChanges"], false);
    assert_eq!(last["newState"], "7-5001");
    // An unchanged type's current cursor stays valid even after a later global trim.
    index
        .db
        .execute("UPDATE index_meta SET min_seq = 2 WHERE id = 1", [])?;
    assert_eq!(
        index.changes(Object::Thread, "7-1", None)?["newState"],
        "7-1"
    );
    assert!(matches!(
        index.changes(Object::Thread, "7-0", None),
        Err(Error::CannotCalculate)
    ));
    Ok(())
}
