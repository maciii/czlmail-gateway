//! Keyword transaction support for an already-owned SQLite connection.
//! No account lookup, file open, active write route or provider.
use rusqlite::{Connection, OptionalExtension, Result, Transaction, TransactionBehavior, params};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

type States = BTreeMap<&'static str, String>;

pub(super) fn set_keywords(
    db: &mut Connection,
    mailbox: &str,
    uid: u32,
    keywords: &BTreeSet<&str>,
    modseq: u64,
) -> Result<Option<States>> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let states = set_keywords_in(&tx, mailbox, uid, keywords, modseq)?;
    tx.commit()?;
    Ok(states)
}

fn set_keywords_in(
    tx: &Transaction<'_>,
    mailbox: &str,
    uid: u32,
    keywords: &BTreeSet<&str>,
    modseq: u64,
) -> Result<Option<States>> {
    let (generation, mut seq, ready): (i64, i64, bool) = tx.query_row(
        "SELECT generation,seq,ready FROM index_meta WHERE id=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let changes = apply(tx, mailbox, uid, keywords, modseq)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    // Match glebarez/go-sqlite's UTC layout (trim trailing fractional zeroes).
    let time: String = tx.query_row(
        "SELECT datetime(?1,'unixepoch') || rtrim(rtrim(printf('.%09d',?2),'0'),'.') || '+00:00'",
        params![now.as_secs(), now.subsec_nanos()],
        |r| r.get(0),
    )?;
    let mut states = States::new();
    let mut email_seq = None;
    let mut mailbox_seq = None;
    if ready && let Some((id, boxes)) = changes {
        for (typ, object, kind) in std::iter::once(("Email", id, "updated"))
            .chain(boxes.into_iter().map(|b| ("Mailbox", b, "counts")))
        {
            seq = seq.checked_add(1).ok_or(rusqlite::Error::InvalidQuery)?;
            if tx.execute(
                "INSERT INTO changelog(seq,type,object_id,kind,created_at) VALUES (?,?,?,?,?)",
                params![seq, typ, object, kind, time],
            )? != 1
            {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
            if typ == "Email" {
                email_seq = Some(seq);
            } else {
                mailbox_seq = Some(seq);
            }
            states.insert(typ, format!("{generation}-{seq}"));
        }
    }
    // Go flushes updated_at even on a missing UID or stale modseq.
    if tx.execute(
        "UPDATE index_meta SET seq=?,email_seq=coalesce(?,email_seq),
        mailbox_seq=coalesce(?,mailbox_seq),updated_at=? WHERE id=1",
        params![seq, email_seq, mailbox_seq, time],
    )? != 1
    {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    Ok((!states.is_empty()).then_some(states))
}

/// Conditional commit for a fresh upstream observation, using an already-owned
/// write connection for one account. This module never opens a database.
/// Neither stale observations nor ambiguous placements change the database.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ObservationCommit {
    Applied(Option<States>),
    Obsolete,
}

pub(crate) fn commit_observed_keywords(
    db: &mut Connection,
    expected_email: &str,
    mailbox: &str,
    uid: u32,
    uid_validity: std::num::NonZeroU32,
    keywords: &BTreeSet<&str>,
    modseq: std::num::NonZeroU64,
) -> Result<ObservationCommit> {
    commit_bound_keywords(db, expected_email, mailbox, uid, uid_validity, keywords, modseq.get())
}

/// A confirmed provider STORE may produce no matching UID FETCH (legacy
/// MODSEQ=0). Preserve that acknowledgement case without weakening the
/// stricter observed-repair path, which takes NonZeroU64.
pub(crate) fn commit_acknowledged_keywords(
    db: &mut Connection,
    expected_email: &str,
    mailbox: &str,
    uid: u32,
    uid_validity: std::num::NonZeroU32,
    keywords: &BTreeSet<&str>,
    modseq: u64,
) -> Result<ObservationCommit> {
    commit_bound_keywords(db, expected_email, mailbox, uid, uid_validity, keywords, modseq)
}

fn commit_bound_keywords(
    db: &mut Connection,
    expected_email: &str,
    mailbox: &str,
    uid: u32,
    uid_validity: std::num::NonZeroU32,
    keywords: &BTreeSet<&str>,
    modseq: u64,
) -> Result<ObservationCommit> {
    if expected_email.is_empty() || mailbox.is_empty() || uid == 0 {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let ready: bool = tx.query_row("SELECT ready FROM index_meta WHERE id=1", [], |r| r.get(0))?;
    if !ready {
        return Ok(ObservationCommit::Obsolete);
    }
    // All of the membership epoch, id and sequence checks use the same
    // immediate transaction as keyword/count/changelog updates. Virtual
    // label memberships do not count as a physical placement.
    let bindings = {
        let mut q = tx.prepare(
            "SELECT m.mailbox_id,m.uid,b.uid_validity,m.mod_seq,e.keywords
             FROM memberships m JOIN mailboxes b ON b.id=m.mailbox_id
             JOIN emails e ON e.id=m.email_id
             WHERE m.email_id=? AND b.virtual=0 AND e.orphaned_from=''
             LIMIT 2",
        )?;
        q.query_map([expected_email], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?, r.get::<_, u32>(2)?,
                r.get::<_, u64>(3)?, r.get::<_, String>(4)?))
        })?.collect::<Result<Vec<_>>>()?
    };
    let [(actual_mailbox, actual_uid, epoch, stored, saved)] = bindings.as_slice() else {
        return Ok(ObservationCommit::Obsolete);
    };

    if actual_mailbox != mailbox || *actual_uid != uid || *epoch != uid_validity.get()
        || (modseq != 0 && *stored > modseq)
    {
        return Ok(ObservationCommit::Obsolete);
    }
    if modseq != 0 && *stored == modseq {
        let saved: BTreeMap<String, bool> = serde_json::from_str(saved)
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        if saved.len() != keywords.len() || !keywords.iter().all(|k| saved.get(*k) == Some(&true)) {
            // A contradictory snapshot at the same sequence is not safe to
            // apply, even if the provider promised a fresh FETCH.
            return Ok(ObservationCommit::Obsolete);
        }
        return Ok(ObservationCommit::Applied(None));
    }
    let states = set_keywords_in(&tx, mailbox, uid, keywords, modseq)?;
    tx.commit()?;
    Ok(ObservationCommit::Applied(states))
}


pub(crate) fn apply(
    tx: &Transaction<'_>,
    mailbox: &str,
    uid: u32,
    keywords: &BTreeSet<&str>,
    modseq: u64,
) -> Result<Option<(String, Vec<String>)>> {
    let membership: Option<(String, u64)> = tx
        .query_row(
            "SELECT email_id,mod_seq FROM memberships WHERE mailbox_id=? AND uid=?",
            params![mailbox, uid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((id, stored)) = membership else {
        return Ok(None);
    };
    if modseq != 0 && modseq < stored {
        return Ok(None);
    }
    if modseq != 0
        && modseq != stored
        && tx.execute(
            "UPDATE memberships SET mod_seq=? WHERE mailbox_id=? AND uid=?",
            params![modseq, mailbox, uid],
        )? != 1
    {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    let (thread, previous, seen, draft): (String, String, bool, bool) = tx.query_row(
        "SELECT thread_id,keywords,seen,draft FROM emails WHERE id=?",
        [&id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    let encoded = serde_json::to_string(
        &keywords
            .iter()
            .map(|s| (*s, true))
            .collect::<BTreeMap<_, _>>(),
    )
    .map_err(|_| rusqlite::Error::InvalidQuery)?
    .replace('&', "\\u0026")
    .replace('<', "\\u003c")
    .replace('>', "\\u003e")
    .replace('\u{2028}', "\\u2028")
    .replace('\u{2029}', "\\u2029");
    if previous == encoded {
        return Ok(None);
    }
    let next_seen = keywords.contains("$seen");
    let next_draft = keywords.contains("$draft");
    if tx.execute(
        "UPDATE emails SET keywords=?,seen=?,flagged=?,draft=?,answered=? WHERE id=?",
        params![
            encoded,
            next_seen,
            keywords.contains("$flagged"),
            next_draft,
            keywords.contains("$answered"),
            id
        ],
    )? != 1
    {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    let mut boxes = Vec::new();
    if seen != next_seen || draft != next_draft {
        let mut q = tx.prepare(
            "SELECT DISTINCT m.mailbox_id FROM memberships m JOIN emails e ON e.id=m.email_id
            WHERE e.thread_id=? ORDER BY m.mailbox_id",
        )?;
        boxes = q
            .query_map([thread], |r| r.get(0))?
            .collect::<Result<Vec<_>>>()?;
    }
    Ok(Some((id, boxes)))
}

#[cfg(test)]
mod observed_tests {
    use super::*;

    #[test]
    fn observed_update_fences_wrong_epoch_and_stale_sequence() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE index_meta(id, generation, seq, ready, email_seq, mailbox_seq, updated_at);
             CREATE TABLE mailboxes(id, uid_validity, virtual);
             CREATE TABLE memberships(mailbox_id, uid, email_id, mod_seq);
             CREATE TABLE emails(id, thread_id, keywords, seen, flagged, draft, answered, orphaned_from);
             CREATE TABLE changelog(seq, type, object_id, kind, created_at);
             INSERT INTO index_meta VALUES(1,8,0,1,0,0,'');
             INSERT INTO mailboxes VALUES('physical',11,0),('label',0,1);
             INSERT INTO memberships VALUES('physical',2,'mail',5),('label',2,'mail',0);
             INSERT INTO emails VALUES('mail','thread','{}',0,0,0,0,'');",
        ).unwrap();

        let words = BTreeSet::from(["$seen"]);
        let mut commit = |epoch, seq| {
            commit_observed_keywords(
                &mut db, "mail", "physical", 2,
                std::num::NonZeroU32::new(epoch).unwrap(), &words,
                std::num::NonZeroU64::new(seq).unwrap(),
            ).unwrap()
        };
        assert_eq!(commit(10, 6), ObservationCommit::Obsolete);
        assert_eq!(commit(11, 4), ObservationCommit::Obsolete);
        assert_eq!(commit(11, 5), ObservationCommit::Obsolete);
        let ObservationCommit::Applied(Some(states)) = commit(11, 6) else {
            panic!("the current physical observation must apply");
        };
        assert_eq!(states.get("Email").map(String::as_str), Some("8-1"));
        assert_eq!(commit(11, 6), ObservationCommit::Applied(None));
        drop(commit);
        let (seq, seen, changes): (u64, bool, u64) = db.query_row(
            "SELECT m.mod_seq, e.seen, (SELECT count(*) FROM changelog)
             FROM memberships m JOIN emails e ON e.id=m.email_id
             WHERE m.mailbox_id='physical'",
            [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!((seq, seen, changes), (6, true, 3));
    }
}
