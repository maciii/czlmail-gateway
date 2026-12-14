//! Single SetKeywords transaction port. Compiled only by the offline differential
//! test, not exported by the library. No account lookup, file open or provider.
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
    let (generation, mut seq, ready): (i64, i64, bool) = tx.query_row(
        "SELECT generation,seq,ready FROM index_meta WHERE id=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let changes = apply(&tx, mailbox, uid, keywords, modseq)?;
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
    tx.commit()?;
    Ok((!states.is_empty()).then_some(states))
}

fn apply(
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
