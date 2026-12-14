//! Read the metadata projection in one account-local SQLite snapshot. No
//! headers, bodies, addresses, blob contents, provider or network fallback.
use super::Index;
use chrono::{DateTime, NaiveDateTime, Utc};
use rusqlite::{Transaction, params_from_iter};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

pub(crate) const MAX_IDS: usize = 500;

pub(crate) struct Email {
    pub id: String,
    pub thread: String,
    pub keywords: BTreeMap<String, bool>,
    pub mailboxes: BTreeMap<String, bool>,
    pub size: i64,
    pub message_id: String,
    pub has_attachment: bool,
    pub envelope: BTreeMap<&'static str, Value>,
    pub body_structure: Option<String>,
}

pub(crate) struct Snapshot {
    pub state: String,
    pub list: Vec<Email>,
    pub missing: Vec<String>,
}

impl Index {
    // IDs already resolved, de-duplicated in first occurrence order.
    pub(crate) fn metadata(
        &mut self,
        ids: Option<&[(&str, &str)]>,
        dates: (bool, bool),
        body: bool,
    ) -> rusqlite::Result<Snapshot> {
        if ids.is_some_and(|ids| ids.len() > MAX_IDS) {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let tx = self.db.transaction()?;
        let state = tx.query_row(
            "SELECT CASE WHEN ready THEN generation||'-'||email_seq ELSE '' END FROM index_meta WHERE id=1",
            [], |r| r.get(0),
        )?;
        let newest;
        let requested;
        let ids = match ids {
            Some(ids) => ids,
            None => {
                let mut stmt = tx.prepare(
                    "SELECT id FROM emails WHERE orphaned_from='' ORDER BY received_at DESC LIMIT ?",
                )?;
                newest = stmt
                    .query_map([MAX_IDS], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                requested = newest
                    .iter()
                    .map(|s| (s.as_str(), s.as_str()))
                    .collect::<Vec<_>>();
                &requested
            }
        };
        let mut emails = load(&tx, ids, dates, body)?;
        let mut list = Vec::new();
        let mut missing = Vec::new();
        for &(real, original) in ids {
            match emails.remove(real) {
                Some(email) => list.push(email),
                None => missing.push(original.to_owned()),
            }
        }
        tx.commit()?;
        Ok(Snapshot {
            state,
            list,
            missing,
        })
    }
}

fn load(
    tx: &Transaction<'_>,
    ids: &[(&str, &str)],
    dates: (bool, bool),
    body: bool,
) -> rusqlite::Result<HashMap<String, Email>> {
    let mut emails = HashMap::new();
    if ids.is_empty() {
        return Ok(emails);
    }
    let placeholders = vec!["?"; ids.len()].join(",");
    let params = || params_from_iter(ids.iter().map(|p| p.0));
    let mut q = tx.prepare(&format!(
        "SELECT id,thread_id,keywords,size,message_id,has_attachment,
             received_at,sent_at,subject,preview,in_reply_to,refs,sender,from_addr,to_addr,cc,bcc,reply_to,
             CASE WHEN {}=1 AND length(CAST(body_structure AS BLOB))<=16384 THEN body_structure ELSE NULL END
       FROM emails WHERE id IN ({placeholders}) AND orphaned_from=''",i32::from(body)
    ))?;
    let mut rows = q.query(params())?;
    while let Some(r) = rows.next()? {
        let raw: String = r.get(2)?;
        let mut keywords = serde_json::from_str::<BTreeMap<String, bool>>(&raw).unwrap_or_default();
        keywords.retain(|_, on| *on);
        let mut envelope = BTreeMap::new();
        for (column, name) in [(8, "subject"), (9, "preview")] {
            envelope.insert(
                name,
                json!(r.get::<_, Option<String>>(column)?.unwrap_or_default()),
            );
        }
        for (column, name) in [(10, "inReplyTo"), (11, "references")] {
            envelope.insert(
                name,
                json_column(r.get::<_, Option<String>>(column)?.as_deref(), false),
            );
        }
        for (column, name) in [
            (12, "sender"),
            (13, "from"),
            (14, "to"),
            (15, "cc"),
            (16, "bcc"),
            (17, "replyTo"),
        ] {
            envelope.insert(
                name,
                json_column(r.get::<_, Option<String>>(column)?.as_deref(), true),
            );
        }
        if dates.0 {
            let received: String = r.get(6)?;
            envelope.insert(
                "receivedAt",
                json!(date(&received, true).ok_or(rusqlite::Error::InvalidQuery)?),
            );
        }
        if dates.1 {
            let sent = r.get::<_, Option<String>>(7)?;
            let sent = sent
                .as_deref()
                .map(|s| date(s, false).ok_or(rusqlite::Error::InvalidQuery))
                .transpose()?;
            envelope.insert("sentAt", json!(sent));
        }
        let e = Email {
            id: r.get(0)?,
            thread: r.get(1)?,
            keywords,
            mailboxes: BTreeMap::new(),
            size: r.get(3)?,
            message_id: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
            has_attachment: r.get(5)?,
            envelope,
            body_structure: r.get(18)?,
        };
        emails.insert(e.id.clone(), e);
    }
    let mut q = tx.prepare(&format!(
        "SELECT m.email_id,m.mailbox_id FROM memberships m JOIN mailboxes b
        ON b.id=m.mailbox_id WHERE b.hidden=0 AND m.email_id IN ({placeholders})"
    ))?;
    let mut rows = q.query(params())?;
    while let Some(r) = rows.next()? {
        if let Some(e) = emails.get_mut(&r.get::<_, String>(0)?) {
            e.mailboxes.insert(r.get(1)?, true);
        }
    }
    Ok(emails)
}

fn date(raw: &str, utc: bool) -> Option<String> {
    let raw = raw.trim();
    let explicit = DateTime::parse_from_rfc3339(&raw.replace(' ', "T"))
        .or_else(|_| DateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S%.f %z %Z"))
        .or_else(|_| DateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S%.f%:z"))
        .or_else(|_| DateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S%.f%:z"));
    let time = match explicit {
        Ok(t) => t,
        Err(_) => [
            "%Y-%m-%d %H:%M:%S%.f",
            "%Y-%m-%dT%H:%M:%S%.f",
            "%Y-%m-%d %H:%M",
            "%Y-%m-%dT%H:%M",
        ]
        .iter()
        .find_map(|f| NaiveDateTime::parse_from_str(raw, f).ok())?
        .and_utc()
        .fixed_offset(),
    };
    let time = if utc {
        time.with_timezone(&Utc).fixed_offset()
    } else {
        time
    };
    Some(time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

// Go outputs nil for empty lists. Null elements in the stored JSON array
// become the zero value of that element type.
fn json_column(raw: Option<&str>, address: bool) -> Value {
    let Some(Value::Array(elements)) = raw.and_then(|s| serde_json::from_str(s).ok()) else {
        return Value::Null;
    };
    if elements.is_empty() {
        return Value::Null;
    }
    Value::Array(
        elements
            .into_iter()
            .map(|e| {
                if !address {
                    return json!(e.as_str().unwrap_or_default());
                }
                let get = |key: &str| {
                    e.as_object()
                        .and_then(|fields| {
                            fields.get(key).or_else(|| {
                                fields
                                    .iter()
                                    .find_map(|(k, v)| k.eq_ignore_ascii_case(key).then_some(v))
                            })
                        })
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                };
                json!({"name":Some(get("name")).filter(|s|!s.is_empty()),"email":get("email")})
            })
            .collect(),
    )
}
