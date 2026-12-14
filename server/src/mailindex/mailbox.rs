//! Mailbox listing snapshot shared by the read service. Keep state, visible
//! folder metadata and thread counts consistent with one another.
use super::Index;
use std::collections::HashMap;

#[derive(Default)]
pub(crate) struct Counts {
    pub total_emails: i64,
    pub unread_emails: i64,
    pub total_threads: i64,
    pub unread_threads: i64,
}
pub(crate) struct Mailbox {
    pub id: String,
    pub name: String,
    pub full_name: String,
    pub parent: String,
    pub role: String,
    pub order: i64,
    pub subscribed: bool,
    pub hierarchical: bool,
    pub no_select: bool,
    pub system_label: bool,
    pub counts: Counts,
}
pub(crate) struct Snapshot {
    pub state: String,
    pub boxes: Vec<Mailbox>,
}
impl Index {
    pub(crate) fn mailboxes(&mut self, need_counts: bool) -> rusqlite::Result<Snapshot> {
        self.mailbox_snapshot(need_counts, false)
    }

    pub(crate) fn query_mailboxes(&mut self) -> rusqlite::Result<Snapshot> {
        self.mailbox_snapshot(false, true)
    }

    fn mailbox_snapshot(&mut self, need_counts: bool, by_name: bool) -> rusqlite::Result<Snapshot> {
        let tx = self.db.transaction()?;
        let state = tx.query_row(
            "SELECT CASE WHEN ready THEN generation||'-'||mailbox_seq ELSE '' END
             FROM index_meta WHERE id=1",
            [],
            |r| r.get(0),
        )?;
        let mut counts = HashMap::new();
        if need_counts {
            let mut q = tx.prepare(include_str!("mailbox_counts.sql"))?;
            let mut rows = q.query([])?;
            while let Some(row) = rows.next()? {
                counts.insert(
                    row.get::<_, String>(0)?,
                    Counts {
                        total_emails: row.get(1)?,
                        unread_emails: row.get(2)?,
                        total_threads: row.get(3)?,
                        unread_threads: row.get(4)?,
                    },
                );
            }
        }
        let mut boxes = Vec::new();
        {
            let order = if by_name { "name" } else { "sort_order,name" };
            let mut q=tx.prepare(&format!(
                "SELECT id,name,coalesce(delimiter,''),coalesce(parent_id,''),coalesce(role,''),
                coalesce(sort_order,0),coalesce(subscribed,0),coalesce(no_select,0),virtual, coalesce(label,'')
                FROM mailboxes WHERE hidden=0 ORDER BY {order}"))?;
            let mut rows = q.query([])?;
            while let Some(row) = rows.next()? {
                let id: String = row.get(0)?;
                let full: String = row.get(1)?;
                let delimiter: String = row.get(2)?;
                let label: String = row.get(9)?;
                let hierarchical = !delimiter.is_empty();
                let name = if hierarchical {
                    full.rsplit_once(&delimiter)
                        .map_or(&*full, |(_, leaf)| leaf)
                        .to_owned()
                } else {
                    full.clone()
                };
                boxes.push(Mailbox {
                    counts: counts.remove(&id).unwrap_or_default(),
                    id,
                    name,
                    full_name: full,
                    parent: row.get(3)?,
                    role: row.get(4)?,
                    order: row.get(5)?,
                    subscribed: row.get(6)?,
                    hierarchical,
                    no_select: row.get(7)?,
                    system_label: row.get::<_, bool>(8)?
                        && (label.is_empty() || label.starts_with('\\')),
                })
            }
        }
        tx.commit()?;
        Ok(Snapshot { state, boxes })
    }
}
