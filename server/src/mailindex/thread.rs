//! Read stable thread IDs from the existing Go email index.
use super::{Index, metadata::MAX_IDS};
use rusqlite::params_from_iter;
use std::collections::HashMap;

pub(crate) struct ThreadSnapshot<'a> {
    pub state: String,
    pub members: HashMap<&'a str, Vec<String>>,
}
impl Index {
    /// Read the thread state and member grouping in the same SQLite snapshot.
    /// Only schema column names in the statement are fixed literals; all
    /// caller-supplied IDs are bound values.
    pub(crate) fn thread_members<'a>(
        &mut self,
        ids: &[&'a str],
    ) -> rusqlite::Result<ThreadSnapshot<'a>> {
        if ids.len() > MAX_IDS {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let tx = self.db.transaction()?;
        let state = tx.query_row(
            "SELECT CASE WHEN ready THEN generation||'-'||thread_seq ELSE '' END
             FROM index_meta WHERE id=1",
            [],
            |r| r.get(0),
        )?;
        let mut members = HashMap::new();
        if !ids.is_empty() {
            let keys: HashMap<&str, &str> = ids.iter().map(|&id| (id, id)).collect();
            let values = vec!["?"; ids.len()].join(",");
            let mut query = tx.prepare(&format!(
                "SELECT id,thread_id FROM emails
                 WHERE thread_id IN ({values}) AND orphaned_from=''
                 ORDER BY received_at,id"
            ))?;
            let mut rows = query.query(params_from_iter(ids.iter()))?;
            while let Some(row) = rows.next()? {
                let email: String = row.get(0)?;
                let thread_id = row.get_ref(1)?.as_str()?;
                if let Some(&key) = keys.get(thread_id) {
                    members.entry(key).or_insert_with(Vec::new).push(email);
                }
            }
        }
        tx.commit()?;
        Ok(ThreadSnapshot { state, members })
    }
}
