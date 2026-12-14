//! SQL selection for the original Email/query index path. The query planner
//! only emits fixed clauses and binds all client data as SQL values.
use super::Index;
use rusqlite::{params_from_iter, types::Value};
use std::collections::HashSet;

pub(crate) struct Selection {
    pub predicate: String,
    pub filter_values: Vec<Value>,
    pub order: String,
    pub order_values: Vec<Value>,
}
pub(crate) struct QueryRows {
    pub state: String,
    pub ids: Vec<String>,
    pub total: Option<i64>,
}
impl Index {
    pub(crate) fn query_emails(
        &mut self,
        plan: Selection,
        fast: Option<(i64, i64, bool)>,
        collapse: bool,
    ) -> rusqlite::Result<QueryRows> {
        let tx = self.db.transaction()?;
        let state=tx.query_row("SELECT CASE WHEN ready THEN generation||'-'||email_seq ELSE '' END FROM index_meta WHERE id=1",[],|r|r.get(0))?;
        let from = format!(
            "FROM emails WHERE emails.orphaned_from='' AND ({})",
            plan.predicate
        );
        let order = format!(" ORDER BY {}", plan.order);
        let mut ids = Vec::new();
        let mut total = None;
        if let Some((limit, offset, calc)) = fast {
            let mut query =
                tx.prepare(&format!("SELECT emails.id {from}{order} LIMIT ? OFFSET ?"))?;
            let params = plan
                .filter_values
                .iter()
                .chain(&plan.order_values)
                .cloned()
                .chain([Value::Integer(limit), Value::Integer(offset)]);
            ids = query
                .query_map(params_from_iter(params), |row| row.get(0))?
                .collect::<Result<_, _>>()?;
            if calc {
                total = Some(tx.query_row(
                    &format!("SELECT COUNT(*) {from}"),
                    params_from_iter(&plan.filter_values),
                    |row| row.get(0),
                )?);
            }
        } else {
            let mut query =
                tx.prepare(&format!("SELECT emails.id, emails.thread_id {from}{order}"))?;
            let mut rows = query.query(params_from_iter(
                plan.filter_values.iter().chain(&plan.order_values),
            ))?;
            let mut seen = HashSet::new();
            while let Some(row) = rows.next()? {
                if !collapse || seen.insert(row.get::<_, String>(1)?) {
                    ids.push(row.get(0)?);
                }
            }
        }
        tx.commit()?;
        Ok(QueryRows { state, ids, total })
    }
}
