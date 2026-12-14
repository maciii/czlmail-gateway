use sqlx::{AssertSqlSafe, SqliteConnection};

use super::errors::Error;
use crate::model::{EmailSubmission, Identity, ObjectChange, ObjectChangeFloor};

/// Removes what gateway.sqlite keeps per JMAP account besides the upstream row
/// (identities, submissions, their changelog), in `tx`.
pub(crate) async fn delete_account_rows(
    tx: &mut SqliteConnection,
    account_ids: &[String],
) -> Result<(), Error> {
    if account_ids.is_empty() {
        return Ok(());
    }
    let marks = vec!["?"; account_ids.len()].join(", ");
    for table in [
        Identity::TABLE,
        EmailSubmission::TABLE,
        ObjectChange::TABLE,
        ObjectChangeFloor::TABLE,
    ] {
        // Table names are constants; the ids are bound.
        let sql = format!(r#"DELETE FROM "{table}" WHERE account_id IN ({marks})"#);
        let mut q = sqlx::query(AssertSqlSafe(sql));
        for id in account_ids {
            q = q.bind(id);
        }
        q.execute(&mut *tx).await?;
    }
    Ok(())
}
