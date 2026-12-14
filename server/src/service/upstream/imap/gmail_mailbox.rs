//! Mailbox writes on Gmail are label writes: only user labels can be created,
//! renamed and deleted. Deleting a label keeps its messages (they stay in All
//! Mail and move to Archive when it was their last label).

use super::gmail::Gmail;
use super::gmail_labels::LabelRows;
use super::sync::commit;
use super::write::{Refused, rejected};
use crate::service::mailindex::{IndexMailbox, States, Tx};
use crate::service::upstream::Error;

const GM_DELIM: &str = "/";

fn err_system_mailbox() -> Error {
    rejected(
        "mailbox",
        Refused("Gmail system mailboxes cannot be changed".into()),
    )
}

fn user_label(m: &IndexMailbox) -> bool {
    m.virtual_ && !m.label.is_empty() && !m.label.starts_with('\\')
}

impl Gmail {
    /// The label of `name` under `parent_id`.
    async fn label_path(&self, parent_id: &str, name: &str) -> Result<String, Error> {
        if name.is_empty() || name.contains(GM_DELIM) {
            return Err(rejected(
                "name",
                Refused("name is empty or contains /".into()),
            ));
        }
        if parent_id.is_empty() {
            return Ok(name.to_owned());
        }
        let p = self.u.mailbox(parent_id).await?;
        if !user_label(&p) {
            return Err(err_system_mailbox());
        }
        Ok(format!("{}{GM_DELIM}{name}", p.label))
    }

    /// Creates a user label.
    pub(super) async fn create_label(
        &self,
        parent_id: &str,
        name: &str,
    ) -> Result<(String, States), Error> {
        let label = self.label_path(parent_id, name).await?;
        let u = &self.u;
        let _op = u.op.lock().await;
        let mut states = States::new();
        let mut id = String::new();
        with_conn!(u, c, {
            c.create(&label).await?;
            commit(&u.idx, &mut states, async |tx: &mut Tx| {
                let mut lr = LabelRows::load(tx).await?;
                if let Some(m) = lr.by_label.get(&label) {
                    id.clone_from(&m.id);
                    return Ok(());
                }
                id = lr.create(tx, &label, GM_DELIM, "").await?.id;
                Ok(())
            })
            .await
        })?;
        Ok((id, states))
    }

    /// Renames or moves a user label; its sub-labels follow, and every mailbox
    /// keeps its id.
    pub(super) async fn rename_label(
        &self,
        mailbox_id: &str,
        parent_id: &str,
        name: &str,
    ) -> Result<States, Error> {
        let m = self.u.mailbox(mailbox_id).await?;
        if !user_label(&m) {
            return Err(err_system_mailbox());
        }
        let label = self.label_path(parent_id, name).await?;
        if label == m.label {
            return Ok(States::new());
        }
        let old = &m.label;
        let child_prefix = format!("{old}{GM_DELIM}");
        let u = &self.u;
        let _op = u.op.lock().await;
        let mut states = States::new();
        with_conn!(u, c, {
            c.rename(old, &label).await?;
            commit(&u.idx, &mut states, async |tx: &mut Tx| {
                for mut x in tx.mailboxes().await? {
                    if x.id == m.id {
                        x.label.clone_from(&label);
                        x.name.clone_from(&label);
                        x.parent_id = parent_id.to_owned();
                    } else if user_label(&x) && x.label.starts_with(&child_prefix) {
                        x.label = format!("{label}{}", &x.label[old.len()..]);
                        x.name.clone_from(&x.label);
                    } else {
                        continue;
                    }
                    tx.update_mailbox(&x, true).await?;
                }
                Ok(())
            })
            .await
        })?;
        Ok(states)
    }

    /// Deletes a user label.
    pub(super) async fn delete_label(&self, mailbox_id: &str) -> Result<States, Error> {
        let m = self.u.mailbox(mailbox_id).await?;
        if !user_label(&m) {
            return Err(err_system_mailbox());
        }
        let u = &self.u;
        let _op = u.op.lock().await;
        let mut states = States::new();
        with_conn!(u, c, {
            if c.selected().is_some_and(|s| s.name == m.name) {
                let _ = c.unselect().await;
            }
            c.delete(&m.name).await?;
            commit(&u.idx, &mut states, async |tx: &mut Tx| {
                let mut lr = LabelRows::load(tx).await?;
                u.drop_label_row(tx, &mut lr, &m.label).await
            })
            .await
        })?;
        Ok(states)
    }
}
