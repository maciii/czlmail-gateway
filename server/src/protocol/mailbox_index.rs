//! Read the old Go account tables for Mailbox/set, and forward confirmed
//! provider operations through an injected account-owned worker. The worker
//! must persist the same changes; this module does not open external services.
use super::mailbox_set::{MailboxFailure as Error, OwnedMailboxPort, Record};
use rusqlite::{Connection, OptionalExtension};
use serde_json::json;

pub trait MailboxProvider {
    fn ready(&mut self) -> Result<(), Error>;
    fn create_confirmed(&mut self, parent: &str, name: &str) -> Result<String, Error>;
    fn rename_confirmed(&mut self, id: &str, parent: &str, name: &str) -> Result<(), Error>;
    fn delete_confirmed(&mut self, id: &str) -> Result<(), Error>;
    fn delete_with_policy(&mut self,id:&str,_remove_messages:bool)->Result<(),Error>{self.delete_confirmed(id)}
}

pub struct SqliteMailboxPort<P> {
    index: Connection,
    provider: P,
}

impl<P> SqliteMailboxPort<P> {
    /// Pair only a trusted legacy account index and its own provider.
    pub fn new(index: Connection, provider: P) -> Self {
        Self { index, provider }
    }
}

impl<P: MailboxProvider> OwnedMailboxPort for SqliteMailboxPort<P> {
    fn state(&mut self) -> Result<String, Error> {
        self.index.query_row(
            "SELECT generation||'-'||mailbox_seq FROM index_meta WHERE id=1 AND ready",
            [], |r| r.get(0),
        ).map_err(|_| Error::Internal)
    }
    fn online(&mut self) -> Result<(), Error> { self.provider.ready() }

    fn record(&mut self, id: &str) -> Result<Option<Record>, Error> {
        self.index.query_row(
            "SELECT id,name,coalesce(delimiter,''),coalesce(parent_id,''),coalesce(role,''),
                coalesce(subscribed,0),coalesce(sort_order,0),coalesce(no_select,0),virtual,
                coalesce(label,'') FROM mailboxes WHERE id=? LIMIT 1",
            [id], |r| {
                let public_id: String = r.get(0)?;
                let path: String = r.get(1)?;
                let delimiter: String = r.get(2)?;
                let parent: String = r.get(3)?;
                let role: String = r.get(4)?;
                let subscribed: bool = r.get(5)?;
                let rank: i64 = r.get(6)?;
                let no_select: bool = r.get(7)?;
                let virtual_row: bool = r.get(8)?;
                let label: String = r.get(9)?;
                let system = virtual_row && (label.is_empty() || label.starts_with('\\'));
                let usable = system || !no_select;
                let mutable = !system && (no_select || role != "inbox");
                let created = json!({
                    "id":public_id, "role":(!role.is_empty()).then_some(role.as_str()),
                    "sortOrder":rank,"isSubscribed":subscribed,
                    "totalEmails":0,"unreadEmails":0,"totalThreads":0,"unreadThreads":0,
                    "myRights":{"mayReadItems":usable,"mayAddItems":usable,"mayRemoveItems":usable,
                        "maySetSeen":usable,"maySetKeywords":usable,"maySubmit":usable,
                        "mayCreateChild":!system&&!delimiter.is_empty(),
                        "mayRename":mutable,"mayDelete":mutable}
                });
                Ok(Record { id: public_id, path, delimiter, parent, role, subscribed, created: Some(created) })
            },
        ).optional().map_err(|_| Error::Internal)
    }

    fn has_children(&mut self, id: &str) -> Result<bool, Error> {
        self.index.query_row("SELECT EXISTS(SELECT 1 FROM mailboxes WHERE parent_id=?)", [id], |r| r.get(0))
            .map_err(|_| Error::Internal)
    }

    fn has_messages(&mut self, id: &str) -> Result<bool, Error> {
        self.index.query_row("SELECT EXISTS(SELECT 1 FROM memberships WHERE mailbox_id=?)", [id], |r| r.get(0))
            .map_err(|_| Error::Internal)
    }

    fn create(&mut self, parent: &str, name: &str) -> Result<String, Error> {
        self.provider.create_confirmed(parent, name)
    }
    fn rename(&mut self, id: &str, parent: &str, name: &str) -> Result<(), Error> {
        self.provider.rename_confirmed(id, parent, name)
    }
    fn delete(&mut self, id: &str) -> Result<(), Error> {
        self.provider.delete_confirmed(id)
    }
    fn delete_with_policy(&mut self,id:&str,remove_messages:bool)->Result<(),Error>{
        self.provider.delete_with_policy(id,remove_messages)
    }
}
