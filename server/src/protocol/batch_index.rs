//! Concrete legacy SQLite read side for the batch mutation port. Writes
//! are delegated only to the already trusted account worker. No DB opening.
use super::batch_email::{Delta,IndexedMessage,OwnedEmailChanges,WriteError as Error};
use rusqlite::{Connection,OptionalExtension};
use std::collections::BTreeSet;

pub trait AccountMutator {
    fn ready(&mut self)->Result<(),Error>;
    fn supports_labels(&self)->bool;
    fn move_acknowledged(&mut self,ids:&[String],target:&str)->Result<(),Error>;
    fn labels_acknowledged(&mut self,ids:&[String],delta:&Delta)->Result<(),Error>;
    fn keywords_acknowledged(&mut self,ids:&[String],delta:&Delta)->Result<(),Error>;
    fn destroy_acknowledged(&mut self,ids:&[String])->Result<(),Error>;
}

pub struct SqliteEmailChanges<P>{db:Connection,provider:P}
impl<P> SqliteEmailChanges<P>{
    pub fn new(db:Connection,provider:P)->Self{Self{db,provider}}
}
fn index_error<T>(_:T)->Error{Error::Storage}

impl<P:AccountMutator> OwnedEmailChanges for SqliteEmailChanges<P>{
    fn state(&mut self)->Result<String,Error>{
        self.db.query_row("SELECT generation||'-'||email_seq FROM index_meta WHERE id=1 AND ready",
            [],|r|r.get(0)).map_err(index_error)
    }
    fn ready(&mut self)->Result<(),Error>{self.provider.ready()}
    fn message(&mut self,id:&str)->Result<Option<IndexedMessage>,Error>{
        let tx=self.db.unchecked_transaction().map_err(index_error)?;
        let raw:Option<String>=tx.query_row("SELECT keywords FROM emails WHERE id=? AND orphaned_from=''",
            [id],|r|r.get(0)).optional().map_err(index_error)?;
        let Some(raw)=raw else{return Ok(None);};
        let words:std::collections::BTreeMap<String,bool>=serde_json::from_str(&raw).map_err(index_error)?;
        let mailboxes={
            let mut q=tx.prepare("SELECT DISTINCT m.mailbox_id FROM memberships m JOIN mailboxes b
                ON b.id=m.mailbox_id WHERE m.email_id=? AND b.hidden=0 ORDER BY m.mailbox_id").map_err(index_error)?;
            q.query_map([id],|r|r.get(0)).map_err(index_error)?
                .collect::<rusqlite::Result<BTreeSet<String>>>().map_err(index_error)?
        };
        tx.commit().map_err(index_error)?;
        Ok(Some(IndexedMessage{
            keywords:words.into_iter().filter_map(|(word,on)|on.then_some(word)).collect(),
            mailboxes,
        }))
    }
    fn mailbox(&mut self,id:&str)->Result<bool,Error>{
        self.db.query_row("SELECT EXISTS(SELECT 1 FROM mailboxes WHERE id=? AND hidden=0)",
            [id],|r|r.get(0)).map_err(index_error)
    }
    fn supports_labels(&self)->bool{self.provider.supports_labels()}
    fn move_to(&mut self,ids:&[String],target:&str)->Result<(),Error>{self.provider.move_acknowledged(ids,target)}
    fn labels(&mut self,ids:&[String],delta:&Delta)->Result<(),Error>{self.provider.labels_acknowledged(ids,delta)}
    fn keywords(&mut self,ids:&[String],delta:&Delta)->Result<(),Error>{self.provider.keywords_acknowledged(ids,delta)}
    fn destroy(&mut self,ids:&[String])->Result<(),Error>{self.provider.destroy_acknowledged(ids)}
}
