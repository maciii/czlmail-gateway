//! Separate Rust-only admission journal. Does not change either legacy SQLite
//! schema. The intent is durable BEFORE the first upstream write. If the old
//! database cannot record the outcome, restart still refuses to replay.
use super::ProviderError as Error;
use ring::rand::{SecureRandom,SystemRandom};
use rusqlite::{Connection,OpenFlags,params};
use std::{path::Path,time::Duration};

#[derive(Clone,Copy)]
pub(super) enum Kind{Append=1,Move=2,Destroy=3,Keywords=4,Submit=5}
pub(super) struct Attempt{nonce:[u8;24]}
pub(crate) struct Journal{db:Connection,account:String}
impl Journal{
    pub(crate) fn open(root:&Path,account:&str)->Result<Self,Error>{
        if !crate::mailindex::Index::valid_id(account){return Err(Error::Account);}
        let path=crate::legacy_schema::owned_provider_attempt_path(root).map_err(|_|Error::Protocol)?;
        let db=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_CREATE
            |OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(|_|Error::Protocol)?;
        db.busy_timeout(Duration::from_secs(3)).map_err(|_|Error::Protocol)?;
        db.pragma_update(None,"trusted_schema",false).map_err(|_|Error::Protocol)?;
        db.pragma_update(None,"journal_mode","DELETE").map_err(|_|Error::Protocol)?;
        db.pragma_update(None,"synchronous","EXTRA").map_err(|_|Error::Protocol)?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS provider_attempts(
            account TEXT PRIMARY KEY NOT NULL, token BLOB NOT NULL CHECK(length(token)=24),
            operation INTEGER NOT NULL CHECK(operation BETWEEN 1 AND 5));")
            .map_err(|_|Error::Protocol)?;
        Ok(Self{db,account:account.into()})
    }
    pub(super) fn clear_for_write(&self)->Result<bool,Error>{
        self.db.query_row("SELECT NOT EXISTS(SELECT 1 FROM provider_attempts WHERE account=?)",
            [&self.account],|r|r.get(0)).map_err(|_|Error::Protocol)
    }
    pub(super) fn begin(&self,kind:Kind)->Result<Attempt,Error>{
        let mut nonce=[0;24];
        SystemRandom::new().fill(&mut nonce).map_err(|_|Error::Protocol)?;
        let count=self.db.execute("INSERT OR IGNORE INTO provider_attempts(account,token,operation) VALUES(?,?,?)",
            params![self.account,nonce.as_slice(),kind as u8]).map_err(|_|Error::Protocol)?;
        if count!=1{return Err(Error::Uncertain);}
        Ok(Attempt{nonce})
    }
    pub(super) fn complete(&self,attempt:Attempt)->Result<(),Error>{
        let count=self.db.execute("DELETE FROM provider_attempts WHERE account=? AND token=?",
            params![self.account,attempt.nonce.as_slice()]).map_err(|_|Error::Uncertain)?;
        if count!=1{return Err(Error::Uncertain);}
        Ok(())
    }
}
