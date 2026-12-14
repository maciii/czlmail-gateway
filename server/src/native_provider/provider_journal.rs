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

        db.execute_batch("CREATE TABLE IF NOT EXISTS late_sent(account TEXT NOT NULL,email TEXT NOT NULL,folder TEXT NOT NULL,
            epoch INTEGER NOT NULL CHECK(epoch>0),own INTEGER NOT NULL CHECK(own>0),first_uid INTEGER NOT NULL CHECK(first_uid>0),
            mid TEXT NOT NULL,hash BLOB NOT NULL CHECK(length(hash)=32),expires INTEGER NOT NULL,PRIMARY KEY(account,email));")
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

pub(super) struct LateSent{
    pub email:String,pub folder:String,pub epoch:u32,pub own:u32,pub first:u32,
    pub mid:String,pub hash:[u8;32],pub expires:i64,
}
impl Journal{
    pub(super) fn retain_late(&self,row:&LateSent)->Result<(),Error>{
        self.db.execute("INSERT INTO late_sent(account,email,folder,epoch,own,first_uid,mid,hash,expires)
            VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(account,email) DO UPDATE SET folder=excluded.folder,epoch=excluded.epoch,
                own=excluded.own,first_uid=excluded.first_uid,mid=excluded.mid,hash=excluded.hash,expires=excluded.expires",
            params![self.account,row.email,row.folder,row.epoch,row.own,row.first,row.mid,row.hash.as_slice(),row.expires])
            .map_err(|_|Error::Uncertain)?;
        Ok(())
    }
    pub(super) fn pending_late(&self,at:i64)->Result<Vec<LateSent>,Error>{
        self.db.execute("DELETE FROM late_sent WHERE account=? AND expires<=?",params![self.account,at])
            .map_err(|_|Error::Protocol)?;
        let mut q=self.db.prepare("SELECT email,folder,epoch,own,first_uid,mid,hash,expires FROM late_sent
            WHERE account=? AND expires>? ORDER BY expires,email LIMIT 501").map_err(|_|Error::Protocol)?;
        let rows=q.query_map(params![self.account,at],|r|Ok(LateSent{
            email:r.get(0)?,folder:r.get(1)?,epoch:r.get(2)?,own:r.get(3)?,first:r.get(4)?,mid:r.get(5)?,
            hash:r.get::<_,Vec<u8>>(6)?.try_into().map_err(|_|rusqlite::Error::InvalidQuery)?,expires:r.get(7)?,
        })).map_err(|_|Error::Protocol)?.collect::<rusqlite::Result<Vec<_>>>().map_err(|_|Error::Protocol)?;
        if rows.len()>500{return Err(Error::Unsupported);}
        Ok(rows)
    }
    pub(super) fn forget_late(&self,row:&LateSent)->Result<(),Error>{
        if self.db.execute("DELETE FROM late_sent WHERE account=? AND email=? AND own=? AND epoch=?",
            params![self.account,row.email,row.own,row.epoch]).map_err(|_|Error::Uncertain)?!=1{
            return Err(Error::Uncertain);
        }
        Ok(())
    }
}
