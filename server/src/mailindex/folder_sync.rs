//! Reconcile a complete, bounded physical folder observation into the legacy
//! SQLite layout. No IMAP client, network, account credentials or first-load
//! message threading. A membership/UIDVALIDITY change requires a full sync.
use super::keyword_tx;
use chrono::{DateTime,Utc};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
use std::collections::{BTreeMap,BTreeSet};

const LIMIT:usize=20_000;
#[derive(Clone,Copy,PartialEq,Eq,Debug)]
pub struct SyncPoint{
    pub uid_validity:u32,
    pub next_uid:u32,
    pub highest_modseq:u64,
    pub messages:u32,
}
#[derive(Clone,PartialEq,Eq,Debug)]
pub struct Known{
    pub email:String,
    pub modseq:u64,
    pub words:BTreeSet<String>,
}
#[derive(Clone,Debug)]
pub struct ObservedFlag{
    pub uid:u32,
    pub modseq:u64,
    pub words:Option<BTreeSet<String>>,
}
/// Complete input sources are mutually exclusive. The selection mode and
/// fallback UID inventory are provided by the trusted read-only fixture owner.
pub enum Observation{
    Full{point:SyncPoint,present:BTreeSet<u32>,flags:Vec<ObservedFlag>},
    Qresync{point:SyncPoint,vanished:BTreeSet<u32>,flags:Vec<ObservedFlag>},
    Condstore{point:SyncPoint,flags:Vec<ObservedFlag>},
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub enum Need{
    /// A UIDVALIDITY change requires detach/re-thread/re-attach logic. Never
    /// update the existing rows or advance the old sync point prematurely.
    EpochReset,
    FullUidInventory,
    MembershipChanges { added:Vec<u32>, vanished:Vec<u32> },
}
#[derive(Debug,thiserror::Error,PartialEq,Eq)]
pub enum SyncError{
    #[error("inconsistent folder observation")]
    Invalid,
    #[error("persisted mailbox or flags changed after observation")]
    Stale,
    #[error("read/write legacy SQLite index failed")]
    Storage,
    #[error("more provider observations are required")]
    Need(Need),
}
impl From<rusqlite::Error> for SyncError{fn from(_err:rusqlite::Error)->Self{Self::Storage}}
#[derive(Clone)]
pub struct FolderBase{
    mailbox:String,
    point:SyncPoint,
    known:BTreeMap<u32,Known>,
}
pub type Stamps=BTreeMap<&'static str,String>;
pub struct FlagPlan{
    base:FolderBase,
    next:SyncPoint,
    flags:Vec<ObservedFlag>,
}
pub enum Plan{
    Flags(FlagPlan),
    Need(Need),
}
fn old_point(db:&Connection,id:&str)->Result<SyncPoint,SyncError>{
    db.query_row("SELECT uid_validity,uid_next,highest_mod_seq,messages FROM mailboxes
                 WHERE id=? AND virtual=0 AND no_select=0",
        [id],|r|Ok(SyncPoint{uid_validity:r.get(0)?,next_uid:r.get(1)?,highest_modseq:r.get(2)?,messages:r.get(3)?}))
        .optional()?.ok_or(SyncError::Stale)
}
fn known(db:&Connection,id:&str)->Result<BTreeMap<u32,Known>,SyncError>{
    let mut q=db.prepare("SELECT m.uid,m.email_id,m.mod_seq,e.keywords FROM memberships m
         JOIN emails e ON e.id=m.email_id WHERE m.mailbox_id=? AND e.orphaned_from='' ORDER BY m.uid LIMIT 20001")?;
    let rows=q.query_map([id],|r|Ok((r.get::<_,u32>(0)?,r.get::<_,String>(1)?,r.get::<_,u64>(2)?,r.get::<_,String>(3)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if rows.len()>LIMIT{return Err(SyncError::Invalid);}
    rows.into_iter().map(|(uid,email,modseq,raw)|{
        let parsed: BTreeMap<String,bool>=serde_json::from_str(&raw).map_err(|_|SyncError::Invalid)?;
        let words=parsed.into_iter().filter_map(|(k,on)|on.then_some(k)).collect();
        Ok((uid,Known{email,modseq,words}))
    }).collect()
}
pub fn snapshot(db:&Connection,mailbox:&str)->Result<FolderBase,SyncError>{
    if !super::Index::valid_id(mailbox){return Err(SyncError::Invalid);}
    let tx=db.unchecked_transaction()?;
    let point=old_point(&tx,mailbox)?;
    let known=known(&tx,mailbox)?;
    tx.commit()?;
    Ok(FolderBase{mailbox:mailbox.to_owned(),point,known})
}
impl FolderBase{
    pub fn point(&self)->SyncPoint{self.point}
    pub fn plan(self,report:Observation)->Result<Plan,SyncError>{
        let (point,full,vanished,flags)=match report{
            Observation::Full{point,present,flags}=>(point,Some(present),BTreeSet::new(),flags),
            Observation::Qresync{point,vanished,flags}=>(point,None,vanished,flags),
            Observation::Condstore{point,flags}=>(point,None,BTreeSet::new(),flags),
        };
        if point.uid_validity==0||point.next_uid==0||point.highest_modseq>i64::MAX as u64||point.messages as usize>LIMIT||
            flags.len()>LIMIT||vanished.len()>LIMIT||full.as_ref().is_some_and(|s|s.len()>LIMIT){
            return Err(SyncError::Invalid);
        }
        if self.point.uid_validity!=point.uid_validity{return Ok(Plan::Need(Need::EpochReset));}
        if point.next_uid<self.point.next_uid||(point.highest_modseq!=0&&point.highest_modseq<self.point.highest_modseq){
            return Err(SyncError::Stale);
        }
        let known:BTreeSet<_>=self.known.keys().copied().collect();
        let mut fresh=BTreeSet::new();
        let mut seen=BTreeSet::new();
        let valid_uid=|n:u32|n>0&&n<point.next_uid;
        if known.iter().chain(vanished.iter()).any(|n|!valid_uid(*n)){return Err(SyncError::Invalid);}
        let removed=if let Some(all)=&full{
            if all.len()!=point.messages as usize||all.iter().any(|n|!valid_uid(*n)){
                return Ok(Plan::Need(Need::FullUidInventory));
            }
            fresh.extend(all.difference(&known).copied());
            known.difference(all).copied().collect::<BTreeSet<_>>()
        }else{vanished.intersection(&known).copied().collect::<BTreeSet<_>>()};
        let mut changes=Vec::new();
        for f in flags{
            if !valid_uid(f.uid)||f.modseq>i64::MAX as u64||!seen.insert(f.uid){return Err(SyncError::Invalid);}
            if full.as_ref().is_some_and(|uids|!uids.contains(&f.uid))||removed.contains(&f.uid){continue;}
            let Some(previous)=self.known.get(&f.uid) else{fresh.insert(f.uid);continue;};
            let Some(words)=f.words.as_ref()else{continue;};
            if words.len()>256||words.iter().any(|k|k.is_empty()||k.len()>255||k.chars().any(char::is_control)){
                return Err(SyncError::Invalid);
            }
            if f.modseq>0&&f.modseq<previous.modseq{continue;}
            if f.modseq>0&&f.modseq==previous.modseq&&words!=&previous.words{return Err(SyncError::Stale);}
            if words!=&previous.words||(f.modseq!=0&&f.modseq!=previous.modseq){changes.push(f);}
        }
        if known.len()-removed.len()+fresh.len()!=point.messages as usize{
            return Ok(Plan::Need(Need::FullUidInventory));
        }
        if !fresh.is_empty()||!removed.is_empty(){
            let added=fresh.into_iter().rev().collect();
            let vanished=removed.into_iter().collect();
            return Ok(Plan::Need(Need::MembershipChanges{added,vanished}));
        }
        Ok(Plan::Flags(FlagPlan{base:self,next:point,flags:changes}))
    }
}
impl FlagPlan{
    /// Re-read the baseline under the SAME write transaction, apply flags,
    /// coalesce old changelog/count records, advance the sync point and commit.
    /// Only post-commit stamps may go to the existing event publisher.
    pub fn commit(self,db:&mut Connection,clock:DateTime<Utc>)->Result<Stamps,SyncError>{
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if old_point(&tx,&self.base.mailbox)?!=self.base.point||known(&tx,&self.base.mailbox)?!=self.base.known{
            return Err(SyncError::Stale);
        }
        let (generation,mut seq,ready):(i64,i64,bool)=tx.query_row("SELECT generation,seq,ready FROM index_meta WHERE id=1",
            [],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        if !ready{return Err(SyncError::Need(Need::FullUidInventory));}
        let mut seen=BTreeSet::new();
        let mut records=Vec::new();
        for f in self.flags{
            let words=f.words.unwrap_or_default();
            if let Some((email,mailboxes))=keyword_tx::apply(&tx,&self.base.mailbox,f.uid,
                &words.iter().map(String::as_str).collect(),f.modseq)?{
                for (kind,id,op) in std::iter::once(("Email",email,"updated"))
                    .chain(mailboxes.into_iter().map(|id|("Mailbox",id,"counts"))){
                    if seen.insert((kind,id.clone())){records.push((kind,id,op));}
                }
            }
        }
        let mut states=Stamps::new();
        let(mut email_seq,mut mailbox_seq)=(None,None);
        let changed=!records.is_empty();
        let now=clock.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
        for (kind,id,op) in records{
            seq=seq.checked_add(1).ok_or(SyncError::Invalid)?;
            tx.execute("INSERT INTO changelog(seq,type,object_id,kind,created_at) VALUES (?,?,?,?,?)",
                params![seq,kind,id,op,now])?;
            if kind=="Email"{email_seq=Some(seq)}else{mailbox_seq=Some(seq)}
            states.insert(kind,format!("{generation}-{seq}"));
        }
        tx.execute("UPDATE mailboxes SET uid_next=?,highest_mod_seq=?,messages=?,synced_at=?,
            changed_at=CASE WHEN ? THEN ? ELSE changed_at END WHERE id=?",
            params![self.next.next_uid,self.next.highest_modseq,self.next.messages,now,changed,now,self.base.mailbox])?;
        tx.execute("UPDATE index_meta SET seq=?,email_seq=coalesce(?,email_seq),
            mailbox_seq=coalesce(?,mailbox_seq),updated_at=? WHERE id=1",params![seq,email_seq,mailbox_seq,now])?;
        tx.commit()?;
        Ok(states)
    }
}

#[derive(Clone)]
pub struct ResetUid{
    pub uid:u32,
    pub modseq:u64,
    pub upstream_key:String,
}
impl FolderBase{
    /// Preserve existing JMAP IDs across a UIDVALIDITY reset when there is
    /// exactly ONE membership per message in this physical folder and a full
    /// provider inventory gives a one-to-one set of stable provider keys.
    /// Mixed reset/add/delete and virtual label graphs require a full round.
    pub fn reset_same_messages(
        self,db:&mut Connection,next:SyncPoint,current:Vec<ResetUid>,clock:DateTime<Utc>,
    )->Result<(),SyncError>{
        if next.uid_validity==0||next.uid_validity==self.point.uid_validity||next.next_uid==0||
            next.highest_modseq>i64::MAX as u64||current.len()>LIMIT||
            current.len()!=next.messages as usize||current.len()!=self.known.len(){
            return Err(SyncError::Need(Need::FullUidInventory));
        }
        let mut uids=BTreeSet::new();
        let mut unique=BTreeSet::new();
        for row in &current{
            if row.uid==0||row.uid>=next.next_uid||row.modseq>i64::MAX as u64||
                !stable(&row.upstream_key)||!uids.insert(row.uid)||!unique.insert(row.upstream_key.clone()){
                return Err(SyncError::Invalid);
            }
        }
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if old_point(&tx,&self.mailbox)?!=self.point||known(&tx,&self.mailbox)?!=self.known{
            return Err(SyncError::Stale);
        }
        let mut by_key=BTreeMap::new();
        for msg in self.known.values(){
            let (key,placements):(Option<String>,i64)=tx.query_row(
                "SELECT upstream_id,(SELECT count(*) FROM memberships WHERE email_id=e.id)
                 FROM emails e WHERE id=? AND orphaned_from=''",[&msg.email],|r|Ok((r.get(0)?,r.get(1)?)))?;
            let Some(key)=key.filter(|k|stable(k))else{return Err(SyncError::Need(Need::FullUidInventory));};
            if placements!=1||by_key.insert(key,msg.email.clone()).is_some(){
                return Err(SyncError::Need(Need::FullUidInventory));
            }
        }
        if by_key.keys().ne(unique.iter()){return Err(SyncError::Need(Need::FullUidInventory));}
        if tx.execute("DELETE FROM memberships WHERE mailbox_id=?",[&self.mailbox])?!=self.known.len(){
            return Err(SyncError::Stale);
        }
        for row in current{
            let email=by_key.get(&row.upstream_key).ok_or(SyncError::Invalid)?;
            tx.execute("INSERT INTO memberships(mailbox_id,uid,email_id,mod_seq) VALUES(?,?,?,?)",
                params![self.mailbox,row.uid,email,row.modseq])?;
        }
        let stamp=clock.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
        // The client-visible object and folder have not changed, so the state
        // and changelog stay unchanged exactly like Go's same-folder reattach.
        tx.execute("UPDATE mailboxes SET uid_validity=?,uid_next=?,highest_mod_seq=?,messages=?,
            synced_at=?,changed_at=? WHERE id=?",
            params![next.uid_validity,next.next_uid,next.highest_modseq,next.messages,stamp,stamp,self.mailbox])?;
        tx.execute("UPDATE index_meta SET updated_at=? WHERE id=1",[stamp])?;
        tx.commit()?;
        Ok(())
    }
}
fn stable(k:&str)->bool{
    k.len()<=300 && !k.chars().any(char::is_control) &&
        (k.strip_prefix("oid:").or_else(||k.strip_prefix("guid:")).is_some_and(|value|!value.is_empty()))
}

#[cfg(test)]
mod cases{
    use super::*;
    #[test]
    fn reset_preserves_visible_email_identifiers_and_rejects_replay(){
        let mut db=Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE mailboxes(id,uid_validity,uid_next,highest_mod_seq,messages,virtual,no_select,
            synced_at,changed_at);
            INSERT INTO mailboxes VALUES('m1',1,8,20,1,0,0,NULL,NULL);
            CREATE TABLE memberships(mailbox_id,uid,email_id,mod_seq,PRIMARY KEY(mailbox_id,uid));
            INSERT INTO memberships VALUES('m1',7,'visible-e1',20);
            CREATE TABLE emails(id,orphaned_from,upstream_id,keywords);
            INSERT INTO emails VALUES('visible-e1','','oid:synthetic','{}');
            CREATE TABLE index_meta(id,email_seq,updated_at);
            INSERT INTO index_meta VALUES(1,40,NULL);").unwrap();
        let baseline=snapshot(&db,"m1").unwrap();
        let replay=baseline.clone();
        let point=SyncPoint{uid_validity:2,next_uid:11,highest_modseq:21,messages:1};
        let fresh=vec![ResetUid{uid:10,modseq:21,upstream_key:"oid:synthetic".into()}];
        let when=DateTime::parse_from_rfc3339("2026-12-14T00:00:00Z").unwrap().to_utc();
        baseline.reset_same_messages(&mut db,point,fresh.clone(),when.clone()).unwrap();
        let id:String=db.query_row("SELECT email_id FROM memberships WHERE uid=10",[],|r|r.get(0)).unwrap();
        let state:i64=db.query_row("SELECT email_seq FROM index_meta",[],|r|r.get(0)).unwrap();
        assert_eq!(id,"visible-e1");
        assert_eq!(state,40);
        assert_eq!(replay.reset_same_messages(&mut db,point,fresh,when),Err(SyncError::Stale));
    }
}
