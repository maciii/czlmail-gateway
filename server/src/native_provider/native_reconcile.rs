//! Reconcile a complete normal-IMAP inventory against exactly one old account.
//! No remote writes. Do not change the old index when the full observation,
//! owner, stable ID match or data shape cannot be proved.
use super::{ProviderError as Error,SelectPoint,NativeAccount,imap_wire::Observed,
    native_append::{self,Incoming,StoreMode,state_frame,States},
    native_mutate_index::{self,Placement}};
use chrono::{DateTime,Utc};
use rusqlite::{Connection,TransactionBehavior,params};
use std::collections::{BTreeMap,BTreeSet};

const MAX_FOLDERS:usize=128;
const MAX_ACCOUNT_UIDS:usize=100_000;
const MAX_PENDING:usize=500;
const MAX_RAW_BYTES:usize=128*1024*1024;

fn database<T>(_:T)->Error{Error::Protocol}
#[derive(Clone,PartialEq,Eq)]
struct LocalFolder{id:String,name:String,epoch:u32,next:u32,modseq:u64,no_select:bool}
struct Mail{
    mail_id:String,upstream:String,header_id:String,size:u64,unix:i64,
}
type Local=BTreeMap<u32,Mail>;
#[derive(PartialEq,Eq)]
struct Current{
    point:SelectPoint,uids:BTreeSet<u32>,flags:BTreeMap<u32,Observed>,
}
struct Folder{
    local:LocalFolder,known:Local,current:Current,
}
struct Gain{
    folder:usize,uid:u32,mail:super::imap_wire::RemoteMessage,identity:Option<String>,
}
struct Loss{folder:usize,uid:u32}
fn folders(db:&Connection)->Result<Vec<LocalFolder>,Error>{
    let mut q=db.prepare("SELECT id,name,uid_validity,uid_next,highest_mod_seq,no_select
        FROM mailboxes WHERE virtual=0 AND hidden=0 ORDER BY id LIMIT 129").map_err(database)?;
    let rows=q.query_map([],|r|Ok(LocalFolder{id:r.get(0)?,name:r.get(1)?,epoch:r.get(2)?,
        next:r.get(3)?,modseq:r.get(4)?,no_select:r.get(5)?}))
        .map_err(database)?.collect::<rusqlite::Result<Vec<_>>>().map_err(database)?;
    if rows.is_empty()||rows.len()>MAX_FOLDERS{return Err(Error::Unsupported);}
    Ok(rows)
}
fn known(db:&Connection,folder:&str)->Result<Local,Error>{
    let mut q=db.prepare("SELECT m.uid,e.id,e.upstream_id,e.message_id,e.size,
        cast(strftime('%s',e.received_at) as integer)
        FROM memberships m JOIN emails e ON e.id=m.email_id
        WHERE m.mailbox_id=? AND e.orphaned_from='' ORDER BY m.uid LIMIT 20001").map_err(database)?;
    let rows=q.query_map([folder],|r|Ok((r.get::<_,u32>(0)?,Mail{mail_id:r.get(1)?,upstream:r.get(2)?,
        header_id:r.get(3)?,size:r.get(4)?,unix:r.get(5)?})))
        .map_err(database)?.collect::<rusqlite::Result<BTreeMap<_,_>>>().map_err(database)?;
    if rows.len()>20_000||rows.contains_key(&0){return Err(Error::Unsupported);}
    let count=db.query_row("SELECT count(*) FROM memberships WHERE mailbox_id=?",
        [folder],|r|r.get::<_,i64>(0)).map_err(database)?;
    if usize::try_from(count).ok()!=Some(rows.len()){return Err(Error::Unsupported);}
    Ok(rows)
}
fn index_rev(db:&Connection)->Result<(i64,i64),Error>{
    db.query_row("SELECT generation,seq FROM index_meta WHERE id=1 AND ready=1",[],|r|Ok((r.get(0)?,r.get(1)?)))
        .map_err(database)
}
fn exact_roster(provider:&mut NativeAccount,local:&[LocalFolder])->Result<(),Error>{
    let remote=provider.list_folders()?;
    if remote.len()!=local.len(){return Err(Error::Unsupported);}
    let seen=remote.into_iter().map(|b|(b.name,b.no_select)).collect::<BTreeMap<_,_>>();
    if seen.len()!=local.len()||local.iter().any(|l|seen.get(&l.name)!=Some(&l.no_select)){
        return Err(Error::Unsupported);
    }
    Ok(())
}
fn observe(provider:&mut NativeAccount,local:&LocalFolder)->Result<Current,Error>{
    let (point,uids,flags)=provider.initial_observation(&local.name)?;
    if point.uid_validity!=local.epoch||point.uid_next<local.next||usize::try_from(point.exists).ok()!=Some(uids.len())
        ||(point.highest_modseq!=0&&point.highest_modseq<local.modseq){
        return Err(Error::Unsupported);
    }
    Ok(Current{point,uids,flags})
}
fn identity(upstream:&str,header_id:&str,size:u64,unix:i64)->Option<String>{
    if !upstream.is_empty(){Some(format!("provider:{upstream}"))}
    else if !header_id.is_empty(){Some(format!("message:{header_id}|{size}|{unix}"))}
    else{None}
}
#[derive(Debug)]
pub struct ReconcileReport{
    pub created:usize,pub removed:usize,pub moved:usize,pub states:BTreeMap<&'static str,String>,
}
pub(super) fn apply(db:&mut Connection,provider:&mut NativeAccount,when:DateTime<Utc>)->Result<ReconcileReport,Error>{
    if provider.writes_blocked(){return Err(Error::Uncertain);}
    let revision=index_rev(db)?;
    let local=folders(db)?;
    exact_roster(provider,&local)?;
    let mut frames=Vec::new();
    let mut new=Vec::new();
    let mut missing=Vec::new();
    let mut count=0usize;
    let mut bytes=0usize;
    for f in local.iter().filter(|f|!f.no_select){
        let len=frames.len();
        let known=known(db,&f.id)?;
        let current=observe(provider,f)?;
        count=count.saturating_add(current.uids.len()).saturating_add(known.len());
        if count>MAX_ACCOUNT_UIDS{return Err(Error::Unsupported);}
        for uid in known.keys().filter(|uid|!current.uids.contains(uid)){
            missing.push(Loss{folder:len,uid:*uid});
            if missing.len()>MAX_PENDING{return Err(Error::Unsupported);}
        }
        for uid in current.uids.iter().filter(|uid|!known.contains_key(uid)){
            if new.len()>=MAX_PENDING{return Err(Error::Unsupported);}
            let raw=provider.fetch_initial(&f.name,f.epoch,*uid)?;
            bytes=bytes.checked_add(raw.raw.len()).filter(|n|*n<=MAX_RAW_BYTES).ok_or(Error::Unsupported)?;
            let header=native_append::facts(&raw.raw).map_err(database)?;
            let identity=identity(&raw.upstream_id,&header.message_id,raw.raw.len() as u64,raw.received.timestamp());
            new.push(Gain{folder:len,uid:*uid,mail:raw,identity});
        }
        frames.push(Folder{local:f.clone(),known,current});
    }
    exact_roster(provider,&local)?;
    for frame in &frames{
        // Membership AND flags checked again; a monotone cursor alone is
        // insufficient when the legacy provider has no CONDSTORE.
        if observe(provider,&frame.local)?!=frame.current{return Err(Error::Unsupported);}
    }
    let mut candidates:BTreeMap<String,Vec<usize>>=BTreeMap::new();
    for (ix,lost) in missing.iter().enumerate(){
        let old=&frames[lost.folder].known[&lost.uid];
        if let Some(k)=identity(&old.upstream,&old.header_id,old.size,old.unix){
            candidates.entry(k).or_default().push(ix);
        }
    }
    let mut replace=BTreeMap::new();
    for (ix,gain) in new.iter().enumerate(){
        let Some(k)=gain.identity.as_ref() else{continue;};
        let Some(c)=candidates.get(k) else{continue;};
        let [lost]=c.as_slice() else{return Err(Error::Unsupported);};
        if replace.insert(*lost,ix).is_some(){return Err(Error::Unsupported);}
    }
    if !provider.ready(){return Err(Error::Account);}
    let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(database)?;
    if index_rev(&tx)?!=revision||folders(&tx)?!=local{return Err(Error::Unsupported);}
    for f in &frames{
        let strict=known(&tx,&f.local.id)?;
        if strict.len()!=f.known.len()||strict.iter().any(|(uid,old)|f.known.get(uid).is_none_or(|other|{
            old.mail_id!=other.mail_id||old.upstream!=other.upstream||old.size!=other.size
                ||old.header_id!=other.header_id||old.unix!=other.unix
        })){
            return Err(Error::Unsupported);
        }
    }
    let mut states=States::new();
    let mut moved=0;
    let mut removed=0;
    let mut created=0;
    let mut paired=BTreeSet::new();
    for (ix,lost) in missing.iter().enumerate(){
        let origin=&frames[lost.folder];
        let p=Placement{email:origin.known[&lost.uid].mail_id.clone(),mailbox:origin.local.id.clone(),
            name:origin.local.name.clone(),epoch:origin.local.epoch,uid:lost.uid};
        if let Some(there)=replace.get(&ix){
            let gain=&new[*there];
            let dest=&frames[gain.folder].local;
            let bound=native_mutate_index::Mailbox{name:dest.name.clone(),epoch:dest.epoch};
            states.extend(native_mutate_index::move_in(&tx,&p,&dest.id,&bound,gain.uid,when)
                .map_err(database)?);
            paired.insert(*there);
            moved+=1;
        }else{
            states.extend(native_mutate_index::destroy_in(&tx,&p,when).map_err(database)?);
            removed+=1;
        }
    }
    for (ix,gain) in new.into_iter().enumerate(){
        if paired.contains(&ix){continue;}
        let f=&frames[gain.folder];
        let flag=&f.current.flags[&gain.uid];
        let added=native_append::store_owned(&tx,&f.local.id,f.local.epoch,gain.uid,&flag.flags,&gain.mail.raw,
            gain.mail.received,when,Incoming{upstream:gain.mail.upstream_id,thread:gain.mail.upstream_thread,
                modseq:flag.modseq,mode:StoreMode::Append,body_structure:gain.mail.layout,attachment:gain.mail.attachment}).map_err(database)?;
        states.extend(added.states);
        created+=1;
    }
    let at=when.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
    for f in &frames{
        let mut changed=Vec::new();
        let mut dedup=BTreeSet::new();
        for flag in f.current.flags.values(){
            let words=flag.flags.iter().map(String::as_str).collect();
            if let Some((id,boxes))=crate::mailindex::keyword_tx::apply(&tx,&f.local.id,flag.uid,&words,flag.modseq)
                .map_err(database)?{
                changed.push(("Email",id,"updated"));
                for m in boxes{if dedup.insert(m.clone()){changed.push(("Mailbox",m,"counts"));}}
            }
        }
        let point=f.current.point;
        if tx.execute("UPDATE mailboxes SET uid_next=?,highest_mod_seq=?,messages=?,synced_at=?,changed_at=?
            WHERE id=? AND uid_validity=?",
            params![point.uid_next,point.highest_modseq,point.exists,at,at,f.local.id,point.uid_validity])
            .map_err(database)?!=1{return Err(Error::Protocol);}
        if !changed.is_empty(){
            let (generation,seq)=index_rev(&tx)?;
            states.extend(state_frame(&tx,generation,seq,changed,&at).map_err(database)?);
        }
    }
    if tx.execute("UPDATE index_meta SET last_full_sync=?,updated_at=? WHERE id=1 AND ready=1",params![at,at])
        .map_err(database)?!=1{return Err(Error::Protocol);}
    if !provider.ready(){return Err(Error::Account);}
    tx.commit().map_err(database)?;
    Ok(ReconcileReport{created,removed,moved,states})
}
