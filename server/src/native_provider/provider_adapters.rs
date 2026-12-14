//! One native provider and one Go-formatted index for both draft APPEND,
//! RFC submission and acknowledged keyword mutations. The adapters remain
//! explicitly caller-owned and are never mounted by the candidate CLI.
use super::{NativeAccount,AppendAck,ProviderError,native_append as append};
use crate::protocol::{
    email_import::{AccountAppender,Appended,ImportError},
    events::ScopedEventEmitter,
    keyword_index::AccountKeywordProvider,
    keyword_update::KeywordWorkerError,
    keyword_writer::{ObservedKeywords,Placement,StoreMode},
    submission_set::{Acceptance,AccountDelivery,DeliveryFailure,Draft,Envelope},
};
use chrono::{DateTime,Utc};
use rusqlite::{Connection,OptionalExtension,params};
use std::{collections::{BTreeMap,BTreeSet},num::NonZeroU64,sync::{Arc,Mutex,MutexGuard,TryLockError}};
use super::provider_journal::{Attempt,Kind};

struct Owner{
    account:String,index:Connection,provider:NativeAccount,events:ScopedEventEmitter,
    journal:super::Journal,keyword_attempt:Option<Attempt>,submission_attempt:Option<Attempt>,sent_probes:BTreeMap<String,SentProbe>,catalogue:Option<super::gmail_identities::Catalogue>,
}
impl Owner{
    fn unblocked(&self)->Result<(),ProviderError>{
        if self.provider.writes_blocked()||!self.journal.clear_for_write()?{
            return Err(ProviderError::Uncertain);
        }
        Ok(())
    }
    fn begin(&self,kind:Kind)->Result<Attempt,ProviderError>{
        self.unblocked()?;
        self.journal.begin(kind)
    }
    fn finish(&mut self,attempt:Attempt)->Result<(),ProviderError>{
        if self.journal.complete(attempt).is_err(){
            self.provider.require_reconcile();
            return Err(ProviderError::Uncertain);
        }
        Ok(())
    }
    fn failed(&mut self,attempt:Attempt,e:ProviderError,partial:bool)->ProviderError{
        if partial||e==ProviderError::Uncertain{
            self.provider.require_reconcile();
            return ProviderError::Uncertain;
        }
        match self.finish(attempt){Ok(())=>e,Err(clear)=>clear}
    }
}
#[derive(Clone)]
pub struct NativePorts(Arc<Mutex<Owner>>,Arc<std::sync::atomic::AtomicBool>);
impl NativePorts{
    pub(crate) fn new(account:String,index:Connection,provider:NativeAccount,events:ScopedEventEmitter,
        journal:super::Journal
    )->Self{
        Self(Arc::new(Mutex::new(Owner{account,index,provider,events,journal,keyword_attempt:None,submission_attempt:None,sent_probes:BTreeMap::new(),catalogue:None})),Arc::new(std::sync::atomic::AtomicBool::new(false)))
    }
    fn owner(&self)->Result<MutexGuard<'_,Owner>,ProviderError>{
        let mut owner=self.0.try_lock().map_err(|e|match e{
            TryLockError::WouldBlock=>ProviderError::Busy,
            TryLockError::Poisoned(_)=>ProviderError::Protocol,
        })?;
        if self.1.swap(false,std::sync::atomic::Ordering::AcqRel){owner.provider.close();}
        Ok(owner)
    }

    /// Compare a real native read-only UID snapshot with the exact owned
    /// baseline. A reset/add/remove plan is handed back without advancing it.
    pub fn refresh_flags<A:crate::protocol::Authenticator>(
        &self,host:&crate::gateway_host::DetachedHost<A>,mailbox:&str,when:DateTime<Utc>,
    )->Result<crate::gateway_host::FolderResult,NativeSyncError>{
        let mut owner=self.owner()?;
        let account=owner.account.clone();
        let target=folder(&owner.index,mailbox)?;
        let baseline=host.folder_revision(&account,mailbox)?;
        let current=owner.provider.observe(&target.name)?;
        host.commit_folder_observation(baseline,current,when).map_err(Into::into)
    }


    /// Reconcile steady-state additions, confirmed absences and uniquely
    /// identified moves across a complete matching normal-IMAP folder roster.
    /// The explicit owner invokes this from its worker, not from HTTP input.
    pub fn reconcile_owned_index(&self,when:DateTime<Utc>)
        ->Result<super::ReconcileReport,ProviderError>{
        let mut owner=self.owner()?;
        owner.unblocked()?;
        if !owner.provider.is_gmail(){take_late_sent(&mut owner,when)?;}
        let Owner{index,provider,events,..}=&mut *owner;
        let report=super::native_reconcile::apply(index,provider,when)?;
        if !report.states.is_empty(){let _=events.committed(&report.states);}
        Ok(report)
    }

    pub(crate) fn bind_native_identity_catalogue(&self,db:Connection,user:&str)->Result<(),ProviderError>{
        let mut owner=self.owner()?;
        if owner.catalogue.is_some(){return Err(ProviderError::Account);}
        owner.catalogue=Some(super::gmail_identities::Catalogue::owned(db,user,&owner.account));
        Ok(())
    }
    pub(super) fn worker_tick(&self,when:DateTime<Utc>)->Result<InitialResult,ProviderError>{
        let mut owner=self.owner()?;
        owner.unblocked()?;
        {
            let Owner{catalogue,index,provider,events,..}=&mut *owner;
            if let Some(catalogue)=catalogue{
                let refreshed=if provider.is_gmail(){catalogue.refresh(index,provider,when)}
                    else{catalogue.refresh_primary(when)};
                // Keep the last stored roster when the authorized provider does
                // not answer; a retry is throttled and doesn't stop mail sync.
                if let Ok(Some(state))=refreshed{let _=events.committed(&BTreeMap::from([("Identity",state)]));}
            }
        }
        let ready:bool=owner.index.query_row("SELECT ready FROM index_meta WHERE id=1",[],|r|r.get(0))
            .map_err(|_|ProviderError::Protocol)?;
        if owner.provider.is_gmail(){
            let Owner{index,provider,events,..}=&mut *owner;
            if !ready{
                let first=super::gmail_index::first(index,provider,when)?;
                if let InitialResult::Ready{states,..}=&first{let _=events.committed(states);}
                return Ok(first);
            }
            let roster=super::gmail_roster::classify(&provider.list_folders()?)?;
            let again=super::gmail_roster::classify(&provider.list_folders()?)?;
            if roster!=again||!provider.ready(){return Err(ProviderError::Unsupported);}
            let added=super::gmail_roster::merge(index,&again,when)?;
            if !added.changes.is_empty(){let _=events.committed(&added.changes);}
            let states=super::gmail_index::all_zones(index,provider,&again,&added.physical,when)?;
            if !states.is_empty(){let _=events.committed(&states);}
            return Ok(InitialResult::Ready{imported:0,states});
        }
        drop(owner);
        let result=if ready{
            self.reconcile_owned_index(when).map(|report|InitialResult::Ready{
                imported:report.created,states:report.states,
            })
        }else{
            self.first_import(when)
        };
        if matches!(&result,Err(ProviderError::Protocol|ProviderError::Transport|ProviderError::Rejected|ProviderError::Authentication|ProviderError::NotConnected)){
            if let Ok(mut owner)=self.owner(){owner.provider.close();}
        }
        result
    }
    pub(super) fn bind_worker_stop(&self,stop:Arc<std::sync::atomic::AtomicBool>)->Result<(),ProviderError>{
        self.owner()?.provider.attach_stop(stop)
    }
    pub(crate) fn is_gmail(&self)->Result<bool,ProviderError>{Ok(self.owner()?.provider.is_gmail())}
    pub(crate) fn reauthorized(&self){
        self.1.store(true,std::sync::atomic::Ordering::Release);
        if let Ok(mut current)=self.0.try_lock(){
            current.provider.close();
            self.1.store(false,std::sync::atomic::Ordering::Release);
        }
    }
    pub(crate) fn has_smtp(&self)->Result<bool,ProviderError>{Ok(self.owner()?.provider.has_smtp())}
    pub(super) fn close_worker_session(&self){
        if let Ok(mut owner)=self.0.lock(){owner.provider.close();}
    }
    pub fn blocked(&self)->bool{self.owner().map_or(true,|a|a.unblocked().is_err())}
}

#[derive(Debug,thiserror::Error)]
pub enum NativeSyncError{
    #[error("native upstream observation unavailable")]
    Provider(#[from] ProviderError),
    #[error("legacy snapshot fence rejected the observation")]
    Storage(#[from] crate::mailindex::folder_sync::SyncError),
}

const NEW_PER_PASS:usize=100;
pub enum InitialResult{
    More { imported:usize },
    Ready { imported:usize, states:BTreeMap<&'static str,String> },
}
impl NativePorts{
    /// First sync of normal physical IMAP folders. The index is unready until
    /// all folders have complete UID snapshots; chunked progress is written
    /// to the same old SQLite files without emitting partial JMAP states.
    pub fn first_import(&self,when:DateTime<Utc>)->Result<InitialResult,ProviderError>{
        use super::initial_index::{self,Marker};
        let mut owner=self.owner()?;
        owner.unblocked()?;
        let observed=owner.provider.list_folders()?;
        let folders=initial_index::roster(&mut owner.index,&observed)?;
        let roster=folders.iter().map(|p|p.name.clone()).collect::<BTreeSet<_>>();
        let mut complete=Vec::new();
        let mut imported=0;
        for mailbox in folders.into_iter().filter(|b|!b.no_select){
            let (point,remote,flags)=owner.provider.initial_observation(&mailbox.name)?;
            if remote.len()!=point.exists as usize{return Err(ProviderError::Unsupported);}
            let mut known=initial_index::begin_folder(&mut owner.index,&mailbox.public,point.uid_validity)?;
            if !known.is_subset(&remote){return Err(ProviderError::Unsupported);}
            let mut wait=remote.difference(&known).copied().collect::<Vec<_>>();
            wait.sort_unstable_by(|a,b|b.cmp(a));
            for uid in wait{
                if imported==NEW_PER_PASS{return Ok(InitialResult::More{imported});}
                let observation=flags.get(&uid).ok_or(ProviderError::Unsupported)?;
                let raw=owner.provider.fetch_initial(&mailbox.name,point.uid_validity,uid)?;
                if !owner.provider.ready(){return Err(ProviderError::Account);}
                initial_index::store_initial(&mut owner.index,&mailbox.public,point.uid_validity,uid,&observation.flags,
                    observation.modseq,raw,when.clone())?;
                known.insert(uid);
                imported+=1;
            }
            initial_index::refresh_flags(&mut owner.index,&mailbox.public,point.uid_validity,&flags)?;
            complete.push((mailbox.name,Marker{public:mailbox.public,epoch:point.uid_validity,next:point.uid_next,
                modseq:point.highest_modseq,known}));
        }
        let now_known=owner.provider.list_folders()?.into_iter().map(|p|p.name).collect::<BTreeSet<_>>();
        if now_known!=roster{return Ok(InitialResult::More{imported});}
        for (name,mark) in &complete{
            let (check,observed)=owner.provider.uid_inventory(name)?;
            if check.uid_validity!=mark.epoch||check.uid_next!=mark.next||check.highest_modseq!=mark.modseq||observed!=mark.known{
                return Ok(InitialResult::More{imported});
            }
        }
        let markers=complete.into_iter().map(|(_,marker)|marker).collect::<Vec<_>>();
        if !owner.provider.ready(){return Err(ProviderError::Account);}
        let states=initial_index::publish(&mut owner.index,&markers,when)?;
        let _=owner.events.committed(&states);
        Ok(InitialResult::Ready{imported,states})
    }
}

struct Folder{name:String,epoch:u32}
fn folder(db:&Connection,id:&str)->Result<Folder,ProviderError>{
    db.query_row("SELECT name,uid_validity FROM mailboxes WHERE id=? AND hidden=0 AND virtual=0 AND no_select=0",
        [id],|r|Ok(Folder{name:r.get(0)?,epoch:r.get(1)?})).optional()
        .map_err(|_|ProviderError::Protocol)?.ok_or(ProviderError::Account)
}
type Located=(String,Folder,u32);
fn located(db:&Connection,id:&str)->Result<Located,ProviderError>{
    let mut q=db.prepare("SELECT e.thread_id,b.name,b.uid_validity,m.uid FROM emails e
        JOIN memberships m ON m.email_id=e.id JOIN mailboxes b ON b.id=m.mailbox_id
        WHERE e.id=? AND e.orphaned_from='' AND b.virtual=0 LIMIT 2").map_err(|_|ProviderError::Protocol)?;
    let located=q.query_map([id],|r|Ok((r.get(0)?,Folder{name:r.get(1)?,epoch:r.get(2)?},r.get(3)?)))
        .map_err(|_|ProviderError::Protocol)?.collect::<rusqlite::Result<Vec<_>>>().map_err(|_|ProviderError::Protocol)?;
    let mut iter=located.into_iter();
    let only=iter.next().ok_or(ProviderError::Account)?;
    if iter.next().is_some(){return Err(ProviderError::Unsupported);}
    Ok(only)
}
fn import_error(e:ProviderError)->ImportError{
    match e{
        ProviderError::Account=>ImportError::NotFound,
        ProviderError::Rejected=>ImportError::Rejected,
        ProviderError::Uncertain=>ImportError::Uncertain,
        ProviderError::Protocol|ProviderError::Key=>ImportError::Storage,
        _=>ImportError::Unavailable,
    }
}
fn delivery_error(e:ProviderError)->DeliveryFailure{
    match e{
        ProviderError::Account=>DeliveryFailure::MissingDraft,
        ProviderError::Rejected=>DeliveryFailure::Refused,
        ProviderError::Uncertain=>DeliveryFailure::Uncertain,
        ProviderError::Protocol|ProviderError::Key=>DeliveryFailure::Internal,
        _=>DeliveryFailure::Unavailable,
    }
}
fn keyword_error(e:ProviderError)->KeywordWorkerError{
    match e{
        ProviderError::Account=>KeywordWorkerError::Missing,
        ProviderError::Rejected=>KeywordWorkerError::Refused,
        ProviderError::Protocol|ProviderError::Uncertain|ProviderError::Key=>KeywordWorkerError::Storage,
        _=>KeywordWorkerError::Unavailable,
    }
}
fn clock()->DateTime<Utc>{std::time::SystemTime::now().into()}


fn gmail_upload(owner:&mut Owner,mailbox:&str,raw:&[u8],words:&BTreeSet<String>,received:DateTime<Utc>)
    ->Result<Appended,ImportError>{
    use super::gmail_index;
    let mail=append::facts(raw).map_err(|_|ImportError::Rejected)?;
    let target=gmail_index::upload_folder(&owner.index,mailbox).map_err(import_error)?;
    let before=owner.provider.gmail_examine_upload(&target.folder).map_err(import_error)?;
    let time=received.format("%d-%b-%Y %H:%M:%S %z").to_string();
    let attempt=owner.begin(Kind::Append).map_err(import_error)?;
    let ack=match owner.provider.append(&target.folder,raw,words,&time){
        Ok(ack)=>ack,Err(e)=>return Err(import_error(owner.failed(attempt,e,false))),
    };
    let mapped=owner.provider.gmail_resolve_upload(&target.folder,before,ack,&mail.message_id,&target.home);
    let (uid,seen,saved)=match mapped{
        Ok(value) if owner.provider.ready()=>value,
        _=>{owner.provider.require_reconcile();return Ok(Appended::MissingIndex);}
    };
    match gmail_index::commit_upload(&mut owner.index,&target,uid,seen,saved,clock()){
        Ok((id,states))=>{
            let _=owner.events.committed(&states);
            let _=owner.finish(attempt);
            Ok(Appended::Indexed(id))
        }
        Err(_)=>{
            owner.provider.require_reconcile();
            Ok(Appended::MissingIndex)
        }
    }
}
fn import_batch(e:crate::protocol::batch_email::WriteError)->ImportError{
    use crate::protocol::batch_email::WriteError::*;
    match e{Missing=>ImportError::NotFound,Refused=>ImportError::Rejected,Offline{..}=>ImportError::Unavailable,
        Uncertain=>ImportError::Uncertain,Storage=>ImportError::Storage}
}
impl AccountAppender for NativePorts{
    fn ready(&mut self)->Result<(),ImportError>{
        let owner=self.owner().map_err(import_error)?;
        owner.unblocked().map_err(import_error)
    }
    fn multiple_mailboxes(&self)->bool{self.owner().is_ok_and(|owner|owner.provider.is_gmail())}
    fn add_mailboxes_after_append(&mut self,email:&str,mailboxes:&[String])->Result<(),ImportError>{
        let mut owner=self.owner().map_err(import_error)?;
        if !owner.provider.is_gmail(){return Err(ImportError::Rejected);}
        let delta=crate::protocol::batch_email::Delta{add:mailboxes.to_vec(),remove:Vec::new()};
        gmail_mailbox_batch(&mut owner,&[email.into()],&delta).map_err(import_batch)
    }
    fn draft_nonce(&mut self)->Option<[u8;16]>{
        use ring::rand::{SecureRandom,SystemRandom};
        let mut nonce=[0;16];
        SystemRandom::new().fill(&mut nonce).ok()?;
        Some(nonce)
    }
    fn now(&self)->DateTime<Utc>{clock()}
    fn append(&mut self,mailbox:&str,raw:&[u8],words:&BTreeSet<String>,received:DateTime<Utc>)
        ->Result<Appended,ImportError>{
        let mut owner=self.owner().map_err(import_error)?;
        if owner.provider.is_gmail(){return gmail_upload(&mut owner,mailbox,raw,words,received);}
        let folder=folder(&owner.index,mailbox).map_err(import_error)?;
        // Validate what can be decoded before sending an APPEND command. On
        // acceptance fetch the real server bytes back under its UID epoch,
        // rather than pretending the request bytes are the committed record.
        append::facts(raw).map_err(|_|ImportError::Rejected)?;
        let date=received.format("%d-%b-%Y %H:%M:%S %z").to_string();
        let attempt=owner.begin(Kind::Append).map_err(import_error)?;
        let ack=match owner.provider.append(&folder.name,raw,words,&date){
            Ok(ack)=>ack,
            Err(e)=>return Err(import_error(owner.failed(attempt,e,false))),
        };
        let AppendAck::IndexedUid{uid_validity,uid}=ack else{
            owner.provider.require_reconcile();
            return Ok(Appended::MissingIndex);
        };
        if uid_validity!=folder.epoch{
            owner.provider.require_reconcile();
            return Ok(Appended::MissingIndex);
        }
        let saved=match owner.provider.fetch_initial(&folder.name,uid_validity,uid){
            Ok(bytes)=>bytes,
            Err(_)=>{owner.provider.require_reconcile();return Ok(Appended::MissingIndex);}
        };
        let committed=append::store(&mut owner.index,mailbox,uid_validity,uid,words,saved,clock());
        match committed{
            Ok(committed)=>{
                let _=owner.events.committed(&committed.states);
                // The provider accepted this mail and the old index committed.
                // If clearing the sidecar fails, preserve this successful ID;
                // the persisted fence refuses following writes.
                let _=owner.finish(attempt);
                Ok(Appended::Indexed(committed.id))
            }
            Err(_)=>{
                owner.provider.require_reconcile();
                Ok(Appended::MissingIndex)
            }
        }
    }
}

fn gmail_thread(value:&str)->Option<String>{
    value.strip_prefix("gm:").and_then(|v|v.parse::<u64>().ok()).filter(|n|*n!=0).map(|n|format!("{n:x}"))
}

fn delivery_write_error(e:crate::protocol::batch_email::WriteError)->DeliveryFailure{
    use crate::protocol::batch_email::WriteError::*;
    match e{Missing=>DeliveryFailure::MissingDraft,Refused=>DeliveryFailure::Refused,
        Offline{..}=>DeliveryFailure::Unavailable,Uncertain=>DeliveryFailure::Uncertain,Storage=>DeliveryFailure::Internal}
}
struct SentPatch{move_to:Option<String>,delta:crate::protocol::batch_email::Delta}
fn sent_patch(owner:&Owner,id:&str,patch:&serde_json::Map<String,serde_json::Value>)->Result<SentPatch,DeliveryFailure>{
    use serde_json::Value;
    use crate::protocol::batch_email::Delta;
    let source=super::native_mutate_index::locate(&owner.index,id).map_err(|_|DeliveryFailure::Internal)?
        .ok_or(DeliveryFailure::MissingDraft)?;
    let raw:String=owner.index.query_row("SELECT keywords FROM emails WHERE id=? AND orphaned_from=''",[id],|r|r.get(0))
        .map_err(|_|DeliveryFailure::MissingDraft)?;
    let old:BTreeMap<String,bool>=serde_json::from_str(&raw).map_err(|_|DeliveryFailure::Internal)?;
    let original:BTreeSet<String>=old.into_iter().filter_map(|(s,on)|on.then_some(s)).collect();
    let mut after=original.clone();
    let mut boxes=BTreeSet::from([source.mailbox.clone()]);
    for (field,value) in patch{
        if matches!(field.as_str(),"mailboxIds"|"keywords"){
            let chosen=value.as_object().filter(|m|m.len()<=500).ok_or(DeliveryFailure::Refused)?;
            let mut set=BTreeSet::new();
            for (k,on) in chosen{
                let on=on.as_bool().ok_or(DeliveryFailure::Refused)?;
                if !on{continue;}
                if field=="keywords"{set.insert(k.to_ascii_lowercase());}
                else{set.insert(k.to_owned());}
            }
            if field=="keywords"{after=set;}else{boxes=set;}
        }else{
            let (fields,key)=field.split_once('/').ok_or(DeliveryFailure::Refused)?;
            let yes=match value{Value::Bool(b)=>*b,Value::Null=>false,_=>return Err(DeliveryFailure::Refused)};
            let (target,key)=match fields{
                "mailboxIds"=>(&mut boxes,key.to_owned()),
                "keywords"=>(&mut after,key.to_ascii_lowercase()),
                _=>return Err(DeliveryFailure::Refused),
            };
            if yes{target.insert(key);}else{target.remove(&key);}
        }
    }
    if boxes.len()>1||after.iter().any(|s|!crate::protocol::keyword_update::valid_keyword(s)){
        return Err(DeliveryFailure::Refused);
    }
    let move_to=boxes.into_iter().next().filter(|target|target!=&source.mailbox);

    Ok(SentPatch{
        move_to,delta:Delta{add:after.difference(&original).cloned().collect(),
            remove:original.difference(&after).cloned().collect()},
    })
}

fn file_accepted_gmail(
    owner:&mut Owner,original:Option<super::gmail_index::GmailObject>,
    receipt:&super::oauth_https::GmailReceipt,draft:&Draft,
)->Result<Acceptance,ProviderError>{
    use super::gmail_index::{GmailUpload,commit_upload,gmail_folder,sent_draft};
    let mut result=Acceptance{sent_email:None,sent_thread:None,delivered_message_id:Some(draft.message_id.clone())};
    let home=gmail_folder(&owner.index,"all")?;
    // A fresh accepted message may not be visible in IMAP yet. Never issue
    // another send (nor delete the old draft) merely because lookup is empty.
    let Some((uid,seen,raw))=owner.provider.gmail_sent_lookup(&home,&receipt.key)?else{return Ok(result);};
    if raw.upstream_thread!=receipt.thread{return Err(ProviderError::Uncertain);}
    let already:Option<(String,String,String)>=owner.index.query_row("SELECT id,thread_id,message_id FROM emails
        WHERE upstream_id=? AND orphaned_from=''",[&receipt.key],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))
        .optional().map_err(|_|ProviderError::Uncertain)?;
    if let Some((email,thread,mid))=already{
        if original.as_ref().is_none_or(|old|old.email!=email||old.key!=receipt.key){
            result.sent_email=Some(email);result.sent_thread=Some(thread);result.delivered_message_id=Some(mid);
            return Ok(result);
        }
    }
    let (email,thread,mid,states)=if let Some(old)=original{
        if old.key!=receipt.key{
            // Confirm the exact, still-draft object after delivery. A stale
            // UID or an edited draft cannot authorize retirement.
            let last=owner.provider.gmail_label_one(&old.box_info.name,old.box_info.epoch,old.uid)?;
            if last.key!=old.key||!last.words.contains("$draft"){return Err(ProviderError::Uncertain);}
            let (retire,retire_uid)=if old.box_info.role=="all"{
                let trash=gmail_folder(&owner.index,"trash")?;
                let moved=owner.provider.gmail_move_known(&old.box_info.name,old.box_info.epoch,old.uid,&old.key,
                    &trash.name,&trash.name,trash.epoch)?;
                if !moved.seen.words.contains("$draft"){return Err(ProviderError::Uncertain);}
                (trash,moved.uid)
            }else{(old.box_info.clone(),old.uid)};
            owner.provider.gmail_expunge_known(&retire.name,retire.epoch,retire_uid,&old.key)
                .map_err(|_|ProviderError::Uncertain)?;
        }
        let (thread,states,mid)=sent_draft(&mut owner.index,&old,&home,uid,seen,raw,clock())?;
        (old.email,thread,mid,states)
    }else{
        let mid=append::facts(&raw.raw).map_err(|_|ProviderError::Uncertain)?.message_id;
        let upload=GmailUpload{folder:home.name.clone(),home,label:Some("\\Sent".into())};
        let (email,states)=commit_upload(&mut owner.index,&upload,uid,seen,raw,clock())?;
        let thread=owner.index.query_row("SELECT thread_id FROM emails WHERE id=?",[&email],|r|r.get(0))
            .map_err(|_|ProviderError::Uncertain)?;
        (email,thread,mid,states)
    };
    if !states.is_empty(){let _=owner.events.committed(&states);}
    result.sent_email=Some(email);result.sent_thread=Some(thread);result.delivered_message_id=Some(mid);
    Ok(result)
}


fn gmail_sent_action(owner:&mut Owner,id:&str,action:&crate::protocol::submission_plans::SentAction)
    ->Result<(),DeliveryFailure>{
    use crate::protocol::{batch_email::Delta,submission_plans::SentAction};
    use serde_json::Value;
    let ids=[id.to_owned()];
    if matches!(action,SentAction::Destroy){return gmail_destroy_batch(owner,&ids).map_err(delivery_write_error);}
    let SentAction::Patch(patch)=action else{return Err(DeliveryFailure::Refused);};
    let mut q=owner.index.prepare("SELECT distinct b.id FROM memberships m JOIN mailboxes b ON b.id=m.mailbox_id
        WHERE m.email_id=? AND b.hidden=0 AND b.no_select=0").map_err(|_|DeliveryFailure::Internal)?;
    let before=q.query_map([id],|r|r.get::<_,String>(0)).map_err(|_|DeliveryFailure::Internal)?
        .collect::<rusqlite::Result<BTreeSet<_>>>().map_err(|_|DeliveryFailure::Internal)?;
    drop(q);
    let raw:String=owner.index.query_row("SELECT keywords FROM emails WHERE id=? AND orphaned_from=''",[id],|r|r.get(0))
        .map_err(|_|DeliveryFailure::MissingDraft)?;
    let indexed:BTreeMap<String,bool>=serde_json::from_str(&raw).map_err(|_|DeliveryFailure::Internal)?;
    let flags:BTreeSet<String>=indexed.into_iter().filter_map(|(k,v)|v.then_some(k)).collect();
    let (mut boxes,mut words)=(before.clone(),flags.clone());
    for (field,value) in patch{
        if let Some((name,key))=field.split_once('/'){
            let yes=match value{Value::Bool(on)=>*on,Value::Null=>false,_=>return Err(DeliveryFailure::Refused)};
            let (dest,key)=match name{
                "mailboxIds"=>(&mut boxes,key.to_string()),
                "keywords"=>(&mut words,key.to_ascii_lowercase()),
                _=>return Err(DeliveryFailure::Refused),
            };
            if yes{dest.insert(key);}else{dest.remove(&key);}
        }else{
            let (dest,keyword)=match field.as_str(){
                "mailboxIds"=>(&mut boxes,false),"keywords"=>(&mut words,true),_=>return Err(DeliveryFailure::Refused),
            };
            let selected=value.as_object().filter(|o|o.len()<=500).ok_or(DeliveryFailure::Refused)?;
            dest.clear();
            for (k,v) in selected{
                if v.as_bool().ok_or(DeliveryFailure::Refused)?{
                    dest.insert(if keyword{k.to_ascii_lowercase()}else{k.clone()});
                }
            }
        }
    }
    if !words.iter().all(|w|crate::protocol::keyword_update::valid_keyword(w)){return Err(DeliveryFailure::Refused);}
    if boxes.len()>1&&boxes!=before{return Err(DeliveryFailure::Refused);}
    if !boxes.is_empty()&&boxes!=before{
        let delta=Delta{add:boxes.difference(&before).cloned().collect(),remove:before.difference(&boxes).cloned().collect()};
        gmail_mailbox_batch(owner,&ids,&delta).map_err(delivery_write_error)?;
    }
    if words!=flags{
        let delta=Delta{add:words.difference(&flags).cloned().collect(),remove:flags.difference(&words).cloned().collect()};
        gmail_flag_batch(owner,&ids,&delta).map_err(delivery_write_error)?;
    }
    Ok(())
}



struct SentProbe{
    box_id:String,name:String,epoch:u32,minimum:u32,source:super::native_mutate_index::Placement,
    draft_hash:[u8;32],message_id:String,sent_at:DateTime<Utc>,until:std::time::Instant,
}
fn fingerprint(bytes:&[u8])->[u8;32]{
    use sha2::{Digest,Sha256};
    Sha256::digest(bytes).into()
}
fn prepare_server_sent(owner:&mut Owner,draft:&Draft,mid:&str,sent_at:DateTime<Utc>)->Result<Option<SentProbe>,ProviderError>{
    if owner.provider.gateway_files_sent()||mid.is_empty(){return Ok(None);}
    let source=super::native_mutate_index::locate(&owner.index,&draft.email).map_err(|_|ProviderError::Protocol)?
        .ok_or(ProviderError::Account)?;
    let (box_id,name,epoch)={
        let mut q=owner.index.prepare("SELECT id,name,uid_validity FROM mailboxes
            WHERE role='sent' AND no_select=0 AND virtual=0 AND hidden=0 AND uid_validity>0 LIMIT 2")
            .map_err(|_|ProviderError::Protocol)?;
        let mut rows=q.query([]).map_err(|_|ProviderError::Protocol)?;
        let Some(r)=rows.next().map_err(|_|ProviderError::Protocol)?else{return Ok(None);};
        let values:(String,String,u32)=(r.get(0).map_err(|_|ProviderError::Protocol)?,
            r.get(1).map_err(|_|ProviderError::Protocol)?,r.get(2).map_err(|_|ProviderError::Protocol)?);
        if rows.next().map_err(|_|ProviderError::Protocol)?.is_some(){return Err(ProviderError::Unsupported);}
        values
    };
    if box_id==source.mailbox{return Ok(None);}
    let before=owner.provider.sent_probe(&name)?;
    if before.uid_validity!=epoch||before.uid_next==0{return Err(ProviderError::Unsupported);}
    Ok(Some(SentProbe{box_id,name,epoch,minimum:before.uid_next,source,draft_hash:fingerprint(&draft.bytes),
        message_id:mid.to_string(),sent_at,until:std::time::Instant::now()+std::time::Duration::from_secs(180)}))
}
fn adopt_server_sent(owner:&mut Owner,id:&str,target:&str)->Result<(),DeliveryFailure>{
    use std::time::{Duration,Instant};
    let probe=owner.sent_probes.remove(id).ok_or(DeliveryFailure::Unavailable)?;
    if probe.box_id!=target||probe.until<=Instant::now(){return Err(DeliveryFailure::Unavailable);}
    let current=super::native_mutate_index::locate(&owner.index,id).map_err(|_|DeliveryFailure::Internal)?
        .ok_or(DeliveryFailure::MissingDraft)?;
    if current.mailbox!=probe.source.mailbox||current.epoch!=probe.source.epoch||current.uid!=probe.source.uid{
        return Err(DeliveryFailure::Unavailable);
    }
    let deadline=Instant::now()+Duration::from_secs(15);
    let (uid,observed,mut raw)=loop{
        let read=owner.provider.find_server_sent(&probe.name,probe.epoch,&probe.message_id,probe.minimum,None)
            .map_err(|_|DeliveryFailure::Unavailable)?;
        if let Some(read)=read{break read;}
        let left=deadline.saturating_duration_since(Instant::now());
        if left.is_zero(){return append_gateway_fallback(owner,&probe,&current);}
        std::thread::sleep(left.min(Duration::from_millis(500)));
    };
    let facts=append::facts(&raw.raw).map_err(|_|DeliveryFailure::Unavailable)?;
    if facts.message_id!=probe.message_id||observed.flags.contains("$draft"){
        return Err(DeliveryFailure::Unavailable);
    }
    let clash:bool=owner.index.query_row("SELECT EXISTS(SELECT 1 FROM memberships WHERE mailbox_id=? AND uid=? AND email_id<>?)
        OR EXISTS(SELECT 1 FROM emails WHERE upstream_id<>'' AND upstream_id=? AND id<>?)",
        params![target,uid,id,raw.upstream_id,id],|r|r.get(0)).map_err(|_|DeliveryFailure::Internal)?;
    if clash{return Err(DeliveryFailure::Unavailable);}
    let old_key:String=owner.index.query_row("SELECT coalesce(upstream_id,'') FROM emails WHERE id=?",[id],
        |r|r.get(0)).map_err(|_|DeliveryFailure::MissingDraft)?;
    let again=owner.provider.fetch_known(&current.name,current.epoch,current.uid).map_err(|_|DeliveryFailure::Unavailable)?;
    if fingerprint(&again)!=probe.draft_hash{return Err(DeliveryFailure::Unavailable);}
    let attempt=owner.begin(Kind::Move).map_err(delivery_error)?;
    if let Err(error)=owner.provider.remove_uid(&current.name,current.epoch,current.uid){
        return Err(delivery_error(owner.failed(attempt,error,false)));
    }
    // Old Go keeps its thread identity when the server gives no thread key.
    if raw.upstream_thread.is_empty(){
        match owner.index.query_row("SELECT coalesce(upstream_thread_id,'') FROM emails WHERE id=?",[id],|r|r.get(0)){
            Ok(thread)=>raw.upstream_thread=thread,
            Err(_)=>return Err(delivery_error(owner.failed(attempt,ProviderError::Uncertain,true))),
        }
    }
    let now=clock();
    let result=(||{
        let tx=owner.index.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_|ProviderError::Uncertain)?;
        let (_,states)=append::replace_known(&tx,id,&old_key,&current.mailbox,current.uid,current.epoch,
            target,uid,probe.epoch,false,&observed.flags,raw,observed.modseq,now).map_err(|_|ProviderError::Uncertain)?;
        tx.commit().map_err(|_|ProviderError::Uncertain)?;
        Ok(states)
    })();
    match result{
        Ok(states)=>{
            let _=owner.events.committed(&states);
            owner.finish(attempt).map_err(delivery_error)?;
            if let Some(catalogue)=owner.catalogue.as_mut(){let _=catalogue.learn_server_sent();}
            Ok(())
        }
        Err(error)=>Err(delivery_error(owner.failed(attempt,error,true))),
    }
}



fn append_gateway_fallback(owner:&mut Owner,probe:&SentProbe,current:&super::native_mutate_index::Placement)
    ->Result<(),DeliveryFailure>{
    use super::provider_journal::LateSent;
    let active=owner.provider.sent_probe(&probe.name).map_err(delivery_error)?;
    if active.uid_validity!=probe.epoch||active.uid_next<probe.minimum{return Err(DeliveryFailure::Unavailable);}
    let draft=owner.provider.fetch_known(&current.name,current.epoch,current.uid).map_err(delivery_error)?;
    if fingerprint(&draft)!=probe.draft_hash{return Err(DeliveryFailure::Unavailable);}
    let body=append::smtp_outgoing_at(&draft,probe.sent_at,Some(&probe.message_id)).map_err(|_|DeliveryFailure::Internal)?;
    let actual=body.body.as_deref().unwrap_or(&draft);
    let before=owner.index.query_row(
        "SELECT coalesce(upstream_id,'') FROM emails WHERE id=?",[&current.email],|r|r.get::<_,String>(0))
        .map_err(|_|DeliveryFailure::MissingDraft)?;
    let now=clock();
    let when=now.format("%d-%b-%Y %H:%M:%S %z").to_string();
    let intent=owner.begin(Kind::Move).map_err(delivery_error)?;
    let receipt=match owner.provider.append(&probe.name,actual,&BTreeSet::from(["$seen".into()]),&when){
        Ok(receipt)=>receipt,Err(error)=>return Err(delivery_error(owner.failed(intent,error,false))),
    };
    let result=(||->Result<_,ProviderError>{
        let AppendAck::IndexedUid{uid_validity,uid}=receipt else{return Err(ProviderError::Uncertain);};
        if uid_validity!=probe.epoch||uid<active.uid_next{return Err(ProviderError::Uncertain);}
        let raw=owner.provider.fetch_initial(&probe.name,probe.epoch,uid)?;
        let bytes=fingerprint(&raw.raw);
        let facts=append::facts(&raw.raw).map_err(|_|ProviderError::Uncertain)?;
        if facts.message_id!=probe.message_id{return Err(ProviderError::Uncertain);}
        let flags=owner.provider.observe_one(&probe.name,probe.epoch,uid)?;
        if flags.flags.contains("$draft"){return Err(ProviderError::Uncertain);}
        owner.journal.retain_late(&LateSent{email:current.email.clone(),folder:probe.box_id.clone(),epoch:probe.epoch,
            own:uid,first:probe.minimum,mid:probe.message_id.clone(),hash:bytes,expires:now.timestamp()+3600})?;
        owner.provider.remove_uid(&current.name,current.epoch,current.uid)?;
        let tx=owner.index.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|_|ProviderError::Uncertain)?;
        let (_,states)=append::replace_known(&tx,&current.email,&before,&current.mailbox,current.uid,current.epoch,
            &probe.box_id,uid,probe.epoch,false,&flags.flags,raw,flags.modseq,now).map_err(|_|ProviderError::Uncertain)?;
        tx.commit().map_err(|_|ProviderError::Uncertain)?;
        Ok(states)
    })();
    match result{
        Ok(states)=>{let _=owner.events.committed(&states);owner.finish(intent).map_err(delivery_error)}
        Err(e)=>Err(delivery_error(owner.failed(intent,e,true))),
    }
}
fn take_late_sent(owner:&mut Owner,now:DateTime<Utc>)->Result<(),ProviderError>{
    for saved in owner.journal.pending_late(now.timestamp())?{
        let row=match super::native_mailboxes::get(&owner.index,&saved.folder){Ok(row)=>row,
            Err(ProviderError::Account)=>{owner.journal.forget_late(&saved)?;continue;},Err(error)=>return Err(error)};
        if row.epoch!=saved.epoch||row.role!="sent"{continue;}
        let Some(current)=super::native_mutate_index::locate(&owner.index,&saved.email)
            .map_err(|_|ProviderError::Protocol)?else{owner.journal.forget_late(&saved)?;continue;};
        if current.mailbox!=saved.folder||current.epoch!=saved.epoch||current.uid!=saved.own{
            owner.journal.forget_late(&saved)?;continue;
        }
        let Some((winner,flags,raw))=owner.provider.find_server_sent(&row.name,saved.epoch,&saved.mid,saved.first,Some(saved.own))?
            else{continue;};
        let facts=append::facts(&raw.raw).map_err(|_|ProviderError::Unsupported)?;
        if facts.message_id!=saved.mid||flags.flags.contains("$draft"){continue;}
        let old_key:String=owner.index.query_row("SELECT coalesce(upstream_id,'') FROM emails WHERE id=?",[&saved.email],|r|r.get(0))
            .map_err(|_|ProviderError::Account)?;
        let conflict:bool=owner.index.query_row(
            "SELECT EXISTS(SELECT 1 FROM memberships WHERE mailbox_id=? AND uid=? AND email_id<>?)
            OR EXISTS(SELECT 1 FROM emails WHERE upstream_id<>'' AND upstream_id=? AND id<>?)",
            params![saved.folder,winner,saved.email,raw.upstream_id,saved.email],|r|r.get(0)).map_err(|_|ProviderError::Protocol)?;
        if conflict{continue;}
        let own=owner.provider.fetch_known(&row.name,row.epoch,saved.own)?;
        if fingerprint(&own)!=saved.hash{continue;}
        let intent=owner.begin(Kind::Move)?;
        if let Err(e)=owner.provider.remove_uid(&row.name,row.epoch,saved.own){return Err(owner.failed(intent,e,false));}
        let result=(||->Result<_,ProviderError>{
            let tx=owner.index.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|_|ProviderError::Uncertain)?;
            let (_,states)=append::replace_known(&tx,&saved.email,&old_key,&saved.folder,saved.own,saved.epoch,
                &saved.folder,winner,saved.epoch,false,&flags.flags,raw,flags.modseq,now).map_err(|_|ProviderError::Uncertain)?;
            tx.commit().map_err(|_|ProviderError::Uncertain)?;
            owner.journal.forget_late(&saved)?;
            Ok(states)
        })();
        match result{
            Ok(states)=>{let _=owner.events.committed(&states);owner.finish(intent)?;
                if let Some(catalogue)=owner.catalogue.as_mut(){let _=catalogue.learn_server_sent();}}
            Err(e)=>return Err(owner.failed(intent,e,true)),
        }
    }
    Ok(())
}


impl AccountDelivery for NativePorts{
    fn load_draft(&mut self,id:&str)->Result<Draft,DeliveryFailure>{
        let mut owner=self.owner().map_err(delivery_error)?;
        let (thread,folder,uid)=located(&owner.index,id).map_err(delivery_error)?;
        let raw=owner.provider.fetch_known(&folder.name,folder.epoch,uid).map_err(delivery_error)?;
        let header=append::facts(&raw).map_err(|_|DeliveryFailure::Internal)?;
        Ok(Draft{email:id.into(),thread,message_id:header.message_id,bytes:raw,
            from:header.from,sender:header.sender,recipients:header.recipients})
    }
    fn uses_header_recipients(&self)->bool{self.owner().map_or(true,|owner|owner.provider.is_gmail())}
    fn allocate_submission_id(&mut self)->Result<String,DeliveryFailure>{
        append::id('s',13,20).map_err(|_|DeliveryFailure::Internal)
    }
    fn deliver(&mut self,draft:&Draft,envelope:&Envelope)->Result<Acceptance,DeliveryFailure>{
        let mut owner=self.owner().map_err(delivery_error)?;
        let is_gmail=owner.provider.is_gmail();
        let thread=if is_gmail{
            let raw_id:Option<String>=owner.index.query_row("SELECT coalesce(upstream_thread_id,'') FROM emails WHERE id=? AND thread_id=?",
                params![draft.email,draft.thread],|r|r.get(0)).optional().map_err(|_|DeliveryFailure::Internal)?;
            let mut found=raw_id.as_deref().and_then(gmail_thread);
            if found.is_none(){
                let facts=append::facts(&draft.bytes).map_err(|_|DeliveryFailure::Internal)?;
                if let Some(reply)=facts.reply_id(){
                    let entry:Option<String>=owner.index.query_row(
                        "SELECT upstream_thread_id FROM emails WHERE message_id=? AND orphaned_from='' ORDER BY id LIMIT 1",
                        [reply],|r|r.get(0)).optional().map_err(|_|DeliveryFailure::Internal)?;
                    found=entry.as_deref().and_then(gmail_thread);
                }
            }
            found
        }else{None};
        let original=if is_gmail{
            let old=super::gmail_index::gmail_object(&owner.index,&draft.email).map_err(delivery_error)?;
            if matches!(old.box_info.role.as_str(),"all"|"trash"){
                let seen=owner.provider.gmail_label_one(&old.box_info.name,old.box_info.epoch,old.uid).map_err(delivery_error)?;
                if seen.key!=old.key{return Err(DeliveryFailure::Unavailable);}
                if seen.words.contains("$draft"){
                    let remote=owner.provider.fetch_known(&old.box_info.name,old.box_info.epoch,old.uid).map_err(delivery_error)?;
                    if remote!=draft.bytes{return Err(DeliveryFailure::Unavailable);}
                    Some(old)
                }else{None}
            }else{None}
        }else{None};
        let sent_at=clock();
        let ordinary=if is_gmail{None}else{
            Some(append::smtp_outgoing(&draft.bytes,sent_at).map_err(|_|DeliveryFailure::Internal)?)
        };
        let probe=ordinary.as_ref().and_then(|out|prepare_server_sent(&mut owner,draft,&out.header_id,sent_at).ok().flatten());
        let attempt=owner.begin(Kind::Submit).map_err(delivery_error)?;
        let fallback=Acceptance{sent_email:None,sent_thread:None,delivered_message_id:Some(draft.message_id.clone())};
        let acceptance=if is_gmail{
            let receipt=match owner.provider.send_gmail(&draft.bytes,thread.as_deref()){
                Ok(receipt)=>receipt,
                Err(error)=>return Err(delivery_error(owner.failed(attempt,error,false))),
            };
            match file_accepted_gmail(&mut owner,original,&receipt,draft){
                Ok(value)=>value,
                Err(_)=>{
                    // Delivery already completed. Keep the durable journal
                    // after recording accepted Submission; no client retry.
                    owner.provider.require_reconcile();
                    fallback
                }
            }
        }else{
            let Some(out)=ordinary else{return Err(delivery_error(owner.failed(attempt,ProviderError::Protocol,false)));};
            if let Err(error)=owner.provider.send(&envelope.from,&envelope.recipients,out.body.as_deref().unwrap_or(&draft.bytes)){
                return Err(delivery_error(owner.failed(attempt,error,false)));
            }
            owner.sent_probes.retain(|_,entry|entry.until>std::time::Instant::now());
            if let Some(probe)=probe{
                if owner.sent_probes.len()<500{owner.sent_probes.insert(draft.email.clone(),probe);}
            }
            Acceptance{delivered_message_id:Some(out.header_id),..fallback}
        };
        owner.submission_attempt=Some(attempt);
        Ok(acceptance)
    }
    fn supports_post_send(&self)->bool{self.owner().is_ok()}
    fn provider_files_sent(&self)->bool{self.owner().is_ok_and(|owner|owner.provider.is_gmail())}
    fn mail_state(&mut self)->Result<String,DeliveryFailure>{
        let owner=self.owner().map_err(delivery_error)?;
        owner.index.query_row("SELECT generation||'-'||email_seq FROM index_meta WHERE id=1 AND ready=1",
            [],|r|r.get(0)).map_err(|_|DeliveryFailure::Unavailable)
    }
    fn finish_sent(&mut self,id:&str,action:&crate::protocol::submission_plans::SentAction)
        ->Result<(),DeliveryFailure>{
        use crate::protocol::{batch_index::AccountMutator,submission_plans::SentAction};
        let ids=[id.to_owned()];
        {
            let mut owner=self.owner().map_err(delivery_error)?;
            owner.unblocked().map_err(delivery_error)?;
            if owner.provider.is_gmail(){return gmail_sent_action(&mut owner,id,action);}
        }
        match action{
            SentAction::Destroy=>self.destroy_acknowledged(&ids).map_err(delivery_write_error),
            SentAction::Patch(args)=>{
                let planned={let owner=self.owner().map_err(delivery_error)?;sent_patch(&owner,id,args)?};
                if let Some(target)=planned.move_to.as_ref(){
                    let adopted={
                        let mut owner=self.owner().map_err(delivery_error)?;
                        let box_info=super::native_mailboxes::get(&owner.index,target).map_err(delivery_error)?;
                        if box_info.role=="sent"&&!owner.provider.gateway_files_sent(){
                            adopt_server_sent(&mut owner,id,target)?;
                            true
                        }else{false}
                    };
                    if !adopted{self.move_acknowledged(&ids,target).map_err(delivery_write_error)?;}
                }
                if planned.delta.add.is_empty()&&planned.delta.remove.is_empty(){return Ok(());}
                self.keywords_acknowledged(&ids,&planned.delta).map_err(delivery_write_error)
            }
        }
    }
    fn delivery_indexed(&mut self)->bool{
        let Ok(mut owner)=self.0.lock() else{return false;};
        let Some(attempt)=owner.submission_attempt.take() else{return false;};
        if owner.provider.writes_blocked(){return false;}
        owner.finish(attempt).is_ok()
    }

    fn now(&self)->DateTime<Utc>{clock()}
    fn committed_state(&mut self,state:&str){
        if let Ok(owner)=self.owner(){let _=owner.events.committed(&BTreeMap::from([("EmailSubmission",state.into())]));}
    }
}

impl AccountKeywordProvider for NativePorts{
    fn startup_state(&mut self)->Result<String,KeywordWorkerError>{
        let owner=self.owner().map_err(keyword_error)?;
        owner.index.query_row("SELECT generation||'-'||email_seq FROM index_meta WHERE id=1 AND ready",
            [],|r|r.get(0)).map_err(|_|KeywordWorkerError::Storage)
    }
    fn ready(&mut self)->Result<(),KeywordWorkerError>{
        let owner=self.owner().map_err(keyword_error)?;
        owner.unblocked().map_err(keyword_error)
    }
    fn select(&mut self,placement:&Placement)->Result<(),KeywordWorkerError>{
        let mut owner=self.owner().map_err(keyword_error)?;
        let box_info=folder(&owner.index,&placement.mailbox).map_err(keyword_error)?;
        if box_info.epoch!=placement.uid_validity{return Err(KeywordWorkerError::Unavailable);}
        owner.provider.check_folder(&box_info.name,box_info.epoch).map_err(keyword_error)
    }
    fn store(&mut self,placement:&Placement,mode:StoreMode,flags:&[String],_:&mut dyn FnMut(u32,u64))
        ->Result<(),KeywordWorkerError>{
        let mut owner=self.owner().map_err(keyword_error)?;
        let box_info=folder(&owner.index,&placement.mailbox).map_err(keyword_error)?;
        if box_info.epoch!=placement.uid_validity{return Err(KeywordWorkerError::Unavailable);}
        let words=flags.iter().map(|s|match s.to_ascii_lowercase().as_str(){
            "\\seen"=>"$seen".to_owned(),"\\flagged"=>"$flagged".to_owned(),"\\draft"=>"$draft".to_owned(),
            "\\answered"=>"$answered".to_owned(),_=>s.to_ascii_lowercase(),
        }).collect();
        if owner.keyword_attempt.is_none(){
            owner.keyword_attempt=Some(owner.begin(Kind::Keywords).map_err(keyword_error)?);
        }
        owner.provider.delta_keywords(&box_info.name,box_info.epoch,placement.uid,mode,&words).map_err(keyword_error)
    }
    fn fetch(&mut self,placement:&Placement)->Result<ObservedKeywords,KeywordWorkerError>{
        let mut owner=self.owner().map_err(keyword_error)?;
        let box_info=folder(&owner.index,&placement.mailbox).map_err(keyword_error)?;
        let observed=owner.provider.observe_one(&box_info.name,placement.uid_validity,placement.uid)
            .map_err(keyword_error)?;
        let modseq=NonZeroU64::new(observed.modseq).ok_or(KeywordWorkerError::Unavailable)?;
        Ok(ObservedKeywords{placement:placement.clone(),keywords:observed.flags,modseq})
    }
    fn queue_reconciliation(&mut self,_:&Placement){
        if let Ok(mut owner)=self.owner(){owner.provider.require_keyword_reconciliation();}
    }

    fn reconciliation_committed(&mut self){
        if let Ok(mut owner)=self.0.lock(){
            owner.provider.keywords_reconciled();
            if let Some(attempt)=owner.keyword_attempt.take(){let _=owner.finish(attempt);}
        }
    }
    fn on_index_commit(&mut self,states:&BTreeMap<&'static str,String>){
        if let Ok(mut owner)=self.0.lock(){
            if let Some(attempt)=owner.keyword_attempt.take(){let _=owner.finish(attempt);}
            let _=owner.events.committed(states);
        }
    }
}


fn batch_error(e:ProviderError)->crate::protocol::batch_email::WriteError{
    use crate::protocol::batch_email::WriteError as W;
    match e{
        ProviderError::Account=>W::Missing,
        ProviderError::Rejected|ProviderError::Unsupported=>W::Refused,
        ProviderError::Uncertain=>W::Uncertain,
        ProviderError::Protocol|ProviderError::Key=>W::Storage,
        _=>W::Offline{state:"error",code:503},
    }
}
fn targets(owner:&Owner,ids:&[String])->Result<Vec<super::native_mutate_index::Placement>,crate::protocol::batch_email::WriteError>{
    use crate::protocol::batch_email::WriteError as W;
    let mut unique=BTreeSet::new();
    let mut answer=Vec::new();
    for id in ids{
        if !unique.insert(id.as_str()){continue;}
        let p=super::native_mutate_index::locate(&owner.index,id).map_err(|_|W::Storage)?.ok_or(W::Missing)?;
        if p.uid==0||p.epoch==0{return Err(W::Storage);}
        answer.push(p);
    }
    Ok(answer)
}
fn batch_failure(owner:&mut Owner,attempt:Attempt,error:ProviderError,partial:bool)->crate::protocol::batch_email::WriteError{
    batch_error(owner.failed(attempt,error,partial))
}

fn gmail_label_batch(owner:&mut Owner,ids:&[String],delta:&crate::protocol::batch_email::Delta)
    ->Result<(),crate::protocol::batch_email::WriteError>{
    let work=ids.iter().map(|id|super::gmail_index::label_plan(&owner.index,id,delta)).collect::<Result<Vec<_>,_>>()
        .map_err(batch_error)?;
    let attempt=owner.begin(Kind::Move).map_err(batch_error)?;
    let mut changed=false;
    for command in &work{
        let read=match owner.provider.gmail_apply_labels(&command.folder,command.epoch,command.uid,&command.key,
            &command.add,&command.remove){
            Ok(seen)=>seen,
            Err(e)=>return Err(batch_failure(owner,attempt,e,changed)),
        };
        let indexed=match super::gmail_index::label_commit(&mut owner.index,command,&read,clock()){
            Ok(states)=>states,
            Err(_)=>return Err(batch_failure(owner,attempt,ProviderError::Uncertain,true)),
        };
        changed=true;
        if !indexed.is_empty(){let _=owner.events.committed(&indexed);}
    }
    owner.finish(attempt).map_err(batch_error)
}
fn gmail_flag_batch(owner:&mut Owner,ids:&[String],delta:&crate::protocol::batch_email::Delta)
    ->Result<(),crate::protocol::batch_email::WriteError>{
    let label_delta=crate::protocol::batch_email::Delta{add:Vec::new(),remove:Vec::new()};
    let work=ids.iter().map(|id|super::gmail_index::label_plan(&owner.index,id,&label_delta)).collect::<Result<Vec<_>,_>>()
        .map_err(batch_error)?;
    let add=delta.add.iter().cloned().collect::<BTreeSet<_>>();
    let remove=delta.remove.iter().cloned().collect::<BTreeSet<_>>();
    if add.is_empty()&&remove.is_empty(){return Ok(());}
    let attempt=owner.begin(Kind::Keywords).map_err(batch_error)?;
    let mut changed=false;
    for command in &work{
        match owner.provider.gmail_label_one(&command.folder,command.epoch,command.uid){
            Ok(before) if before.key==command.key=>(),
            Ok(_)=>return Err(batch_failure(owner,attempt,ProviderError::Rejected,changed)),
            Err(e)=>return Err(batch_failure(owner,attempt,e,changed)),
        }
        for (mode,words) in [(StoreMode::Add,&add),(StoreMode::Remove,&remove)]{
            if words.is_empty(){continue;}
            if let Err(e)=owner.provider.delta_keywords(&command.folder,command.epoch,command.uid,mode,words){
                return Err(batch_failure(owner,attempt,e,changed));
            }
            changed=true;
        }
        let read=match owner.provider.gmail_label_one(&command.folder,command.epoch,command.uid){
            Ok(seen) if seen.key==command.key&&add.is_subset(&seen.words)&&remove.is_disjoint(&seen.words)=>seen,
            _=>return Err(batch_failure(owner,attempt,ProviderError::Uncertain,changed)),
        };
        let indexed=match super::gmail_index::label_commit(&mut owner.index,command,&read,clock()){
            Ok(states)=>states,
            Err(_)=>return Err(batch_failure(owner,attempt,ProviderError::Uncertain,true)),
        };
        if !indexed.is_empty(){let _=owner.events.committed(&indexed);}
    }
    owner.finish(attempt).map_err(batch_error)
}

fn finish_gmail_native(
    owner:&mut Owner,attempt:Attempt,metadata:&super::gmail_index::WriteMetadata,changed:bool,
)->Result<(),crate::protocol::batch_email::WriteError>{
    if !changed{return owner.finish(attempt).map_err(batch_error);}
    let result=(||->Result<_,ProviderError>{
        let Owner{provider,index,..}=owner;
        let roster=super::gmail_roster::classify(&provider.list_folders()?)?;
        let bound=super::gmail_roster::merge(index,&roster,clock())?;
        let mut changed=bound.changes;
        changed.extend(super::gmail_index::all_zones_with(index,provider,&roster,&bound.physical,clock(),metadata)?);
        Ok(changed)
    })();
    match result{
        Ok(states)=>{if !states.is_empty(){let _=owner.events.committed(&states);}owner.finish(attempt).map_err(batch_error)},
        Err(_)=>Err(batch_failure(owner,attempt,ProviderError::Uncertain,true)),
    }
}
fn gmail_mailbox_batch(owner:&mut Owner,ids:&[String],delta:&crate::protocol::batch_email::Delta)
    ->Result<(),crate::protocol::batch_email::WriteError>{
    use super::gmail_index::{self,Authority};
    let mut work=Vec::new();
    for id in ids{
        let object=gmail_index::gmail_object(&owner.index,id).map_err(batch_error)?;
        let plan=gmail_index::physical_plan(&owner.index,&object,delta).map_err(batch_error)?;
        work.push((object,plan));
    }
    if work.iter().all(|(_,plan)|matches!(plan,Authority::ExistingLabels)){
        return gmail_label_batch(owner,ids,delta);
    }
    let attempt=owner.begin(Kind::Move).map_err(batch_error)?;
    let mut changed=false;
    let mut notes=gmail_index::WriteMetadata::default();
    for (p,plan) in work{
        match plan{
            Authority::ExistingLabels=>{
                let write=match gmail_index::label_plan(&owner.index,&p.email,delta){
                    Ok(p)=>p,Err(e)=>return Err(batch_failure(owner,attempt,e,changed)),
                };
                if write.add.is_empty()&&write.remove.is_empty(){continue;}
                if let Err(e)=owner.provider.gmail_apply_labels(&p.box_info.name,p.box_info.epoch,p.uid,&p.key,&write.add,&write.remove){
                    return Err(batch_failure(owner,attempt,e,changed));
                }
                changed=true;
            }
            Authority::ToZone(target,remember)=>{
                if target.id==p.box_info.id{continue;}
                let preserve=if remember&&p.box_info.role=="all"{
                    match owner.provider.gmail_label_one(&p.box_info.name,p.box_info.epoch,p.uid){
                        Ok(seen) if seen.key==p.key=>Some(seen.labels),
                        Ok(_)=>return Err(batch_failure(owner,attempt,ProviderError::Rejected,changed)),
                        Err(e)=>return Err(batch_failure(owner,attempt,e,changed)),
                    }
                }else if remember{Some(p.remembered.clone())}else{None};
                let moved=owner.provider.gmail_move_known(&p.box_info.name,p.box_info.epoch,p.uid,&p.key,
                    &target.name,&target.name,target.epoch);
                if let Err(e)=moved{return Err(batch_failure(owner,attempt,e,changed));}
                notes.trash_before.insert(p.email,preserve);
                changed=true;
            }
            Authority::Restore{all,into,labels}=>{
                let after=match owner.provider.gmail_move_known(&p.box_info.name,p.box_info.epoch,p.uid,&p.key,&into,&all.name,all.epoch){
                    Ok(hit)=>hit,Err(e)=>return Err(batch_failure(owner,attempt,e,changed)),
                };
                changed=true;
                let missing=labels.difference(&after.seen.labels).cloned().collect::<BTreeSet<_>>();
                if !missing.is_empty(){
                    if let Err(e)=owner.provider.gmail_apply_labels(&all.name,all.epoch,after.uid,&p.key,&missing,&BTreeSet::new()){
                        return Err(batch_failure(owner,attempt,e,true));
                    }
                }
            }
        }
    }
    finish_gmail_native(owner,attempt,&notes,changed)
}
fn gmail_destroy_batch(owner:&mut Owner,ids:&[String])->Result<(),crate::protocol::batch_email::WriteError>{
    use super::gmail_index;
    let work=ids.iter().map(|id|gmail_index::gmail_object(&owner.index,id)).collect::<Result<Vec<_>,_>>()
        .map_err(batch_error)?;
    let trash=gmail_index::gmail_folder(&owner.index,"trash").map_err(batch_error)?;
    let mark=owner.begin(Kind::Destroy).map_err(batch_error)?;
    let mut changed=false;
    for p in work{
        let (target,uid)=if p.box_info.role=="all"{
            let moved=match owner.provider.gmail_move_known(&p.box_info.name,p.box_info.epoch,p.uid,&p.key,
                &trash.name,&trash.name,trash.epoch){
                Ok(hit)=>hit,Err(e)=>return Err(batch_failure(owner,mark,e,changed)),
            };
            changed=true;
            (&trash,moved.uid)
        }else{(&p.box_info,p.uid)};
        if let Err(error)=owner.provider.gmail_expunge_known(&target.name,target.epoch,uid,&p.key){
            return Err(batch_failure(owner,mark,error,changed));
        }
        changed=true;
    }
    finish_gmail_native(owner,mark,&gmail_index::WriteMetadata::default(),changed)
}
impl crate::protocol::batch_index::AccountMutator for NativePorts{
    fn ready(&mut self)->Result<(),crate::protocol::batch_email::WriteError>{
        use crate::protocol::batch_email::WriteError as W;
        let owner=self.owner().map_err(batch_error)?;
        owner.unblocked().map_err(batch_error)?;
        let ready:bool=owner.index.query_row("SELECT ready FROM index_meta WHERE id=1",[],|r|r.get(0))
            .map_err(|_|W::Storage)?;
        if !ready{return Err(W::Offline{state:"connecting",code:503});}
        Ok(())
    }
    fn supports_labels(&self)->bool{self.owner().is_ok_and(|owner|owner.provider.is_gmail())}
    fn labels_acknowledged(&mut self,ids:&[String],delta:&crate::protocol::batch_email::Delta)
        ->Result<(),crate::protocol::batch_email::WriteError>{
        let mut owner=self.owner().map_err(batch_error)?;
        if !owner.provider.is_gmail(){return Err(crate::protocol::batch_email::WriteError::Refused);}
        gmail_mailbox_batch(&mut owner,ids,delta)
    }
    fn move_acknowledged(&mut self,ids:&[String],target:&str)->Result<(),crate::protocol::batch_email::WriteError>{
        use crate::protocol::batch_email::WriteError as W;
        use super::native_mutate_index as old;
        let mut owner=self.owner().map_err(batch_error)?;
        if owner.provider.is_gmail(){return Err(W::Refused);}
        let placements=targets(&owner,ids)?;
        let dest=old::mailbox(&owner.index,target).map_err(|_|W::Storage)?.filter(|p|p.epoch!=0).ok_or(W::Missing)?;
        let attempt=owner.begin(Kind::Move).map_err(batch_error)?;
        let mut changed=false;
        for p in placements.iter().filter(|p|p.mailbox!=target){
            let receipt=match owner.provider.move_uid(&p.name,p.epoch,p.uid,&dest.name){
                Ok(receipt)=>receipt,Err(e)=>return Err(batch_failure(&mut owner,attempt,e,changed)),
            };
            if receipt.dest_epoch!=dest.epoch||owner.provider.observe_one(&dest.name,dest.epoch,receipt.dest_uid).is_err(){
                return Err(batch_failure(&mut owner,attempt,ProviderError::Uncertain,true));
            }
            let states=match old::move_ack(&mut owner.index,p,target,&dest,receipt.dest_uid,clock()){
                Ok(s)=>s,Err(_)=>return Err(batch_failure(&mut owner,attempt,ProviderError::Uncertain,true)),
            };
            let _=owner.events.committed(&states);
            changed=true;
        }
        owner.finish(attempt).map_err(batch_error)
    }
    fn destroy_acknowledged(&mut self,ids:&[String])->Result<(),crate::protocol::batch_email::WriteError>{
        let mut owner=self.owner().map_err(batch_error)?;
        if owner.provider.is_gmail(){return gmail_destroy_batch(&mut owner,ids);}
        let placements=targets(&owner,ids)?;
        let attempt=owner.begin(Kind::Destroy).map_err(batch_error)?;
        let mut changed=false;
        for p in &placements{
            if let Err(e)=owner.provider.remove_uid(&p.name,p.epoch,p.uid){
                return Err(batch_failure(&mut owner,attempt,e,changed));
            }
            let states=match super::native_mutate_index::destroy_ack(&mut owner.index,p,clock()){
                Ok(s)=>s,Err(_)=>return Err(batch_failure(&mut owner,attempt,ProviderError::Uncertain,true)),
            };
            let _=owner.events.committed(&states);
            changed=true;
        }
        owner.finish(attempt).map_err(batch_error)
    }
    fn keywords_acknowledged(&mut self,ids:&[String],delta:&crate::protocol::batch_email::Delta)
        ->Result<(),crate::protocol::batch_email::WriteError>{
        use crate::protocol::batch_email::WriteError as W;
        use crate::mailindex::keyword_tx::{ObservationCommit,commit_acknowledged_keywords};
        use std::num::NonZeroU32;
        let mut owner=self.owner().map_err(batch_error)?;
        if owner.provider.is_gmail(){return gmail_flag_batch(&mut owner,ids,delta);}
        let placements=targets(&owner,ids)?;
        let add: BTreeSet<String>=delta.add.iter().cloned().collect();
        let rem: BTreeSet<String>=delta.remove.iter().cloned().collect();
        if add.is_empty()&&rem.is_empty(){return Ok(());}
        let attempt=owner.begin(Kind::Keywords).map_err(batch_error)?;
        let mut changed=false;
        for p in &placements{
            let epoch=NonZeroU32::new(p.epoch).ok_or(W::Storage)?;
            for (mode,flags) in [(StoreMode::Add,&add),(StoreMode::Remove,&rem)]{
                if flags.is_empty(){continue;}
                if let Err(e)=owner.provider.delta_keywords(&p.name,p.epoch,p.uid,mode,flags){
                    return Err(batch_failure(&mut owner,attempt,e,changed));
                }
                changed=true;
            }
            let observed=match owner.provider.observe_one(&p.name,p.epoch,p.uid){
                Ok(t) if add.is_subset(&t.flags)&&rem.is_disjoint(&t.flags)=>t,
                _=>return Err(batch_failure(&mut owner,attempt,ProviderError::Uncertain,changed)),
            };
            let words=observed.flags.iter().map(String::as_str).collect::<BTreeSet<_>>();
            match commit_acknowledged_keywords(&mut owner.index,&p.email,&p.mailbox,p.uid,epoch,&words,observed.modseq){
                Ok(ObservationCommit::Applied(Some(states)))=>{let _=owner.events.committed(&states);},
                Ok(ObservationCommit::Applied(None))=>(),
                _=>return Err(batch_failure(&mut owner,attempt,ProviderError::Uncertain,changed)),
            }
        }
        owner.finish(attempt).map_err(batch_error)
    }
}

fn mailbox_error(e:ProviderError)->crate::protocol::mailbox_set::MailboxFailure{
    use crate::protocol::mailbox_set::MailboxFailure as M;
    match e{
        ProviderError::Account=>M::Missing,
        ProviderError::Rejected|ProviderError::Unsupported=>M::Denied,
        ProviderError::Authentication|ProviderError::Key=>M::Unavailable{state:"authRequired",code:40110},
        ProviderError::Protocol=>M::Internal,
        _=>M::Unavailable{state:"unreachable",code:50210},
    }
}

fn read_gmail_roster(owner:&mut Owner)->Result<Vec<super::gmail_roster::Folder>,ProviderError>{
    let roster=super::gmail_roster::classify(&owner.provider.list_folders()?)?;
    if super::gmail_roster::classify(&owner.provider.list_folders()?)?!=roster||!owner.provider.ready(){
        return Err(ProviderError::Unsupported);
    }
    Ok(roster)
}
fn gmail_create_mailbox(owner:&mut Owner,parent:&str,leaf:&str)->Result<String,crate::protocol::mailbox_set::MailboxFailure>{
    use super::gmail_roster as model;
    let label=model::user_path(&owner.index,parent,leaf).map_err(mailbox_error)?;
    let before=read_gmail_roster(owner).map_err(mailbox_error)?;
    if before.iter().any(|f|f.name==label){return Err(mailbox_error(ProviderError::Rejected));}
    let intent=owner.begin(Kind::Append).map_err(mailbox_error)?;
    if let Err(e)=owner.provider.create_folder(&label){return Err(mailbox_error(owner.failed(intent,e,false)));}
    let result=(||->Result<_,ProviderError>{
        let actual=read_gmail_roster(owner)?;
        if !actual.iter().any(|f|!f.physical&&f.role.is_empty()&&f.label==label){return Err(ProviderError::Uncertain);}
        let result=model::merge(&mut owner.index,&actual,clock())?;
        let id=owner.index.query_row("SELECT id FROM mailboxes WHERE virtual=1 AND hidden=0 AND label=?",
            [label],|r|r.get::<_,String>(0)).map_err(|_|ProviderError::Protocol)?;
        Ok((id,result.changes))
    })();
    match result{
        Ok((id,state))=>{let _=owner.events.committed(&state);let _=owner.finish(intent);Ok(id)},
        Err(_)=>Err(mailbox_error(owner.failed(intent,ProviderError::Uncertain,true))),
    }
}
fn gmail_rename_mailbox(owner:&mut Owner,id:&str,parent:&str,leaf:&str)->Result<(),crate::protocol::mailbox_set::MailboxFailure>{
    use super::gmail_roster as model;
    let source=model::user_label(&owner.index,id).map_err(mailbox_error)?;
    let target=model::user_path(&owner.index,parent,leaf).map_err(mailbox_error)?;
    if source.label==target{return Ok(());}
    let planned=model::label_rename_plan(&owner.index,&source,&target).map_err(mailbox_error)?;
    let before=read_gmail_roster(owner).map_err(mailbox_error)?;
    if planned.iter().any(|p|before.iter().any(|r|r.label==p.after)||!before.iter().any(|r|r.label==p.before)){
        return Err(mailbox_error(ProviderError::Rejected));
    }
    let intent=owner.begin(Kind::Move).map_err(mailbox_error)?;
    if let Err(e)=owner.provider.rename_folder(&source.label,&target){return Err(mailbox_error(owner.failed(intent,e,false)));}
    let result=(||->Result<_,ProviderError>{
        let actual=read_gmail_roster(owner)?;
        if planned.iter().any(|p|actual.iter().any(|r|r.label==p.before)||!actual.iter().any(|r|r.label==p.after)){
            return Err(ProviderError::Uncertain);
        }
        model::renamed_labels(&mut owner.index,id,parent,&planned,clock())
    })();
    match result{
        Ok(state)=>{let _=owner.events.committed(&state);let _=owner.finish(intent);Ok(())},
        Err(_)=>Err(mailbox_error(owner.failed(intent,ProviderError::Uncertain,true))),
    }
}
fn gmail_delete_mailbox(owner:&mut Owner,id:&str)->Result<(),crate::protocol::mailbox_set::MailboxFailure>{
    use super::gmail_roster as model;
    let source=model::user_label(&owner.index,id).map_err(mailbox_error)?;
    let before=read_gmail_roster(owner).map_err(mailbox_error)?;
    let ancestor=source.label.clone()+"/";
    if before.iter().any(|r|r.label.starts_with(&ancestor))||!before.iter().any(|r|r.label==source.label){
        return Err(mailbox_error(ProviderError::Rejected));
    }
    let intent=owner.begin(Kind::Destroy).map_err(mailbox_error)?;
    if let Err(e)=owner.provider.delete_folder(&source.label){return Err(mailbox_error(owner.failed(intent,e,false)));}
    let result=(||->Result<_,ProviderError>{
        let actual=read_gmail_roster(owner)?;
        if actual.iter().any(|r|r.label==source.label){return Err(ProviderError::Uncertain);}
        model::merge(&mut owner.index,&actual,clock()).map(|report|report.changes)
    })();
    match result{
        Ok(state)=>{let _=owner.events.committed(&state);let _=owner.finish(intent);Ok(())},
        Err(_)=>Err(mailbox_error(owner.failed(intent,ProviderError::Uncertain,true))),
    }
}
impl crate::protocol::mailbox_index::MailboxProvider for NativePorts{
    fn ready(&mut self)->Result<(),crate::protocol::mailbox_set::MailboxFailure>{
        crate::protocol::batch_index::AccountMutator::ready(self).map_err(|e|match e{
            crate::protocol::batch_email::WriteError::Offline{state,code}=>
                crate::protocol::mailbox_set::MailboxFailure::Unavailable{state,code},
            _=>mailbox_error(ProviderError::Uncertain),
        })
    }
    fn create_confirmed(&mut self,parent:&str,name:&str)->Result<String,crate::protocol::mailbox_set::MailboxFailure>{
        use super::native_mailboxes as m;
        let mut owner=self.owner().map_err(mailbox_error)?;
        owner.unblocked().map_err(mailbox_error)?;
        if owner.provider.is_gmail(){return gmail_create_mailbox(&mut owner,parent,name);}
        let before=owner.provider.list_folders().map_err(mailbox_error)?;
        let delim=before.iter().find(|p|p.name.eq_ignore_ascii_case("INBOX")).or_else(||before.first())
            .and_then(|f|f.delimiter);
        let dest=m::location(&owner.index,parent,name,delim).map_err(mailbox_error)?;
        if before.iter().any(|f|f.name==dest.full){return Err(mailbox_error(ProviderError::Rejected));}
        let attempt=owner.begin(Kind::Append).map_err(mailbox_error)?;
        if let Err(e)=owner.provider.create_folder(&dest.full){return Err(mailbox_error(owner.failed(attempt,e,false)));}
        let result=(||->Result<_,ProviderError>{
            let current=owner.provider.list_folders()?.into_iter().find(|r|r.name==dest.full).ok_or(ProviderError::Uncertain)?;
            let (point,uids)=owner.provider.uid_inventory(&dest.full)?;
            if !uids.is_empty()||!owner.provider.ready(){return Err(ProviderError::Uncertain);}
            m::created(&mut owner.index,&dest,&current,point,clock())
        })();
        match result{
            Ok((id,states))=>{let _=owner.events.committed(&states);let _=owner.finish(attempt);Ok(id)},
            Err(_)=>Err(mailbox_error(owner.failed(attempt,ProviderError::Uncertain,true))),
        }
    }
    fn rename_confirmed(&mut self,id:&str,parent:&str,name:&str)->Result<(),crate::protocol::mailbox_set::MailboxFailure>{
        use super::native_mailboxes as m;
        let mut owner=self.owner().map_err(mailbox_error)?;
        owner.unblocked().map_err(mailbox_error)?;
        if owner.provider.is_gmail(){return gmail_rename_mailbox(&mut owner,id,parent,name);}
        let source=m::get(&owner.index,id).map_err(mailbox_error)?;
        let before=owner.provider.list_folders().map_err(mailbox_error)?;
        let delim=before.iter().find(|p|p.name.eq_ignore_ascii_case("INBOX")).or_else(||before.first())
            .and_then(|f|f.delimiter);
        let dest=m::location(&owner.index,parent,name,delim).map_err(mailbox_error)?;
        if dest.full==source.name{return Ok(());}
        let plan=m::rename_plan(&owner.index,&source,&dest).map_err(mailbox_error)?;
        let prefix=format!("{}{}",source.name,source.delim);
        if before.iter().any(|r|{
            plan.iter().any(|(_,path)|*path==r.name)||
                (r.name==source.name||!source.delim.is_empty()&&r.name.starts_with(&prefix))
                    &&!plan.iter().any(|(old,_)|old.name==r.name)
        })||plan.iter().any(|(old,_)|!before.iter().any(|r|r.name==old.name)){
            return Err(mailbox_error(ProviderError::Unsupported));
        }
        let attempt=owner.begin(Kind::Move).map_err(mailbox_error)?;
        if let Err(e)=owner.provider.rename_folder(&source.name,&dest.full){
            return Err(mailbox_error(owner.failed(attempt,e,false)));
        }
        let result=(||->Result<_,ProviderError>{
            let after=owner.provider.list_folders()?;
            for (old,path) in &plan{
                if after.iter().any(|r|r.name==old.name)||
                    !after.iter().any(|r|r.name==*path&&r.no_select==old.no_select){return Err(ProviderError::Uncertain);}
                if !old.no_select{owner.provider.check_folder(path,old.epoch)?;}
            }
            if !owner.provider.ready(){return Err(ProviderError::Uncertain);}
            m::renamed(&mut owner.index,&source,&dest,&plan,clock())
        })();
        match result{
            Ok(states)=>{let _=owner.events.committed(&states);let _=owner.finish(attempt);Ok(())},
            Err(_)=>Err(mailbox_error(owner.failed(attempt,ProviderError::Uncertain,true))),
        }
    }
    fn delete_confirmed(&mut self,id:&str)->Result<(),crate::protocol::mailbox_set::MailboxFailure>{
        crate::protocol::mailbox_index::MailboxProvider::delete_with_policy(self,id,false)
    }
    fn delete_with_policy(&mut self,id:&str,remove_messages:bool)->Result<(),crate::protocol::mailbox_set::MailboxFailure>{
        use super::native_mailboxes as m;
        let mut owner=self.owner().map_err(mailbox_error)?;
        owner.unblocked().map_err(mailbox_error)?;
        if owner.provider.is_gmail(){return gmail_delete_mailbox(&mut owner,id);}
        let row=m::get(&owner.index,id).map_err(mailbox_error)?;
        let links=m::deletable(&owner.index,&row).map_err(mailbox_error)?;
        if !remove_messages&&!links.is_empty(){return Err(mailbox_error(ProviderError::Rejected));}
        let before=owner.provider.list_folders().map_err(mailbox_error)?;
        let prefix=format!("{}{}",row.name,row.delim);
        if !row.delim.is_empty()&&before.iter().any(|r|r.name.starts_with(&prefix))||
            !before.iter().any(|r|r.name==row.name&&r.no_select==row.no_select){
            return Err(mailbox_error(ProviderError::Rejected));
        }
        if !row.no_select{
            let (point,uids)=owner.provider.uid_inventory(&row.name).map_err(mailbox_error)?;
            if point.uid_validity!=row.epoch||uids.iter().copied().ne(links.keys().copied()){
                return Err(mailbox_error(ProviderError::Rejected));
            }
        }else if !links.is_empty(){return Err(mailbox_error(ProviderError::Protocol));}
        let attempt=owner.begin(Kind::Destroy).map_err(mailbox_error)?;
        if let Err(e)=owner.provider.delete_folder(&row.name){return Err(mailbox_error(owner.failed(attempt,e,false)));}
        let result=(||->Result<_,ProviderError>{
            let after=owner.provider.list_folders()?;
            if after.iter().any(|r|r.name==row.name)||!owner.provider.ready(){return Err(ProviderError::Uncertain);}
            // An entirely empty list is not proof of a deletion; another
            // preexisting sentinel folder must still be visible.
            if !before.iter().filter(|r|r.name!=row.name).any(|old|after.iter().any(|r|r.name==old.name)){
                return Err(ProviderError::Uncertain);
            }
            m::deleted(&mut owner.index,&row,&links,clock())
        })();
        match result{
            Ok(states)=>{let _=owner.events.committed(&states);let _=owner.finish(attempt);Ok(())},
            Err(_)=>Err(mailbox_error(owner.failed(attempt,ProviderError::Uncertain,true))),
        }
    }
}

impl crate::protocol::cached_mail::CacheFallback for NativePorts{
    fn fetch_section(&self,email:&str,section:&str,limit:usize)->Result<Vec<u8>,crate::uploads::UploadError>{
        use crate::uploads::UploadError as U;
        let mut owner=self.owner().map_err(|_|U::Storage)?;
        let (_,folder,uid)=located(&owner.index,email).map_err(|e|match e{
            ProviderError::Account=>U::NotFound,_=>U::Storage,
        })?;
        owner.provider.fetch_section_bounded(&folder.name,folder.epoch,uid,section,limit).map_err(|e|match e{
            ProviderError::Rejected=>U::NotFound,_=>U::Storage,
        })
    }
}
