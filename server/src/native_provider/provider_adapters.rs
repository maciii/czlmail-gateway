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
use std::{cell::{RefCell,RefMut},collections::{BTreeMap,BTreeSet},num::NonZeroU64,rc::Rc};

struct Owner{account:String,index:Connection,provider:NativeAccount,events:ScopedEventEmitter}
#[derive(Clone)]
pub struct NativePorts(Rc<RefCell<Owner>>);
impl NativePorts{
    pub(crate) fn new(account:String,index:Connection,provider:NativeAccount,events:ScopedEventEmitter)->Self{
        Self(Rc::new(RefCell::new(Owner{account,index,provider,events})))
    }
    fn owner(&self)->Result<RefMut<'_,Owner>,ProviderError>{
        self.0.try_borrow_mut().map_err(|_|ProviderError::Account)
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

    pub fn blocked(&self)->bool{self.owner().map_or(true,|a|a.provider.writes_blocked())}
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
        if owner.provider.writes_blocked(){return Err(ProviderError::Uncertain);}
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

impl AccountAppender for NativePorts{
    fn ready(&mut self)->Result<(),ImportError>{
        let owner=self.owner().map_err(import_error)?;
        if owner.provider.writes_blocked(){Err(ImportError::Uncertain)}else{Ok(())}
    }
    fn multiple_mailboxes(&self)->bool{false}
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
        let folder=folder(&owner.index,mailbox).map_err(import_error)?;
        // Validate what can be decoded before sending an APPEND command. On
        // acceptance fetch the real server bytes back under its UID epoch,
        // rather than pretending the request bytes are the committed record.
        append::facts(raw).map_err(|_|ImportError::Rejected)?;
        let date=received.format("%d-%b-%Y %H:%M:%S %z").to_string();
        let ack=owner.provider.append(&folder.name,raw,words,&date).map_err(import_error)?;
        let AppendAck::IndexedUid{uid_validity,uid}=ack else{
            owner.provider.require_reconcile();
            return Ok(Appended::MissingIndex);
        };
        if uid_validity!=folder.epoch{
            owner.provider.require_reconcile();
            return Ok(Appended::MissingIndex);
        }
        let saved=match owner.provider.fetch_known(&folder.name,uid_validity,uid){
            Ok(bytes)=>bytes,
            Err(_)=>{owner.provider.require_reconcile();return Ok(Appended::MissingIndex);}
        };
        let committed=append::store(&mut owner.index,mailbox,uid_validity,uid,words,&saved,received,clock());
        match committed{
            Ok(committed)=>{
                let _=owner.events.committed(&committed.states);
                Ok(Appended::Indexed(committed.id))
            }
            Err(_)=>{
                owner.provider.require_reconcile();
                Ok(Appended::MissingIndex)
            }
        }
    }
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
    fn uses_header_recipients(&self)->bool{false}
    fn allocate_submission_id(&mut self)->Result<String,DeliveryFailure>{
        append::id('s',13,20).map_err(|_|DeliveryFailure::Internal)
    }
    fn deliver(&mut self,draft:&Draft,envelope:&Envelope)->Result<Acceptance,DeliveryFailure>{
        let mut owner=self.owner().map_err(delivery_error)?;
        owner.provider.send(&envelope.from,&envelope.recipients,&draft.bytes).map_err(delivery_error)?;
        Ok(Acceptance{sent_email:None,sent_thread:None,delivered_message_id:Some(draft.message_id.clone())})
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
        if owner.provider.writes_blocked(){Err(KeywordWorkerError::Unavailable)}else{Ok(())}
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
        if let Ok(mut owner)=self.owner(){owner.provider.keywords_reconciled();}
    }
    fn on_index_commit(&mut self,states:&BTreeMap<&'static str,String>){
        if let Ok(owner)=self.owner(){let _=owner.events.committed(states);}
    }
}
