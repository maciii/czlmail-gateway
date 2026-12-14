//! Concrete TLS IMAP and SMTP account provider. Construction is bound to an
//! existing active Rust lease, matching Go catalogue owner, and an explicit
//! launch permit. The candidate CLI does not start any providers.
mod provider_policy;
mod legacy_proxy;
pub(crate) fn valid_configured_mail_host(host:&str)->bool{provider_policy::hostname(host)}
pub(crate) fn allowed_configured_mail_ip(host:&str)->bool{
    host.parse::<std::net::IpAddr>().map_or(true,|ip|provider_policy::safe_addr(ip,false))
}
pub(crate) fn valid_saved_proxy_url(url:&str)->bool{legacy_proxy::valid_url(url)}
pub(crate) mod oauth_https;
pub(crate) mod oauth_access;
mod provider_journal;
pub(crate) use provider_journal::Journal;
mod tls_provider;
mod imap_wire;
mod mime_shape;
mod gmail_index;
mod gmail_identities;
mod gmail_roster;
mod smtp_wire;
mod native_append;
mod native_mutate_index;
mod native_reconcile;
mod native_mailboxes;
pub(crate) mod native_worker;
pub(crate) fn new_alias_id()->Option<String>{native_append::id('i',13,20).ok()}
mod initial_index;
mod provider_adapters;
pub use provider_adapters::{InitialResult,NativePorts,NativeSyncError};
pub use native_reconcile::ReconcileReport;

pub use provider_policy::ProviderError;
pub use imap_wire::{AppendAck,MoveAck,SelectPoint};
use provider_policy::{ImapProfile,ProviderPermit};
use crate::{go_keyring::LegacyKeyring,mailindex::folder_sync::{Observation,ObservedFlag,SyncPoint},protocol::RunnerLease};
use rusqlite::Connection;
use std::collections::BTreeSet;

pub struct NativeAccount{
    profile:ImapProfile,
    lease:RunnerLease,
    imap:Option<imap_wire::ImapSession>,
    write_uncertain:Option<Fence>,
    worker_stop:Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    oauth:Option<oauth_access::Access>,
    gmail:bool,
    gateway_files_sent:bool,
}
#[derive(Clone,Copy,PartialEq,Eq)]
enum Fence{Keywords,General}
impl NativeAccount{
    pub(crate) fn own(
        catalogue:Connection,ring:std::sync::Arc<LegacyKeyring>,user:&str,account:&str,lease:&RunnerLease,explicit:bool,
    )->Result<Self,ProviderError>{
        let permit=ProviderPermit::own(&catalogue,explicit,user,account)?;
        let gateway_files_sent:bool=catalogue.query_row("SELECT coalesce(sent_copy,'')='gateway' FROM upstreams WHERE public_id=?",
            [account],|r|r.get(0)).map_err(|_|ProviderError::Account)?;
        let (profile,oauth,gmail)=match provider_policy::owned_kind(&catalogue,&permit)?.as_str(){
            "imap"=>(provider_policy::imap_profile(&catalogue,&ring,&permit)?,None,false),
            "microsoft"=>{
                let profile=provider_policy::microsoft_profile(&catalogue,&ring,&permit)?;
                let proxy=profile.imap.proxy.clone();
            (profile,Some(oauth_access::Access::owned(catalogue,ring,user,account,oauth_access::Provider::Microsoft,proxy)?),false)
            }
            "gmail"=>{
                let profile=provider_policy::gmail_profile(&catalogue,&ring,&permit)?;
                let proxy=profile.imap.proxy.clone();
            (profile,Some(oauth_access::Access::owned(catalogue,ring,user,account,oauth_access::Provider::Google,proxy)?),true)
            }
            _=>return Err(ProviderError::Unsupported),
        };
        Ok(Self{profile,lease:lease.clone(),imap:None,write_uncertain:None,worker_stop:None,oauth,gmail,gateway_files_sent})
    }
    pub fn ready(&self)->bool{
        self.lease.live()&&!self.worker_stop.as_ref().is_some_and(|s|s.load(std::sync::atomic::Ordering::Acquire))
    }
    pub fn writes_blocked(&self)->bool{self.write_uncertain.is_some()||!self.ready()}
    pub(super) fn attach_stop(&mut self,stop:std::sync::Arc<std::sync::atomic::AtomicBool>)->Result<(),ProviderError>{
        if self.worker_stop.is_some()||!self.lease.live(){return Err(ProviderError::Account);}
        self.worker_stop=Some(stop);
        Ok(())
    }
    pub(super) fn has_smtp(&self)->bool{self.profile.smtp.is_some()}
    fn read_session(&mut self)->Result<&mut imap_wire::ImapSession,ProviderError>{
        if !self.ready(){return Err(ProviderError::Account);}
        if self.imap.is_none(){
            let endpoint=&self.profile.imap;
            let result=match self.oauth.as_ref(){
                None=>imap_wire::ImapSession::connect(endpoint,None),
                Some(oauth)=>{
                    let token=oauth.token(std::time::SystemTime::now().into(),false,false)?;
                    let first=imap_wire::ImapSession::connect(endpoint,Some(token.as_str()));
                    if matches!(&first,Err(ProviderError::Authentication)){
                        let refreshed=oauth.token(std::time::SystemTime::now().into(),true,false)?;
                        imap_wire::ImapSession::connect(endpoint,Some(refreshed.as_str()))
                    }else{first}
                }
            }?;
            if !self.ready(){return Err(ProviderError::Account);}
            self.imap=Some(result);
        }
        self.imap.as_mut().ok_or(ProviderError::Transport)
    }

    pub(super) fn create_folder(&mut self,name:&str)->Result<(),ProviderError>{
        if self.writes_blocked(){return Err(ProviderError::Uncertain);}
        let result=self.read_session()?.create_folder(name);
        self.remember(result)
    }
    pub(super) fn rename_folder(&mut self,from:&str,to:&str)->Result<(),ProviderError>{
        if self.writes_blocked(){return Err(ProviderError::Uncertain);}
        let result=self.read_session()?.rename_folder(from,to);
        self.remember(result)
    }
    pub(super) fn delete_folder(&mut self,name:&str)->Result<(),ProviderError>{
        if self.writes_blocked(){return Err(ProviderError::Uncertain);}
        self.close();
        let result=self.read_session()?.delete_folder(name);
        self.remember(result)
    }

    pub(crate) fn list_folders(&mut self)->Result<Vec<imap_wire::RemoteFolder>,ProviderError>{
        self.read_session()?.list_folders()
    }
    pub(super) fn subscribed_folders(&mut self)->Result<BTreeSet<String>,ProviderError>{
        self.read_session()?.subscribed_folders()
    }
    pub(super) fn stable_folder_keys(
        &mut self,mailbox:&str,epoch:u32,uids:&BTreeSet<u32>,
    )->Result<std::collections::BTreeMap<u32,String>,ProviderError>{
        if uids.len()>500{return Err(ProviderError::Unsupported);}
        let session=self.read_session()?;
        let selected=session.examine(mailbox)?;
        if selected.uid_validity!=epoch||selected.exists as usize!=uids.len(){return Err(ProviderError::Unsupported);}
        let mut keys=std::collections::BTreeMap::new();
        for uid in uids{
            let key=session.stable_uid_key(*uid)?;
            keys.insert(*uid,key);
        }
        Ok(keys)
    }
    pub(crate) fn uid_inventory(&mut self,folder:&str)->Result<(SelectPoint,BTreeSet<u32>),ProviderError>{
        let session=self.read_session()?;
        let selected=session.examine(folder)?;
        Ok((selected,session.uids()?))
    }
    pub(crate) fn initial_observation(&mut self,folder:&str)->Result<(
        SelectPoint,BTreeSet<u32>,std::collections::BTreeMap<u32,imap_wire::Observed>),ProviderError>{
        let session=self.read_session()?;
        let point=session.examine(folder)?;
        let visible=session.uids()?;
        let mut flags=std::collections::BTreeMap::new();
        for seen in session.observe_flags()?{
            if flags.insert(seen.uid,seen).is_some(){return Err(ProviderError::Protocol);}
        }
        if visible.iter().copied().ne(flags.keys().copied()){return Err(ProviderError::Protocol);}
        Ok((point,visible,flags))
    }
    pub(crate) fn fetch_initial(&mut self,folder:&str,epoch:u32,uid:u32)->Result<imap_wire::RemoteMessage,ProviderError>{
        let session=self.read_session()?;
        if session.examine(folder)?.uid_validity!=epoch{return Err(ProviderError::Protocol);}
        session.fetch_record(uid)
    }

    pub fn close(&mut self){self.imap=None;}
    /// A bounded, read-only physical folder observation for the Go index
    /// owner. The consumer commits only through its earlier read baseline.
    pub fn observe(&mut self,folder:&str)->Result<Observation,ProviderError>{
        let session=self.read_session()?;
        let point=session.examine(folder)?;
        let present=session.uids()?;
        let flags=session.observe_flags()?.into_iter().map(|f|
            ObservedFlag{uid:f.uid,modseq:f.modseq,words:Some(f.flags)}).collect();
        Ok(Observation::Full{point:SyncPoint{uid_validity:point.uid_validity,next_uid:point.uid_next,
            highest_modseq:point.highest_modseq,messages:point.exists},present,flags})
    }
    /// Read bytes only after a matching immutable mailbox UID epoch was
    /// re-observed. A stale Go binding never reads a new message at that UID.
    pub(super) fn fetch_section_bounded(&mut self,mailbox:&str,epoch:u32,uid:u32,section:&str,limit:usize)
        ->Result<Vec<u8>,ProviderError>{
        let session=self.read_session()?;
        let point=session.examine(mailbox)?;
        if point.uid_validity!=epoch{return Err(ProviderError::Protocol);}
        let result=session.fetch_section(uid,section,limit);
        if matches!(&result,Err(ProviderError::Protocol|ProviderError::Transport)){self.close();}
        if !self.ready(){return Err(ProviderError::Account);}
        result
    }
    pub fn fetch_known(&mut self,mailbox:&str,epoch:u32,uid:u32)->Result<Vec<u8>,ProviderError>{
        let session=self.read_session()?;
        let current=session.examine(mailbox)?;
        if current.uid_validity!=epoch{return Err(ProviderError::Protocol);}
        session.fetch_raw(uid)
    }
    pub(crate) fn append(&mut self,mailbox:&str,bytes:&[u8],keywords:&BTreeSet<String>,received:&str)
        ->Result<AppendAck,ProviderError>{
        if self.writes_blocked(){return Err(ProviderError::Uncertain);}
        let result=self.read_session()?.append(mailbox,bytes,keywords,received);
        self.remember(result)
    }
    pub(crate) fn check_folder(&mut self,name:&str,epoch:u32)->Result<(),ProviderError>{
        let p=self.read_session()?.examine(name)?;
        if epoch==0||p.uid_validity!=epoch{return Err(ProviderError::Protocol);}
        Ok(())
    }
    pub(crate) fn observe_one(&mut self,folder:&str,epoch:u32,uid:u32)->Result<imap_wire::Observed,ProviderError>{
        let session=self.read_session()?;
        if session.examine(folder)?.uid_validity!=epoch{return Err(ProviderError::Protocol);}
        session.observe_uid(uid)
    }
    pub(crate) fn delta_keywords(&mut self,mailbox:&str,epoch:u32,uid:u32,mode:crate::protocol::keyword_writer::StoreMode,
        words:&BTreeSet<String>,
    )->Result<(),ProviderError>{
        if self.writes_blocked(){return Err(ProviderError::Uncertain);}
        let session=self.read_session()?;
        if session.select(mailbox,false)?.uid_validity!=epoch{return Err(ProviderError::Protocol);}
        let adding=mode==crate::protocol::keyword_writer::StoreMode::Add;
        let result=session.delta_keywords(epoch,uid,adding,words);
        let integrity=if matches!(&result,Err(ProviderError::Uncertain)){Some(Fence::Keywords)}else{None};
        if let Some(fence)=integrity{self.write_uncertain=Some(fence);self.imap=None;}
        result
    }

    pub(crate) fn replace_keywords(&mut self,mailbox:&str,epoch:u32,uid:u32,flags:&BTreeSet<String>)
        ->Result<(),ProviderError>{
        if self.writes_blocked(){return Err(ProviderError::Uncertain);}
        let session=self.read_session()?;
        if session.select(mailbox,false)?.uid_validity!=epoch{return Err(ProviderError::Protocol);}
        let result=session.replace_keywords(epoch,uid,flags);
        self.remember(result)
    }
    pub(crate) fn move_uid(&mut self,mailbox:&str,epoch:u32,uid:u32,to:&str)->Result<MoveAck,ProviderError>{
        if self.writes_blocked(){return Err(ProviderError::Uncertain);}
        let session=self.read_session()?;
        if session.select(mailbox,false)?.uid_validity!=epoch{return Err(ProviderError::Protocol);}
        let result=session.move_uid(epoch,uid,to);
        self.remember(result)
    }
    pub(crate) fn remove_uid(&mut self,mailbox:&str,epoch:u32,uid:u32)->Result<(),ProviderError>{
        if self.writes_blocked(){return Err(ProviderError::Uncertain);}
        let session=self.read_session()?;
        if session.select(mailbox,false)?.uid_validity!=epoch{return Err(ProviderError::Protocol);}
        let result=session.remove_uid(epoch,uid);
        self.remember(result)
    }


    pub(super) fn sent_probe(&mut self,folder:&str)->Result<SelectPoint,ProviderError>{
        if self.is_gmail(){return Err(ProviderError::Unsupported);}
        self.read_session()?.examine(folder)
    }
    pub(super) fn find_server_sent(&mut self,folder:&str,epoch:u32,mid:&str,minimum:u32,exclude:Option<u32>)
        ->Result<Option<(u32,imap_wire::Observed,imap_wire::RemoteMessage)>,ProviderError>{
        if self.is_gmail(){return Err(ProviderError::Unsupported);}
        let s=self.read_session()?;
        if s.examine(folder)?.uid_validity!=epoch{return Err(ProviderError::Protocol);}
        let Some(uid)=s.unique_header_uid(mid,minimum,exclude)?else{return Ok(None);};
        let flags=s.observe_uid(uid)?;
        let raw=s.fetch_record(uid)?;
        Ok(Some((uid,flags,raw)))
    }

    pub(super) fn gateway_files_sent(&self)->bool{self.gateway_files_sent}
    pub(super) fn is_gmail(&self)->bool{self.gmail}
    pub(super) fn gmail_label_one(&mut self,folder:&str,epoch:u32,uid:u32)->Result<gmail_index::Seen,ProviderError>{
        let s=self.read_session()?;
        if s.examine(folder)?.uid_validity!=epoch{return Err(ProviderError::Protocol);}
        s.gmail_label_one(uid)
    }
    pub(super) fn gmail_examine_upload(&mut self,folder:&str)->Result<SelectPoint,ProviderError>{
        if !self.is_gmail(){return Err(ProviderError::Unsupported);}
        self.read_session()?.examine(folder)
    }
    pub(super) fn gmail_resolve_upload(&mut self,folder:&str,before:SelectPoint,ack:AppendAck,mid:&str,
        home:&gmail_index::GmailFolder,
    )->Result<(u32,gmail_index::Seen,imap_wire::RemoteMessage),ProviderError>{
        let session=self.read_session()?;
        if session.examine(folder)?.uid_validity!=before.uid_validity{return Err(ProviderError::Uncertain);}
        let uid=match ack{
            AppendAck::IndexedUid{uid_validity,uid} if uid_validity==before.uid_validity&&uid>=before.uid_next=>uid,
            AppendAck::IndexedUid{..}=>return Err(ProviderError::Uncertain),
            AppendAck::NoUid=>session.gmail_find_appended(mid,before.uid_next)?,
        };
        let locator=session.gmail_label_one(uid)?;
        if session.examine(&home.name)?.uid_validity!=home.epoch{return Err(ProviderError::Uncertain);}
        let actual=if home.name==folder{uid}
            else{session.gmail_search_key(&locator.key)?.ok_or(ProviderError::Uncertain)?};
        let observed=session.gmail_label_one(actual)?;
        let message=session.fetch_record(actual)?;
        if observed.key!=locator.key||message.upstream_id!=observed.key{return Err(ProviderError::Uncertain);}
        Ok((actual,observed,message))
    }
    pub(super) fn gmail_move_known(&mut self,source:&str,epoch:u32,uid:u32,stable:&str,destination:&str,
        readback:&str,readback_epoch:u32)->Result<gmail_index::Located,ProviderError>{
        if !self.is_gmail()||self.writes_blocked(){return Err(ProviderError::Uncertain);}
        let s=self.read_session()?;
        if s.select(source,false)?.uid_validity!=epoch{return Err(ProviderError::Unsupported);}
        let moved=s.gmail_move_known(epoch,uid,stable,destination);
        self.remember(moved)?;
        let next=(||{
            let session=self.read_session()?;
            if session.examine(readback)?.uid_validity!=readback_epoch{return Err(ProviderError::Uncertain);}
            let new_uid=session.gmail_search_key(stable)?.ok_or(ProviderError::Uncertain)?;
            let seen=session.gmail_label_one(new_uid)?;
            if seen.key!=stable{return Err(ProviderError::Uncertain);}
            Ok(gmail_index::Located{uid:new_uid,seen})
        })().map_err(|_|ProviderError::Uncertain);
        self.remember(next)
    }
    pub(super) fn gmail_expunge_known(&mut self,folder:&str,epoch:u32,uid:u32,stable:&str)->Result<(),ProviderError>{
        if self.writes_blocked()||!self.is_gmail(){return Err(ProviderError::Uncertain);}
        let s=self.read_session()?;
        if s.select(folder,false)?.uid_validity!=epoch||s.gmail_label_one(uid)?.key!=stable{
            return Err(ProviderError::Rejected);
        }
        let result=s.remove_uid(epoch,uid);
        self.remember(result)
    }
    pub(super) fn gmail_apply_labels(&mut self,folder:&str,epoch:u32,uid:u32,stable:&str,
        add:&BTreeSet<String>,remove:&BTreeSet<String>)->Result<gmail_index::Seen,ProviderError>{
        if !self.is_gmail()||self.writes_blocked(){return Err(ProviderError::Uncertain);}
        let s=self.read_session()?;
        if s.select(folder,false)?.uid_validity!=epoch{return Err(ProviderError::Protocol);}
        let result=s.gmail_apply_labels(epoch,uid,stable,add,remove);
        self.remember(result)
    }
    pub(super) fn gmail_observation(&mut self,mailbox:&str)->Result<gmail_index::Snapshot,ProviderError>{
        if !self.is_gmail(){return Err(ProviderError::Unsupported);}
        let session=self.read_session()?;
        let point=session.examine(mailbox)?;
        let uids=session.uids()?;
        let labels=if uids.is_empty(){std::collections::BTreeMap::new()}else{session.gmail_labels()?};
        if uids.len()!=point.exists as usize||uids.iter().copied().ne(labels.keys().copied()){
            return Err(ProviderError::Unsupported);
        }
        Ok(gmail_index::Snapshot{point,labels})
    }

    pub(super) fn gmail_send_as(&mut self)->Result<Vec<oauth_https::SendAs>,ProviderError>{
        if !self.gmail||!self.ready(){return Err(ProviderError::Account);}
        let access=self.oauth.as_ref().ok_or(ProviderError::Authentication)?;
        let token=access.token(std::time::SystemTime::now().into(),false,false)?;
        if !self.ready(){return Err(ProviderError::Account);}
        let first=oauth_https::gmail_send_as(token.as_str(),self.profile.imap.proxy.clone());
        if matches!(&first,Err(ProviderError::Authentication)){
            let refreshed=access.token(std::time::SystemTime::now().into(),true,false)?;
            if !self.ready(){return Err(ProviderError::Account);}
            return oauth_https::gmail_send_as(refreshed.as_str(),self.profile.imap.proxy.clone());
        }
        first
    }

    pub(super) fn gmail_sent_lookup(&mut self,home:&gmail_index::GmailFolder,stable:&str)
        ->Result<Option<(u32,gmail_index::Seen,imap_wire::RemoteMessage)>,ProviderError>{
        let s=self.read_session()?;
        if s.examine(&home.name)?.uid_validity!=home.epoch{return Err(ProviderError::Protocol);}
        let Some(uid)=s.gmail_search_key(stable)?else{return Ok(None);};
        let seen=s.gmail_label_one(uid)?;
        let raw=s.fetch_record(uid)?;
        if seen.key!=stable||raw.upstream_id!=stable||!seen.labels.contains("\\Sent")||seen.words.contains("$draft"){
            return Err(ProviderError::Unsupported);
        }
        Ok(Some((uid,seen,raw)))
    }
    pub(super) fn send_gmail(&mut self,raw:&[u8],thread:Option<&str>)->Result<oauth_https::GmailReceipt,ProviderError>{
        if !self.gmail||self.writes_blocked(){return Err(ProviderError::Uncertain);}
        let access=self.oauth.as_ref().ok_or(ProviderError::Authentication)?;
        let token=access.token(std::time::SystemTime::now().into(),false,false)?;
        if !self.ready(){return Err(ProviderError::Account);}
        let first=oauth_https::gmail_send(token.as_str(),raw,thread,self.profile.imap.proxy.clone());
        let result=if matches!(&first,Err(ProviderError::Authentication)){
            let refreshed=access.token(std::time::SystemTime::now().into(),true,false)?;
            if !self.ready(){return Err(ProviderError::Account);}
            oauth_https::gmail_send(refreshed.as_str(),raw,thread,self.profile.imap.proxy.clone())
        }else{first};
        self.remember(result)
    }
    pub(crate) fn send(&mut self,from:&str,to:&[String],body:&[u8])->Result<(),ProviderError>{
        if self.writes_blocked(){return Err(ProviderError::Uncertain);}
        let endpoint=self.profile.smtp.as_ref().ok_or(ProviderError::Unsupported)?;
        let token=match self.oauth.as_ref(){
            Some(access)=>Some(access.token(std::time::SystemTime::now().into(),false,true)?),None=>None,
        };
        if !self.ready(){return Err(ProviderError::Account);}
        let result=smtp_wire::deliver(endpoint,from,to,body,token.as_ref().map(|s|s.as_str()));
        self.remember(result)
    }
    pub(crate) fn require_reconcile(&mut self){self.write_uncertain=Some(Fence::General);}
    pub(crate) fn require_keyword_reconciliation(&mut self){if self.write_uncertain.is_none(){self.write_uncertain=Some(Fence::Keywords);}}
    pub(crate) fn keywords_reconciled(&mut self){if self.write_uncertain==Some(Fence::Keywords){self.write_uncertain=None;}}
    fn remember<T>(&mut self,result:Result<T,ProviderError>)->Result<T,ProviderError>{
        if matches!(&result,Err(ProviderError::Uncertain)){
            self.write_uncertain=Some(Fence::General);
            self.imap=None;
        }
        result
    }
}

pub struct NativeEmailRoutes{
    pub ports:NativePorts,
    pub mail:crate::protocol::DetachedMailWriteMount<NativePorts,crate::protocol::batch_index::SqliteEmailChanges<NativePorts>>,
    pub import:crate::protocol::DetachedImportMount<NativePorts>,
    pub mailbox:crate::protocol::DetachedMailboxMount<crate::protocol::mailbox_index::SqliteMailboxPort<NativePorts>>,
}
impl NativeEmailRoutes{
    pub fn install<'a>(&'a self,routes:&mut crate::protocol::DetachedRoutes<'a>)
        ->Result<(),crate::protocol::RouteError>{
        routes.email_write_family(&self.mail,&self.import,&self.mailbox)
    }
}
