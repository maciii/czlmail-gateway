//! Legacy Email/import from a previously uploaded, account-owned blob.
//! The trusted caller binds all inputs to one detached account. No raw live
//! message fetch, provider/client construction, MIME rendering or networking.
use super::keyword_update::valid_keyword;
use chrono::{DateTime,Utc};
use crate::uploads::{MAX_UPLOAD,OwnedUploads,UploadError};
use rusqlite::{Connection,OptionalExtension,params};
use serde_json::{Map,Value,json};
use std::{collections::{BTreeMap,BTreeSet},sync::Mutex};

pub enum ImportError {
    NotFound,
    Rejected,
    Unavailable,
    Uncertain,
    Storage,
}

pub enum Appended {
    /// Acknowledged, locally committed and indexed by the provider.
    Indexed(String),
    /// The provider has stored the message but cannot reconstruct its id.
    MissingIndex,
}

pub trait AccountAppender {
    fn ready(&mut self)->Result<(),ImportError>;
    fn multiple_mailboxes(&self)->bool;
    fn now(&self)->DateTime<Utc>;
    /// Trusted source of distinct fixture MIME nonces; never a request parameter.
    fn draft_nonce(&mut self)->Option<[u8;16]>{None}
    fn append(
        &mut self, mailbox:&str, raw:&[u8], keywords:&BTreeSet<String>, received:DateTime<Utc>,
    )->Result<Appended,ImportError>;
    fn add_mailboxes_after_append(&mut self, _email:&str, _mailboxes:&[String])->Result<(),ImportError>{
        Err(ImportError::Rejected)
    }
}

struct Bound<P> {
    account_db:Connection,
    inbox:OwnedUploads,
    cache:Option<super::cached_mail::OwnedRead>,
    provider:P,
    quarantined:bool,
}
pub struct ImportService<P> {
    user:String,
    account:String,
    backend:Mutex<Bound<P>>,
}

impl<P:AccountAppender> ImportService<P> {
    pub fn from_owned_parts(
        user:String,account:String,account_db:Connection,inbox:OwnedUploads,provider:P,
    )->Self{
        Self{user,account,backend:Mutex::new(Bound{account_db,inbox,cache:None,provider,quarantined:false})}
    }
    pub(super) fn write_blocked(&self)->bool{self.backend.lock().map_or(true,|b|b.quarantined)}
    pub(crate) fn bind_cache(&mut self,source:super::cached_mail::OwnedRead)->Result<(),UploadError>{
        let owned=self.backend.get_mut().map_err(|_|UploadError::Storage)?;
        if owned.cache.is_some(){return Err(UploadError::Storage);}
        owned.cache=Some(source);Ok(())
    }
    pub(crate) fn user(&self)->&str {&self.user}
    pub(crate) fn account(&self)->&str {&self.account}

    pub fn import(&self,args:&Value,ids:&mut BTreeMap<String,String>)->Result<Value,Value>{
        if args["accountId"].as_str()!=Some(self.account.as_str()){return Err(error("accountNotFound",""));}
        let mut owner=self.backend.lock().map_err(storage)?;
        run(&self.user,&self.account,&mut owner,args,ids,false)
    }
    pub(super) fn create_drafts(&self,args:&Value,ids:&mut BTreeMap<String,String>)->Result<Value,Value>{
        if args["accountId"].as_str()!=Some(self.account.as_str()){return Err(error("accountNotFound",""));}
        let mut owner=self.backend.lock().map_err(storage)?;
        run(&self.user,&self.account,&mut owner,args,ids,true)
    }
}

impl<P:AccountAppender> Bound<P>{
    fn open_blob(&self,user:&str,account:&str,blob:&str)->Result<(Vec<u8>,String),UploadError>{
        if blob.starts_with(['m','p']){
            let file=self.cache.as_ref().ok_or(UploadError::NotFound)?
                .open(blob,self.provider.now())?;
            return Ok((file,String::new()));
        }
        self.inbox.open_with_meta(user,account,blob).map(|(bytes,meta)|(bytes,meta.media_type))
    }
}

fn error(kind:&str,detail:&str)->Value{
    if detail.is_empty(){json!({"type":kind})}else{json!({"type":kind,"description":detail})}
}
fn property(kind:&str,detail:&str,name:&str)->Value{
    let mut e=error(kind,detail);e["properties"]=json!([name]);e
}
fn storage<T>(_:T)->Value {error("serverFail","")}
fn state(db:&Connection)->rusqlite::Result<String>{
    db.query_row("SELECT generation||'-'||email_seq FROM index_meta WHERE id=1 AND ready",[],|r|r.get(0))
}
fn top(err:ImportError)->Value{
    match err{
        ImportError::Unavailable=>error("serverUnavailable","The mailbox is temporarily unavailable."),
        ImportError::Uncertain=>error("serverFail","The append may have succeeded; do not retry automatically."),
        _=>error("serverFail",""),
    }
}
fn configured_mailbox(
    db:&Connection,id:&str,ids:&BTreeMap<String,String>,
)->rusqlite::Result<Option<String>>{
    let resolved=match id.strip_prefix('#'){
        Some(reference)=>match ids.get(reference){Some(value)=>value.as_str(),None=>return Ok(None)},
        None=>id,
    };
    db.query_row("SELECT id FROM mailboxes WHERE id=? AND hidden=0 LIMIT 1",[resolved],|r|r.get(0)).optional()
}
fn keywords(value:&Value)->Result<BTreeSet<String>,Value>{
    let mut out=BTreeSet::new();
    if value.is_null(){return Ok(out);}
    let bad=||property("invalidProperties","invalid keyword","keywords");
    for (key,on) in value.as_object().ok_or_else(bad)?{
        if on!=true || !valid_keyword(key) {return Err(bad());}
        out.insert(key.to_ascii_lowercase());
    }
    Ok(out)
}
fn run<P:AccountAppender>(
    user:&str,account:&str,owner:&mut Bound<P>,args:&Value,ids:&mut BTreeMap<String,String>,compose:bool,
)->Result<Value,Value>{
    let empty=Map::new();
    let action=if compose{"create"}else{"emails"};
    let imports=if args[action].is_null(){&empty}else{
        args[action].as_object().ok_or_else(||error("invalidArguments","Expected a map of Email objects."))?
    };
    if imports.len()>500{return Err(error("requestTooLarge",""));}
    if !args["ifInState"].is_null() && !args["ifInState"].is_string(){
        return Err(error("invalidArguments","ifInState must be a string"));
    }
    let old=state(&owner.account_db).map_err(storage)?;
    if args["ifInState"].as_str().is_some_and(|value|value!=old.as_str()){
        return Err(error("stateMismatch",""));
    }
    if !imports.is_empty(){
        if owner.quarantined{return Err(top(ImportError::Uncertain));}
        owner.provider.ready().map_err(top)?;
    }
    let mut done=Map::new();
    let mut refused=Map::new();
    let mut wrote=false;
    for (cid,row) in imports{
        let mut targets=Vec::new();
        let mut bad=false;
        if let Some(mailboxes)=row["mailboxIds"].as_object(){
            for (id,on) in mailboxes{
                let known=configured_mailbox(&owner.account_db,id,ids).map_err(storage)?;
                if on==true && known.is_some(){targets.push(known.unwrap());}
                else{bad=true;break;}
            }
        }
        if bad || targets.is_empty(){
            refused.insert(cid.clone(),property("invalidProperties",if bad{"unknown mailbox"}
                else{"an email must be in a mailbox"},"mailboxIds"));
            continue;
        }
        targets.sort();
        if targets.len()>1 && !owner.provider.multiple_mailboxes(){
            refused.insert(cid.clone(),property("tooManyMailboxes",
                "an email is in exactly one mailbox on this server","mailboxIds"));
            continue;
        }
        let words=match keywords(&row["keywords"]){
            Ok(words)=>words,
            Err(e)=>{refused.insert(cid.clone(),e);continue;}
        };
        let received=if row["receivedAt"].is_null(){owner.provider.now()}else{
            match row["receivedAt"].as_str().and_then(|raw|DateTime::parse_from_rfc3339(raw).ok()){
                Some(value)=>value.with_timezone(&Utc),
                None=>{refused.insert(cid.clone(),property("invalidProperties","Invalid receivedAt","receivedAt"));continue;}
            }
        };
        if owner.quarantined{
            refused.insert(cid.clone(),error("serverFail","The append requires reconciliation."));
            continue;
        }
        let raw=if compose{
            let Some(nonce)=owner.provider.draft_nonce()else{
                refused.insert(cid.clone(),error("serverFail","Detached draft composition is unavailable."));
                continue;
            };
            let draft=super::draft_mime::compose(row,owner.provider.now(),nonce,|blob|{
                owner.open_blob(user,account,blob).map_err(|e|match e{
                    UploadError::NotFound=>property("blobNotFound","","attachments"),
                    UploadError::TooLarge=>error("tooLarge",""),
                    _=>storage(e),
                })
            });
            match draft{Ok(bytes)=>bytes,Err(failure)=>{refused.insert(cid.clone(),failure);continue;}}
        }else{
            let blob=row["blobId"].as_str().unwrap_or_default();
            match owner.open_blob(user,account,blob){
                Ok((bytes,_))=>bytes,
                Err(UploadError::NotFound)=>{refused.insert(cid.clone(),property("blobNotFound","","blobId"));continue;}
                Err(UploadError::TooLarge)=>{refused.insert(cid.clone(),error("tooLarge",""));continue;}
                Err(other)=>return Err(storage(other)),
            }
        };
        if raw.len()>MAX_UPLOAD{
            refused.insert(cid.clone(),error("tooLarge",""));
            continue;
        }
        let indexed=match owner.provider.append(&targets[0],&raw,&words,received){
            Ok(Appended::Indexed(id))=>id,
            Ok(Appended::MissingIndex)=>{
                wrote=true;
                owner.quarantined=true;
                refused.insert(cid.clone(),error("serverFail","the message was stored but could not be found again"));
                continue;
            }
            Err(ImportError::Rejected)=>{refused.insert(cid.clone(),error("invalidEmail","the mail server refused the message")); continue;}
            Err(ImportError::NotFound)=>{refused.insert(cid.clone(),error("notFound",""));continue;}
            Err(ImportError::Unavailable) if wrote=>{
                refused.insert(cid.clone(),error("serverFail","The mailbox server is unavailable."));continue;
            }
            Err(ImportError::Uncertain | ImportError::Storage)=>{
                owner.quarantined=true;
                refused.insert(cid.clone(),top(ImportError::Uncertain));
                continue;
            }
            Err(other)=>return Err(top(other)),
        };
        wrote=true;
        if targets.len()>1 && let Err(outcome) =
            owner.provider.add_mailboxes_after_append(&indexed,&targets[1..])
        {
            // The primary copy remains stored. An ambiguous label update
            // also stops this owner from issuing any later provider writes.
            if matches!(outcome,ImportError::Uncertain | ImportError::Storage){
                owner.quarantined=true;
            }
        }
        let row:Option<(String,i64)>=match owner.account_db.query_row(
            "SELECT thread_id,size FROM emails WHERE id=? AND orphaned_from=''",
            [&indexed],|r|Ok((r.get(0)?,r.get(1)?)),
        ).optional(){
            Ok(row)=>row,
            Err(_)=>{
                owner.quarantined=true;
                refused.insert(cid.clone(),top(ImportError::Uncertain));
                continue;
            }
        };
        let Some((thread,size))=row else{
            owner.quarantined=true;
            refused.insert(cid.clone(),error("serverFail","the message was stored but could not be found again"));
            continue;
        };
        ids.insert(cid.clone(),indexed.clone());
        done.insert(cid.clone(),json!({"id":indexed,"blobId":format!("m{indexed}"),
            "threadId":thread,"size":size}));
    }
    let new=match state(&owner.account_db){
        Ok(state)=>state,
        Err(_) if wrote||owner.quarantined=>{owner.quarantined=true;old.clone()}
        Err(e)=>return Err(storage(e)),
    };
    Ok(json!({"accountId":account,"oldState":old,
        "newState":new,
        "created":(!done.is_empty()).then_some(done),"notCreated":(!refused.is_empty()).then_some(refused)}))
}
