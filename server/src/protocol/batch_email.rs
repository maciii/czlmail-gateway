//! Account-owned Email/set update/destroy planning and legacy batch ordering.
//! The explicit detached mount must supply a provider and index with one
//! trusted writer lease. No route or provider is started by this module.
use super::keyword_update::valid_keyword;
use serde_json::{Map,Value,json};
use std::{collections::{BTreeMap,BTreeSet},sync::Mutex};

pub struct IndexedMessage {
    pub keywords:BTreeSet<String>,
    pub mailboxes:BTreeSet<String>,
}

#[derive(Clone,Copy)]
pub enum WriteError {
    Missing,
    Refused,
    Offline {state:&'static str,code:u16},
    Uncertain,
    Storage,
}

pub trait OwnedEmailChanges {
    fn state(&mut self)->Result<String,WriteError>;
    fn ready(&mut self)->Result<(),WriteError>;
    fn message(&mut self,id:&str)->Result<Option<IndexedMessage>,WriteError>;
    fn mailbox(&mut self,id:&str)->Result<bool,WriteError>;
    fn supports_labels(&self)->bool;
    /// All successful writes must be acknowledged and reflected by the
    /// bound account index before returning.
    fn move_to(&mut self,ids:&[String],target:&str)->Result<(),WriteError>;
    fn labels(&mut self,ids:&[String],delta:&Delta)->Result<(),WriteError>;
    fn keywords(&mut self,ids:&[String],delta:&Delta)->Result<(),WriteError>;
    fn destroy(&mut self,ids:&[String])->Result<(),WriteError>;
}

#[derive(Debug,Clone,PartialEq,Eq,PartialOrd,Ord)]
pub struct Delta {
    pub add:Vec<String>,
    pub remove:Vec<String>,
}
impl Delta {
    fn from(old:&BTreeSet<String>,new:&BTreeSet<String>)->Self {
        Self{add:new.difference(old).cloned().collect(),remove:old.difference(new).cloned().collect()}
    }
    fn empty(&self)->bool{self.add.is_empty()&&self.remove.is_empty()}
}

struct Writer<B>{port:B,quarantined:bool}
pub struct BatchEmailService<B>{account:String,writer:Mutex<Writer<B>>}
impl<B:OwnedEmailChanges> BatchEmailService<B>{
    pub fn new(account:String,port:B)->Self{
        Self{account,writer:Mutex::new(Writer{port,quarantined:false})}
    }
    pub(super) fn write_blocked(&self)->bool{self.writer.lock().map_or(true,|b|b.quarantined)}
    pub fn update_and_destroy(&self,args:&Value,ids:&BTreeMap<String,String>)->Result<Value,Value>{
        if args["accountId"].as_str()!=Some(self.account.as_str()){return Err(e("accountNotFound",""));}
        let mut owner=self.writer.lock().map_err(|_|e("serverFail",""))?;
        run(&self.account,&mut owner,args,ids)
    }
}
fn e(kind:&str,detail:&str)->Value{
    if detail.is_empty(){json!({"type":kind})}else{json!({"type":kind,"description":detail})}
}
fn property(kind:&str,detail:&str,name:&str)->Value{
    let mut err=e(kind,detail);err["properties"]=json!([name]);err
}
fn top(err:WriteError)->Value{
    match err{
        WriteError::Offline{state,code}=>json!({"type":"serverUnavailable","czlUpstream":{"status":state,"code":code}}),
        WriteError::Uncertain=>e("serverFail","The write requires reconciliation; do not retry automatically."),
        _=>e("serverFail",""),
    }
}
fn object_error(err:WriteError,wrote:bool,description:&str)->Result<Value,Value>{
    match err{
        WriteError::Missing=>Ok(e("notFound","")),
        WriteError::Refused=>Ok(e("forbidden",description)),
        WriteError::Offline{..} if wrote=>Ok(e("serverFail","The mailbox server is unavailable.")),
        WriteError::Uncertain=>Ok(top(WriteError::Uncertain)),
        other=>Err(top(other)),
    }
}
fn resolved(id:&str,ids:&BTreeMap<String,String>)->Option<String>{
    match id.strip_prefix('#'){
        Some(r)=>ids.get(r).cloned(),
        None=>Some(id.into()),
    }
}
fn pointer(v:&str)->String {v.replace("~1","/").replace("~0","~")}
fn desired(
    port:&mut impl OwnedEmailChanges,old:&IndexedMessage,patch:&Map<String,Value>,
    ids:&BTreeMap<String,String>,multi:bool,
)->Result<Result<IndexedMessage,Value>,Value>{
    let mut words=old.keywords.clone();
    let mut boxes=old.mailboxes.clone();
    let invalid=|detail,key|property("invalidProperties",detail,key);
    let mut keys:Vec<_>=patch.keys().collect();
    keys.sort_by_key(|key|key.bytes().filter(|b|*b==b'/').count());
    for key in keys {
        let value=&patch[key];
        if key=="keywords" || key=="mailboxIds"{
            let clear=key=="keywords";
            let mut next=BTreeSet::new();
            if let Some(map)=value.as_object(){
                for (name,on) in map{
                    if clear{
                        if !on.is_boolean() && !on.is_null(){return Ok(Err(invalid("keywords must be an object of true values",key)));}
                        if on!=true || !valid_keyword(name){return Ok(Err(invalid("invalid keyword",key)));}
                        next.insert(name.to_ascii_lowercase());
                    }else{
                        if !on.is_boolean() && !on.is_null(){return Ok(Err(invalid("mailboxIds must be an object of true values",key)));}
                        let Some(id)=resolved(name,ids)else{return Ok(Err(invalid("unknown mailbox",key)));};
                        if on!=true || !port.mailbox(&id).map_err(top)?{return Ok(Err(invalid("unknown mailbox",key)));}
                        next.insert(id);
                    }
                }
            }else if !value.is_null(){
                return Ok(Err(invalid(if clear{"keywords must be an object of true values"}
                    else{"mailboxIds must be an object of true values"},key)));
            }
            if clear{words=next;}else{boxes=next;}
        }else if let Some(raw)=key.strip_prefix("keywords/"){
            let word=pointer(raw);
            if !valid_keyword(&word){return Ok(Err(invalid("invalid keyword",key)));}
            match value{
                Value::Bool(true)=>{words.insert(word.to_ascii_lowercase());}
                Value::Bool(false)|Value::Null=>{words.remove(&word.to_ascii_lowercase());}
                _=>return Ok(Err(invalid("a keyword is set with true and removed with null",key))),
            }
        }else if let Some(raw)=key.strip_prefix("mailboxIds/"){
            let id=resolved(&pointer(raw),ids);
            match value{
                Value::Bool(true)=>{
                    let Some(id)=id else{return Ok(Err(invalid("unknown mailbox",key)));};
                    if !port.mailbox(&id).map_err(top)? {return Ok(Err(invalid("unknown mailbox",key)));}
                    boxes.insert(id);
                }
                Value::Bool(false)|Value::Null=>{
                    if let Some(id)=id{boxes.remove(&id);}
                }
                _=>return Ok(Err(invalid("a mailbox is added with true and removed with null",key))),
            }
        }else{return Ok(Err(invalid("only keywords and mailboxIds can be changed",key)));}
    }
    if boxes.is_empty(){return Ok(Err(invalid("an email must be in a mailbox","mailboxIds")));}
    if !multi&&boxes.len()>1{return Ok(Err(property("tooManyMailboxes",
        "an email is in exactly one mailbox on this server","mailboxIds")));}
    Ok(Ok(IndexedMessage{keywords:words,mailboxes:boxes}))
}

struct Batch {
    updated:Map<String,Value>,
    refused:Map<String,Value>,
    moved:BTreeSet<String>,
    failed:BTreeSet<String>,
    wrote:bool,
}
impl Batch{
    fn fail(&mut self,ids:&[String],err:Value,keyword:bool){
        for id in ids{
            self.updated.remove(id);
            self.failed.insert(id.clone());
            let response=if keyword&&self.moved.contains(id){
                property(err["type"].as_str().unwrap_or("serverFail"),
                    "The email was moved, but its keywords were not changed.","keywords")
            }else{err.clone()};
            self.refused.insert(id.clone(),response);
        }
    }
    fn apply_result<B:OwnedEmailChanges>(
        &mut self,owner:&mut Writer<B>,ids:&[String],result:Result<(),WriteError>,movement:bool,
    )->Result<(),Value>{
        match result{
            Ok(())=>{
                self.wrote=true;
                if movement{self.moved.extend(ids.iter().cloned());}
            }
            Err(WriteError::Missing) if movement=>self.fail(ids,property("invalidProperties","unknown mailbox","mailboxIds"),false),
            Err(err)=>{
                if matches!(err,WriteError::Uncertain){owner.quarantined=true;}
                let response=object_error(err,self.wrote,"the mail server refused the change")?;
                self.fail(ids,response,!movement);
            }
        }
        Ok(())
    }
}

fn run<B:OwnedEmailChanges>(
    account:&str,owner:&mut Writer<B>,args:&Value,ids:&BTreeMap<String,String>,
)->Result<Value,Value>{
    // Creates use the separate Email/import path until full MIME composition is
    // attached. Never report no-op success for unimplemented create.
    if !args["create"].is_null(){return Err(e("unknownMethod",""));}
    let empty=Map::new();
    let update=if args["update"].is_null(){&empty}else{
        args["update"].as_object().ok_or_else(||e("invalidArguments","update must be an object"))?
    };
    let destroy=match &args["destroy"]{
        Value::Null=>&[][..],Value::Array(items)=>items.as_slice(),
        _=>return Err(e("invalidArguments","destroy must be an array")),
    };
    if destroy.iter().any(|v|!v.is_string()&&!v.is_null()){return Err(e("invalidArguments","Invalid destroy id."));}
    if update.len()+destroy.len()>500{return Err(e("requestTooLarge",""));}
    if !args["ifInState"].is_null()&&!args["ifInState"].is_string(){
        return Err(e("invalidArguments","Invalid ifInState."));
    }
    let old=owner.port.state().map_err(top)?;
    if args["ifInState"].as_str().is_some_and(|s|s!=old.as_str()){return Err(e("stateMismatch",""));}
    if update.len()+destroy.len()>0{
        if owner.quarantined{return Err(top(WriteError::Uncertain));}
        owner.port.ready().map_err(top)?;
    }
    let mut batch=Batch{updated:Map::new(),refused:Map::new(),moved:BTreeSet::new(),failed:BTreeSet::new(),wrote:false};
    let mut real=BTreeMap::new();
    let mut moves:BTreeMap<String,Vec<String>>=BTreeMap::new();
    let mut labels:BTreeMap<Delta,Vec<String>>=BTreeMap::new();
    let mut keywords:BTreeMap<Delta,Vec<String>>=BTreeMap::new();
    let multi=owner.port.supports_labels();
    for (client,raw) in update{
        let Some(id)=resolved(client,ids)else{batch.refused.insert(client.clone(),e("notFound",""));continue;};
        let Some(existing)=owner.port.message(&id).map_err(top)? else{
            batch.refused.insert(client.clone(),e("notFound",""));continue;
        };
        let patch=if raw.is_null(){&empty}else{
            raw.as_object().ok_or_else(||e("invalidArguments","Email update must be an object."))?
        };
        let target=match desired(&mut owner.port,&existing,patch,ids,multi)?{
            Ok(target)=>target,
            Err(err)=>{batch.refused.insert(client.clone(),err);continue;}
        };
        real.insert(client.clone(),id);
        let mailboxes=Delta::from(&existing.mailboxes,&target.mailboxes);
        if !mailboxes.empty(){
            if multi{labels.entry(mailboxes).or_default().push(client.clone());}
            else if let Some(first)=target.mailboxes.first(){moves.entry(first.clone()).or_default().push(client.clone());}
        }
        let changes=Delta::from(&existing.keywords,&target.keywords);
        if !changes.empty(){keywords.entry(changes).or_default().push(client.clone());}
        batch.updated.insert(client.clone(),Value::Null);
    }
    let to_real=|items:&[String]|items.iter().filter_map(|key|real.get(key).cloned()).collect::<Vec<_>>();
    for (target,clients) in moves{
        let result=if owner.quarantined{Err(WriteError::Uncertain)}else{owner.port.move_to(&to_real(&clients),&target)};
        batch.apply_result(owner,&clients,result,true)?;
    }
    let by_wire_key = |(delta,_): &(Delta,Vec<String>)| format!("{}|{}",delta.add.join(" "),delta.remove.join(" "));
    let mut labels:Vec<_>=labels.into_iter().collect();
    labels.sort_by_key(by_wire_key);
    for (delta,clients) in labels{
        let result=if owner.quarantined{Err(WriteError::Uncertain)}else{owner.port.labels(&to_real(&clients),&delta)};
        batch.apply_result(owner,&clients,result,true)?;
    }
    let mut keywords:Vec<_>=keywords.into_iter().collect();
    keywords.sort_by_key(by_wire_key);
    for (delta,clients) in keywords{
        let clients:Vec<_>=clients.into_iter().filter(|key|!batch.failed.contains(key)).collect();
        if clients.is_empty(){continue;}
        let result=if owner.quarantined{Err(WriteError::Uncertain)}else{owner.port.keywords(&to_real(&clients),&delta)};
        batch.apply_result(owner,&clients,result,false)?;
    }
    let mut seen=BTreeSet::new();
    let mut destroy_client=Vec::new();
    let mut destroy_ids=Vec::new();
    let mut not_destroyed=Map::new();
    for client in destroy.iter().map(|v|v.as_str().unwrap_or_default()){
        if !seen.insert(client){continue;}
        let Some(id)=resolved(client,ids)else{not_destroyed.insert(client.into(),e("notFound",""));continue;};
        if owner.port.message(&id).map_err(top)?.is_none(){not_destroyed.insert(client.into(),e("notFound",""));continue;}
        destroy_ids.push(id);
        destroy_client.push(client);
    }
    if !destroy_ids.is_empty(){
        let result=if owner.quarantined{Err(WriteError::Uncertain)}else{owner.port.destroy(&destroy_ids)};
        if let Err(err)=result{
            if matches!(err,WriteError::Uncertain){owner.quarantined=true;}
            let e=object_error(err,batch.wrote,"the mail server refused to delete the email")?;
            for id in destroy_client.drain(..){not_destroyed.insert(id.into(),e.clone());}
        }
    }
    let nonempty=|m:Map<String,Value>|(!m.is_empty()).then_some(m);
    Ok(json!({"accountId":account,"oldState":old,"newState":owner.port.state().map_err(top)?,
        "created":null,"notCreated":null,"updated":nonempty(batch.updated),"notUpdated":nonempty(batch.refused),
        "destroyed":(!destroy_client.is_empty()).then_some(destroy_client),"notDestroyed":nonempty(not_destroyed)}))
}
