//! Explicit account-owned Email/set: compose and append creates before
//! batched moves/keywords/removal. Never installed by the ordinary app.
use super::{RunnerLease,batch_email::{BatchEmailService,OwnedEmailChanges},
    email_import::{AccountAppender,ImportService},keyword_mount::DetachedMutationMount};
use serde_json::{Map,Value,json};
use std::{collections::BTreeMap,sync::Mutex};

pub struct DetachedMailWriteMount<A,B>{
    lease:RunnerLease,
    drafts:ImportService<A>,
    changes:BatchEmailService<B>,
    serial:Mutex<()>,
}
impl<A:AccountAppender,B:OwnedEmailChanges> DetachedMailWriteMount<A,B>{
    pub fn new(lease:RunnerLease,drafts:ImportService<A>,changes:B)->Self{
        Self{lease,changes:BatchEmailService::new(drafts.account().into(),changes),drafts,serial:Mutex::new(())}
    }
}
fn optional_object(v:&Value)->Result<Option<&Map<String,Value>>,Value>{
    if v.is_null(){Ok(None)}else{v.as_object().map(Some).ok_or_else(||json!({"type":"invalidArguments"}))}
}
fn refused(updates:Option<&Map<String,Value>>,destroy:&[Value])->(Value,Value){
    let reason=json!({"type":"serverFail","description":"An account write requires reconciliation. No writes were replayed."});
    let update=updates.map(|m|Value::Object(m.keys().map(|id|(id.clone(),reason.clone())).collect()));
    let delete=Value::Object(destroy.iter().filter_map(Value::as_str).map(|id|(id.to_owned(),reason.clone())).collect());
    (update.filter(|v|v.as_object().is_some_and(|m|!m.is_empty())).unwrap_or_default(),
        if delete.as_object().is_some_and(|m|!m.is_empty()){delete}else{Value::Null})
}
impl<A:AccountAppender,B:OwnedEmailChanges> DetachedMutationMount for DetachedMailWriteMount<A,B>{
    fn user(&self)->&str{self.drafts.user()}
    fn account(&self)->&str{self.drafts.account()}
    fn lease(&self)->&RunnerLease{&self.lease}
    fn accepts(&self,method:&str)->bool{method=="Email/set"}
    fn write_blocked(&self)->bool{self.drafts.write_blocked()||self.changes.write_blocked()||self.serial.is_poisoned()}
    fn invoke(&self,args:&Value,known:&mut Value)->Result<Value,Value>{
        let _serialized=self.serial.lock().map_err(|_|json!({"type":"serverFail"}))?;
        if self.drafts.write_blocked()||self.changes.write_blocked(){
            return Err(json!({"type":"serverFail","description":"An account write requires reconciliation."}));
        }
        let creates=optional_object(&args["create"])?;
        let updates=optional_object(&args["update"])?;
        let destroy=if args["destroy"].is_null(){&[][..]}else{
            args["destroy"].as_array().map(Vec::as_slice).ok_or_else(||json!({"type":"invalidArguments"}))?
        };
        if updates.is_some_and(|m|m.values().any(|v|!v.is_null()&&!v.is_object()))||
            destroy.iter().any(|v|!v.is_string()&&!v.is_null()){
            return Err(json!({"type":"invalidArguments"}));
        }
        if creates.map_or(0,Map::len)+updates.map_or(0,Map::len)+destroy.len()>500{
            return Err(json!({"type":"requestTooLarge"}));
        }
        let mut ids:BTreeMap<String,String>=known.as_object().into_iter().flatten()
            .filter_map(|(k,v)|v.as_str().map(|s|(k.clone(),s.into()))).collect();
        let mut rest=args.clone();
        if let Some(obj)=rest.as_object_mut(){obj.remove("create");}
        if creates.is_none_or(Map::is_empty){
            return self.changes.update_and_destroy(&rest,&ids);
        }
        let mut created=self.drafts.create_drafts(args,&mut ids)?;
        if known.is_object(){*known=json!(ids);}
        if updates.is_none_or(Map::is_empty)&&destroy.is_empty(){
            for key in ["updated","notUpdated","destroyed","notDestroyed"]{created[key]=Value::Null;}
            return Ok(created);
        }
        if let Some(obj)=rest.as_object_mut(){obj.remove("ifInState");}
        if !self.drafts.write_blocked(){
            match self.changes.update_and_destroy(&rest,&ids){
                Ok(result)=>{
                    for key in ["newState","updated","notUpdated","destroyed","notDestroyed"]{
                        created[key]=result[key].clone();
                    }
                    return Ok(created);
                }
                Err(e) if created["created"].is_null()=>return Err(e),
                Err(_)=>(),
            }
        }
        let (not_updated,not_destroyed)=refused(updates,destroy);
        created["updated"]=Value::Null;
        created["destroyed"]=Value::Null;
        created["notUpdated"]=not_updated;
        created["notDestroyed"]=not_destroyed;
        Ok(created)
    }
}
