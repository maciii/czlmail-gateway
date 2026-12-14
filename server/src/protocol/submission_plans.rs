//! Legacy implicit Email/set planning from successful submissions only.
use serde_json::{Map,Value,json};
use std::collections::BTreeMap;

#[derive(Clone)]
pub enum SentAction{
    Patch(Map<String,Value>),
    Destroy,
}
pub(super) fn plans(args:&Value)->Result<BTreeMap<String,SentAction>,Value>{
    let mut out=BTreeMap::new();
    if !args["onSuccessUpdateEmail"].is_null(){
        let updates=args["onSuccessUpdateEmail"].as_object()
            .ok_or_else(||json!({"type":"invalidArguments"}))?;
        for (id,patch) in updates{
            let patch=if patch.is_null(){Map::new()}else{
                patch.as_object().cloned().ok_or_else(||json!({"type":"invalidArguments"}))?
            };
            out.insert(id.clone(),SentAction::Patch(patch));
        }
    }
    if !args["onSuccessDestroyEmail"].is_null(){
        let ids=args["onSuccessDestroyEmail"].as_array().ok_or_else(||json!({"type":"invalidArguments"}))?;
        for id in ids{
            let id=id.as_str().ok_or_else(||json!({"type":"invalidArguments"}))?;
            out.entry(id.into()).or_insert(SentAction::Destroy);
        }
    }
    Ok(out)
}
pub(super) fn validate(action:&SentAction)->Result<(),Value>{
    let SentAction::Patch(patch)=action else{return Ok(());};
    for (property,value) in patch{
        if matches!(property.as_str(),"keywords"|"mailboxIds"){
            if value.is_null()||value.as_object().is_some_and(|m|m.values().all(Value::is_boolean)){
                continue;
            }
        }else if (property.starts_with("keywords/")||property.starts_with("mailboxIds/"))&&
            (value.is_boolean()||value.is_null()) {continue;}
        return Err(json!({"type":"invalidProperties","properties":[property],
            "description":"Only mailboxIds and keywords can change after sending."}));
    }
    Ok(())
}
pub(super) struct Results{
    account:String,old:Option<String>,updated:Map<String,Value>,destroyed:Vec<String>,
    not_updated:Map<String,Value>,not_destroyed:Map<String,Value>,
}
impl Results{
    pub(super) fn new(account:&str,old:Option<String>)->Self{
        Self{account:account.into(),old,updated:Map::new(),destroyed:Vec::new(),
            not_updated:Map::new(),not_destroyed:Map::new()}
    }
    pub(super) fn apply(&mut self,id:String,action:&SentAction,outcome:Result<(),Value>){
        match (action,outcome){
            (SentAction::Destroy,Ok(()))=>self.destroyed.push(id),
            (SentAction::Destroy,Err(e))=>{self.not_destroyed.insert(id,e);}
            (SentAction::Patch(_),Ok(()))=>{self.updated.insert(id,Value::Null);}
            (SentAction::Patch(_),Err(e))=>{self.not_updated.insert(id,e);}
        }
    }
    pub(super) fn response(self,new:Option<String>)->Value{
        let some=|m:Map<String,Value>|(!m.is_empty()).then_some(m);
        json!({"accountId":self.account,"oldState":self.old,"newState":new.unwrap_or_default(),
            "created":null,"notCreated":null,"updated":some(self.updated),
            "destroyed":(!self.destroyed.is_empty()).then_some(self.destroyed),
            "notUpdated":some(self.not_updated),"notDestroyed":some(self.not_destroyed)})
    }
}
