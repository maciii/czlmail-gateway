//! Detached EmailSubmission/set mount; no sender or provider is installed by
//! the library. Uses the same catalogue/runner admission as keyword writes.
use super::{RunnerLease, keyword_mount::DetachedMutationMount,
    submission_set::{AccountDelivery,SubmissionWriter}};
use serde_json::{Value,json};
use std::collections::BTreeMap;

pub struct DetachedSubmissionMount<D> {
    user:String,
    account:String,
    lease:RunnerLease,
    writer:SubmissionWriter<D>,
}
impl<D: AccountDelivery> DetachedSubmissionMount<D> {
    pub fn new(user:String,account:String,lease:RunnerLease,writer:SubmissionWriter<D>)->Self {
        Self{user,account,lease,writer}
    }
}
impl<D: AccountDelivery> DetachedMutationMount for DetachedSubmissionMount<D> {
    fn user(&self)->&str {&self.user}
    fn account(&self)->&str {&self.account}
    fn lease(&self)->&RunnerLease {&self.lease}
    fn write_blocked(&self)->bool{self.writer.write_blocked()}
    fn accepts(&self,method:&str)->bool {method=="EmailSubmission/set"}
    fn invoke_with_followup(&self,args:&Value,known:&mut Value,implicit:&mut Vec<(&'static str,Value)>)
        ->Result<Value,Value>{
        let mut ids:BTreeMap<String,String> = known.as_object().into_iter().flatten()
            .filter_map(|(key,value)|value.as_str().map(|v|(key.clone(),v.into()))).collect();
        let (primary,followup)=self.writer.set_with_followup(args,&mut ids)?;
        if known.is_object(){*known=json!(ids);}
        if let Some(value)=followup{implicit.push(("Email/set",value));}
        Ok(primary)
    }
    fn invoke(&self,args:&Value,known:&mut Value)->Result<Value,Value> {
        let mut ids:BTreeMap<String,String> = known.as_object().into_iter().flatten()
            .filter_map(|(key,value)|value.as_str().map(|v|(key.clone(),v.into()))).collect();
        let response=self.writer.set(args,&mut ids)?;
        if known.is_object(){*known=json!(ids);}
        Ok(response)
    }
}
