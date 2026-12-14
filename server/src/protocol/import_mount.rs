//! Explicit detached Email/import mount; the ordinary route stays read-only.
use super::{RunnerLease,email_import::{AccountAppender,ImportService},keyword_mount::DetachedMutationMount};
use serde_json::{Value,json};
use std::collections::BTreeMap;

pub struct DetachedImportMount<P>{
    lease:RunnerLease,
    owner:ImportService<P>,
}
impl<P:AccountAppender> DetachedImportMount<P>{
    pub fn new(lease:RunnerLease,owner:ImportService<P>)->Self{Self{lease,owner}}
}
impl<P:AccountAppender> DetachedMutationMount for DetachedImportMount<P>{
    fn user(&self)->&str{self.owner.user()}
    fn account(&self)->&str{self.owner.account()}
    fn lease(&self)->&RunnerLease{&self.lease}
    fn write_blocked(&self)->bool{self.owner.write_blocked()}
    fn accepts(&self,method:&str)->bool{method=="Email/import"}
    fn invoke(&self,args:&Value,request_ids:&mut Value)->Result<Value,Value>{
        let mut ids:BTreeMap<String,String>=request_ids.as_object().into_iter().flatten()
            .filter_map(|(id,value)|value.as_str().map(|value|(id.clone(),value.into()))).collect();
        let response=self.owner.import(args,&mut ids)?;
        if request_ids.is_object(){*request_ids=json!(ids);}
        Ok(response)
    }
}
