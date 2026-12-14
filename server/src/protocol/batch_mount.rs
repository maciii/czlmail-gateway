//! The wider detached Email/set mount. The existing single-message
//! keyword mount remains separate and disabled by default.
use super::{RunnerLease,batch_email::{BatchEmailService,OwnedEmailChanges},
    keyword_mount::DetachedMutationMount};
use serde_json::Value;
use std::collections::BTreeMap;

pub struct DetachedBatchEmailMount<B>{
    user:String,
    account:String,
    lease:RunnerLease,
    service:BatchEmailService<B>,
}
impl<B:OwnedEmailChanges> DetachedBatchEmailMount<B>{
    pub fn new(user:String,account:String,lease:RunnerLease,backend:B)->Self{
        Self{user,service:BatchEmailService::new(account.clone(),backend),account,lease}
    }
}
impl<B:OwnedEmailChanges> DetachedMutationMount for DetachedBatchEmailMount<B>{
    fn user(&self)->&str {&self.user}
    fn account(&self)->&str {&self.account}
    fn lease(&self)->&RunnerLease {&self.lease}
    fn write_blocked(&self)->bool{self.service.write_blocked()}
    fn accepts(&self,method:&str)->bool {method=="Email/set"}
    fn invoke(&self,args:&Value,ids:&mut Value)->Result<Value,Value>{
        let refs:BTreeMap<_,_>=ids.as_object().into_iter().flatten()
            .filter_map(|(k,v)|v.as_str().map(|s|(k.clone(),s.into()))).collect();
        self.service.update_and_destroy(args,&refs)
    }
}
