//! Detached JMAP Identity/set over existing Go rows and object_changes.
use chrono::{DateTime,Utc};
use rusqlite::{Connection,OptionalExtension,Savepoint,TransactionBehavior,params};
use serde_json::{Map,Value,json};
use std::sync::Mutex;

type Dict=Map<String,Value>;
pub trait IdentityCommands {
    fn set(&mut self,account:&str,args:&Value,created_ids:&mut Value)->Result<Value,Value>;
}
/// Trusted application-only clock and new IDs. A request cannot inject these.
pub trait AliasSource {
    fn time(&mut self)->DateTime<Utc>;
    fn next_id(&mut self)->Option<String>;
}
pub struct LegacyIdentityCommands<I>{db:Connection,source:I}
impl<I> LegacyIdentityCommands<I>{
    pub fn owned(db:Connection,source:I)->Self{Self{db,source}}
}
fn problem(kind:&str)->Value {json!({"type":kind})}
fn invalid(props:&[&str],description:Option<&str>)->Value{
    let mut v=problem("invalidProperties");
    if !props.is_empty(){v["properties"]=json!(props);}
    if let Some(d)=description {v["description"]=json!(d);}
    v
}
fn fail(_:rusqlite::Error)->Value{problem("serverFail")}
fn dict(v:&Value)->Result<Dict,Value>{
    if v.is_null(){return Ok(Dict::new());}
    v.as_object().cloned().ok_or_else(||problem("invalidArguments"))
}
#[derive(Default)]
struct Patch{email:Option<String>,name:Option<String>,reply:Option<String>,bcc:Option<String>,
    text:Option<String>,html:Option<String>}
fn parse(o:&Value,is_create:bool)->Result<Patch,Value>{
    if o.is_null() { return Ok(Patch::default()); }
    let o=o.as_object().ok_or_else(||invalid(&[],None))?;
    let mut out=Patch::default();
    let mut server_prop=false;
    for (key,v) in o{
        let k=key.as_str();
        let string=|v:&Value| -> Result<Option<String>,Value>{
            if v.is_null(){Ok(None)} else {v.as_str().map(|s|Some(s.to_owned())).ok_or_else(||invalid(&[k],None))}
        };
        let addresses=|v:&Value| -> Result<Option<String>,Value>{
            if v.is_null(){return Ok(Some(String::new()));}
            let list=v.as_array().ok_or_else(||invalid(&[k],None))?;
            if list.is_empty(){return Ok(Some(String::new()));}
            let mut normalized=Vec::with_capacity(list.len());
            for x in list{
                let obj=x.as_object().ok_or_else(||invalid(&[k],None))?;
                let email=obj.get("email").and_then(Value::as_str).ok_or_else(||invalid(&[k],None))?;
                let name=string(&x["name"])?;
                if address(email,false).is_none(){return Err(invalid(if is_create{&["email"]}else{&[]},None));}
                normalized.push(json!({"name":name,"email":email}));
            }
            Ok(Some(Value::Array(normalized).to_string()))
        };
        match k{
            "email"=>out.email=string(v)?,
            "name"=>out.name=string(v)?,
            "replyTo"=>out.reply=addresses(v)?,
            "bcc"=>out.bcc=addresses(v)?,
            "textSignature"=>out.text=string(v)?,
            "htmlSignature"=>out.html=string(v)?,
            "id"=>server_prop|=string(v)?.is_some(),
            "mayDelete"=>{ if !v.is_null(){
                if !v.is_boolean(){return Err(invalid(&[k],None));}
                server_prop=true;
            } }
            _=>return Err(invalid(&[k],None)),
        }
    }
    if server_prop {return Err(invalid(&["id","mayDelete"],Some("Server-set property.")));}
    if out.name.as_ref().is_some_and(|s|s.len()>256)
        || out.text.as_ref().is_some_and(|s|s.len()>65_536)
        || out.html.as_ref().is_some_and(|s|s.len()>65_536){
        return Err(invalid(if is_create { &["email"] } else { &[] },None));
    }
    Ok(out)
}
/// Conservative ASCII mailbox subset, no display names/quoted local parts.
fn address(raw:&str,wildcard:bool)->Option<String>{
    let s=raw.trim().to_lowercase();
    let (local,domain)=s.split_once('@')?;
    let dot_atom=|s:&str| !s.is_empty() && s.split('.').all(|p| !p.is_empty() &&
        p.bytes().all(|c|c.is_ascii_alphanumeric()||b"!#$%&'*+-/=?^_{|}~".contains(&c)||c==96));
    if s.len()>254 || !(dot_atom(local) && (local!="*" || wildcard)) ||
        domain.is_empty() || !domain.split('.').all(|label| !label.is_empty() &&
            !label.starts_with('-') && !label.ends_with('-') &&
            label.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'-')) {return None;}
    Some(s)
}
fn id_shape(s:&str)->bool{
    s.len()==21 && s.starts_with('i') && s.bytes().skip(1).all(|b|b.is_ascii_lowercase()||(b'2'..=b'7').contains(&b))
}
fn change(db:&Connection,account:&str,id:&str,kind:&str,now:&str)->Result<(),Value>{
    db.execute("INSERT INTO object_changes(account_id,type,object_id,kind,created_at)
        VALUES(?,'Identity',?,?,?)",params![account,id,kind,now]).map(|_|()).map_err(fail)
}
fn create(db:&Connection,account:&str,o:&Value,source:&mut impl AliasSource,now:&str)->Result<String,Value>{
    let p=parse(o,true)?;
    let email=p.email.as_deref().and_then(|a|address(a,true)).ok_or_else(||invalid(&["email"],None))?;
    let domain=email.split_once('@').map(|(_,domain)|domain).unwrap_or_default();
    let wildcard=format!("*@{domain}");
    let allowed:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM identities
        WHERE account_id=? AND (lower(email)=? OR lower(email)=?))",params![account,email,wildcard],|r|r.get(0)).map_err(fail)?;
    if !allowed{
        return Err(json!({"type":"forbiddenFrom","description":
            "The address is not covered by this account's identities; add it in the gateway admin."}));
    }
    let id=source.next_id().filter(|s|id_shape(s)).ok_or_else(||problem("serverFail"))?;
    db.execute("INSERT INTO identities(public_id,account_id,source,provider_key,email,name,reply_to,bcc,
        text_signature,html_signature,created_at,updated_at) VALUES(?,?,'alias','',?,?,?,?,?,?,?,?)",
        params![id,account,email,p.name.unwrap_or_default(),p.reply.unwrap_or_default(),
            p.bcc.unwrap_or_default(),p.text.unwrap_or_default(),p.html.unwrap_or_default(),now,now]).map_err(fail)?;
    change(db,account,&id,"created",now)?;
    Ok(id)
}
fn update(db:&Connection,account:&str,id:&str,o:&Value,now:&str)->Result<(),Value>{
    let p=parse(o,false)?;
    let current:Option<String>=db.query_row("SELECT email FROM identities WHERE account_id=? AND public_id=?",
        params![account,id],|r|r.get(0)).optional().map_err(fail)?;
    let current=current.ok_or_else(||problem("notFound"))?;
    if p.email.as_deref().is_some_and(|v|v!=current.as_str()){
        return Err(invalid(&["email"],Some("The email of an identity is immutable.")));
    }
    db.execute("UPDATE identities SET name=coalesce(?,name),reply_to=coalesce(?,reply_to),bcc=coalesce(?,bcc),
        text_signature=coalesce(?,text_signature),html_signature=coalesce(?,html_signature),updated_at=?
        WHERE account_id=? AND public_id=?",params![p.name,p.reply,p.bcc,p.text,p.html,now,account,id]).map_err(fail)?;
    change(db,account,id,"updated",now)
}
fn destroy(db:&Connection,account:&str,id:&str,now:&str)->Result<(),Value>{
    let source:Option<String>=db.query_row("SELECT source FROM identities WHERE account_id=? AND public_id=?",
        params![account,id],|r|r.get(0)).optional().map_err(fail)?;
    match source.as_deref(){
        None=>return Err(problem("notFound")),
        Some("alias")=>(),
        Some(_)=>return Err(json!({"type":"forbidden","description":
            "This identity is managed by the mailbox and cannot be changed this way."})),
    }
    db.execute("DELETE FROM identities WHERE account_id=? AND public_id=?",params![account,id]).map_err(fail)?;
    change(db,account,id,"destroyed",now)
}
fn member<T>(mut scoped:Savepoint<'_>,run:impl FnOnce(&Connection)->Result<T,Value>)->Result<T,Value>{
    match run(&scoped){
        Ok(value)=>{scoped.commit().map_err(fail)?;Ok(value)}
        Err(err)=>{scoped.rollback().map_err(fail)?;Err(err)}
    }
}
fn map_out(m:Dict)->Value{if m.is_empty(){Value::Null}else{Value::Object(m)}}
impl<I:AliasSource> IdentityCommands for LegacyIdentityCommands<I>{
    fn set(&mut self,account:&str,args:&Value,created_ids:&mut Value)->Result<Value,Value>{
        let creates=dict(&args["create"])?;
        let updates=dict(&args["update"])?;
        if updates.values().any(|v|!(v.is_null()||v.is_object())){return Err(problem("invalidArguments"));}
        let destroyed_arg=match &args["destroy"]{
            Value::Null=>Vec::new(),
            Value::Array(a)=>a.iter().map(|v|v.as_str().ok_or_else(||problem("invalidArguments")))
                .collect::<Result<Vec<_>,_>>()?,
            _=>return Err(problem("invalidArguments")),
        };
        let guard=match &args["ifInState"]{Value::Null=>None,
            Value::String(s)=>Some(s.as_str()),_=>return Err(problem("invalidArguments"))};
        if creates.len()+updates.len()+destroyed_arg.len()>500 {return Err(problem("requestTooLarge"));}
        let clock=self.source.time().to_rfc3339();
        let mut tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(fail)?;
        if !super::submission_reads::has_identities(&tx,account).map_err(fail)? {
            return Err(problem("serverUnavailable"));
        }
        let old=super::submission_reads::state(&tx,account,"Identity").map_err(fail)?.to_string();
        if guard.is_some_and(|s|s!=old.as_str()){return Err(problem("stateMismatch"));}
        let (mut created,mut updated,mut not_created,mut not_updated,mut not_destroyed)=
            (Dict::new(),Dict::new(),Dict::new(),Dict::new(),Dict::new());
        let mut destroyed=Vec::new();
        let mut staged_ids=Vec::new();
        for (cid,o) in creates{
            match member(tx.savepoint().map_err(fail)?,|db|create(db,account,&o,&mut self.source,&clock)){
                Ok(id)=>{created.insert(cid.clone(),json!({"id":id,"mayDelete":true}));
                    staged_ids.push((cid,id));}
                Err(e)=>{not_created.insert(cid,e);}
            }
        }
        for (id,o) in updates{
            match member(tx.savepoint().map_err(fail)?,|db|update(db,account,&id,&o,&clock)){
                Ok(())=>{updated.insert(id,Value::Null);}
                Err(e)=>{not_updated.insert(id,e);}
            }
        }
        for id in destroyed_arg{
            match member(tx.savepoint().map_err(fail)?,|db|destroy(db,account,id,&clock)){
                Ok(())=>destroyed.push(id),
                Err(e)=>{not_destroyed.insert(id.to_owned(),e);}
            }
        }
        let new=super::submission_reads::state(&tx,account,"Identity").map_err(fail)?.to_string();
        tx.commit().map_err(fail)?;
        if let Some(ids)=created_ids.as_object_mut(){
            for (client,id) in staged_ids{ids.insert(client,Value::String(id));}
        }
        Ok(json!({"accountId":account,"oldState":old,"newState":new,"created":map_out(created),
            "updated":map_out(updated),"destroyed":if destroyed.is_empty(){Value::Null}else{json!(destroyed)},
            "notCreated":map_out(not_created),"notUpdated":map_out(not_updated),"notDestroyed":map_out(not_destroyed)}))
    }
}

pub struct DetachedIdentityMount<B>{user:String,account:String,lease:super::RunnerLease,owned:Mutex<B>}
impl<B:IdentityCommands> DetachedIdentityMount<B>{
    pub fn new(user:String,account:String,lease:super::RunnerLease,owned:B)->Self{
        Self{user,account,lease,owned:Mutex::new(owned)}
    }
}
impl<B:IdentityCommands> super::keyword_mount::DetachedMutationMount for DetachedIdentityMount<B>{
    fn user(&self)->&str{&self.user}
    fn account(&self)->&str{&self.account}
    fn lease(&self)->&super::RunnerLease{&self.lease}
    fn accepts(&self,method:&str)->bool{method=="Identity/set"}
    fn invoke(&self,args:&Value,ids:&mut Value)->Result<Value,Value>{
        self.owned.lock().map_err(|_|problem("serverFail"))?.set(&self.account,args,ids)
    }
}
