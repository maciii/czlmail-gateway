//! Scoped, transport-neutral EmailSubmission/set. No SMTP/provider client is
//! created here. Only an explicitly detached owner may invoke the mounted port.
//! Sending, MIME preparation and acknowledged acceptance remain adapter work.
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Map, Value, json};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet}, sync::Mutex};

pub use super::submission_plans::SentAction;

const MAX_DRAFT: usize = 50_000_000;
const MAX_RECIPIENTS: usize = 500;

pub struct Draft {
    pub email: String,
    pub thread: String,
    pub message_id: String,
    pub bytes: Vec<u8>,
    pub from: Vec<String>,
    pub sender: Vec<String>,
    /// Header order, To then Cc then Bcc. The provider still must strip Bcc
    /// from the delivered wire copy when it is using SMTP.
    pub recipients: Vec<String>,
}

pub struct Envelope {
    pub from: String,
    pub recipients: Vec<String>,
}

pub struct Acceptance {
    pub sent_email: Option<String>,
    pub sent_thread: Option<String>,
    pub delivered_message_id: Option<String>,
}

pub enum DeliveryFailure {
    MissingDraft,
    Refused,
    Unavailable,
    Uncertain,
    Internal,
}

/// Trusted adapter for the same authorized account and original index owner.
/// Must not report acceptance from a queue receipt or retry uncertain sends.
pub trait AccountDelivery {
    fn load_draft(&mut self, id: &str) -> Result<Draft, DeliveryFailure>;
    fn uses_header_recipients(&self) -> bool;
    fn allocate_submission_id(&mut self) -> Result<String, DeliveryFailure>;
    fn deliver(&mut self, draft: &Draft, envelope: &Envelope) -> Result<Acceptance, DeliveryFailure>;
    fn now(&self) -> DateTime<Utc>;
    fn committed_state(&mut self, _state: &str) {}
    /// A durable provider fence may be cleared only after old history committed.
    fn delivery_indexed(&mut self)->bool{true}
    /// Explicit opt-in to account-owned synthetic Sent actions.
    fn supports_post_send(&self)->bool{false}
    fn provider_files_sent(&self)->bool{false}
    fn mail_state(&mut self)->Result<String,DeliveryFailure>{Err(DeliveryFailure::Unavailable)}
    fn finish_sent(&mut self,_email:&str,_action:&SentAction)->Result<(),DeliveryFailure>{
        Err(DeliveryFailure::Unavailable)
    }
}

struct Owned<D> {
    db: Connection,
    delivery: D,
    suspended: bool,
}

pub struct SubmissionWriter<D> {
    account: String,
    owner: Mutex<Owned<D>>,
}

impl<D: AccountDelivery> SubmissionWriter<D> {
    /// The supplied database must be the migration-owned copy. The adapter
    /// owns the matching account's draft/provider and must not open a path
    /// from request data.
    pub fn new(account: String, db: Connection, delivery: D) -> Self {
        Self { account, owner: Mutex::new(Owned { db, delivery, suspended:false }) }
    }

    pub(super) fn write_blocked(&self)->bool{self.owner.lock().map_or(true,|b|b.suspended)}
    pub fn set(&self, args: &Value, ids: &mut BTreeMap<String,String>) -> Result<Value,Value> {
        if args["accountId"].as_str() != Some(self.account.as_str()) {
            return Err(error("accountNotFound",""));
        }
        if !args["onSuccessUpdateEmail"].is_null()||!args["onSuccessDestroyEmail"].is_null(){
            return Err(error("unknownMethod",""));
        }
        self.set_with_followup(args,ids).map(|(primary,_)|primary)
    }
    pub(super) fn set_with_followup(&self,args:&Value,ids:&mut BTreeMap<String,String>)
        ->Result<(Value,Option<Value>),Value>{
        if args["accountId"].as_str()!=Some(self.account.as_str()){return Err(error("accountNotFound",""));}
        let mut owned=self.owner.lock().map_err(storage)?;
        run(&self.account,&mut owned,args,ids)
    }
}

fn error(kind: &str, text: &str) -> Value {
    if text.is_empty() { json!({"type":kind}) } else {json!({"type":kind,"description":text})}
}
fn storage<T>(_: T) -> Value { error("serverFail","") }
fn field(name: &str, text: &str) -> Value {
    let mut err=error("invalidProperties",text);
    err["properties"]=json!([name]);
    err
}
fn from_port(failure: DeliveryFailure) -> Value {
    match failure {
        DeliveryFailure::MissingDraft => field("emailId","The email does not exist."),
        DeliveryFailure::Refused => error("forbiddenToSend","The mail server refused the submission."),
        DeliveryFailure::Unavailable => error("serverUnavailable","The mailbox is temporarily unavailable."),
        DeliveryFailure::Uncertain => error("serverFail","Delivery could not be confirmed; do not retry automatically."),
        DeliveryFailure::Internal => error("serverFail",""),
    }
}

fn state(db: &Connection, account: &str) -> rusqlite::Result<String> {
    let n: i64 = db.query_row(
        "SELECT coalesce((SELECT max(seq) FROM object_changes WHERE account_id=?1 AND type='EmailSubmission'),
            (SELECT min_seq FROM object_change_floors WHERE account_id=?1 AND type='EmailSubmission'),0)",
        [account], |r| r.get(0),
    )?;
    Ok(n.to_string())
}
fn date(t: &DateTime<Utc>) -> String { t.to_rfc3339_opts(SecondsFormat::Secs,true) }
fn sql_date(t: &DateTime<Utc>) -> String { t.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string() }

fn covers(identities: &[String], value: &str) -> bool {
    let normalized=value.to_ascii_lowercase();
    identities.iter().any(|id| {
        id.eq_ignore_ascii_case(value) || id.strip_prefix("*@").is_some_and(|domain| {
            normalized.rsplit_once('@').is_some_and(|(_, host)| host.eq_ignore_ascii_case(domain))
        })
    })
}

fn addr(value: &str) -> bool {
    if value.len()>254 || !value.bytes().all(|b| (b'!'..=b'~').contains(&b) &&
        !b"<>(),;:\\\"[]".contains(&b)) {return false;}
    value.split_once('@').is_some_and(|(local,host)| !local.is_empty() && !host.is_empty() && !host.contains('@'))
}

fn envelope(input: &Value, draft: &Draft) -> Result<Envelope,Value> {
    let (sender,list) = if input.is_null() {
        let sender=draft.sender.first().or_else(||draft.from.first()).cloned()
            .ok_or_else(||error("forbiddenFrom","The email has no From address."))?;
        (sender,draft.recipients.clone())
    } else {
        let nonempty=|value: &Value| !value.is_null() &&
            value.as_object().is_none_or(|o|!o.is_empty());
        if nonempty(&input["mailFrom"]["parameters"]) {
            return Err(field("envelope","SMTP parameters are not supported."));
        }
        let sender=input["mailFrom"]["email"].as_str().filter(|s|addr(s))
            .ok_or_else(||field("envelope","Invalid envelope sender."))?.to_owned();
        let mut list=Vec::new();
        if let Some(recipients)=input["rcptTo"].as_array() {
            for r in recipients {
                if nonempty(&r["parameters"]) {
                    return Err(field("envelope","SMTP parameters are not supported."));
                }
                let value=r["email"].as_str().unwrap_or_default();
                if !addr(value) {
                    let mut err=error("invalidRecipients","Invalid recipient address.");
                    err["invalidRecipients"]=json!([value]);
                    return Err(err);
                }
                list.push(value.into());
            }
        } else if !input["rcptTo"].is_null() {
            return Err(field("envelope","Invalid recipient list."));
        }
        (sender,list)
    };
    if !addr(&sender) || list.iter().any(|s| !addr(s)) {
        // RFC address parsing/canonicalization belongs to the trusted
        // draft adapter; the staged path accepts ordinary addresses only.
        return Err(field("envelope","Invalid envelope address."));
    }
    let mut seen=BTreeSet::new();
    let recipients:Vec<_>=list.into_iter().filter(|s|seen.insert(s.to_ascii_lowercase())).collect();
    if recipients.is_empty() { return Err(error("noRecipients","The message has no recipients.")); }
    if recipients.len()>MAX_RECIPIENTS {
        let mut err=error("tooManyRecipients","The message has too many recipients.");
        err["maxRecipients"]=json!(MAX_RECIPIENTS);
        return Err(err);
    }
    Ok(Envelope{from:sender, recipients})
}

fn resolve<'a>(value: &'a Value, ids: &'a BTreeMap<String,String>) -> Option<&'a str> {
    let id=value.as_str()?;
    if let Some(refid)=id.strip_prefix('#') { ids.get(refid).map(String::as_str) }
    else { Some(id) }
}

fn view(id: &str, thread: &str, sent: &str, status: Value) -> Value {
    json!({"id":id,"threadId":thread,"sendAt":sent,"undoStatus":"final",
        "deliveryStatus":status,"dsnBlobIds":[],"mdnBlobIds":[]})
}

fn duplicate(db: &Connection, account: &str, draft: &Draft, hash: &str, now: &DateTime<Utc>, provider_files:bool)
    -> rusqlite::Result<Option<Value>> {
    let cut=now.checked_sub_signed(Duration::minutes(10)).ok_or(rusqlite::Error::InvalidQuery)?;
    db.query_row("SELECT public_id,thread_id,send_at,delivery_status FROM email_submissions
        WHERE account_id=?1 AND created_at>?3 AND ((email_id=?2 AND (content_hash=?4 OR (?5<>'' AND message_id=?5)))
            OR (?6 AND content_hash=?4))
        ORDER BY id DESC LIMIT 1", params![account,draft.email,sql_date(&cut),hash,draft.message_id,provider_files],
        |r| {
            let time:String=r.get(2)?;
            let canonical=crate::protocol::legacy_time(&time).ok_or(rusqlite::Error::InvalidQuery)?;
            let time=DateTime::parse_from_rfc3339(&canonical)
                .map_err(|_|rusqlite::Error::InvalidQuery)?.with_timezone(&Utc);
            let status:String=r.get(3)?;
            Ok(view(&r.get::<_,String>(0)?,&r.get::<_,String>(1)?,&date(&time),
                serde_json::from_str(&status).unwrap_or_default()))
        }
    ).optional()
}


struct Created{
    view:Value,
    /// Present only for freshly accepted and recorded deliveries. A deduped
    /// request must never refile or delete the initial message.
    fresh:Option<(String,String,bool,bool)>,
}

fn create<D: AccountDelivery>(
    account:&str, owned:&mut Owned<D>, arg:&Value, ids:&BTreeMap<String,String>,
) -> Result<Created,Value> {
    if !arg.is_object() { return Err(error("invalidProperties","The create object is not valid.")); }
    if !arg["undoStatus"].is_null() && arg["undoStatus"]!="final" {
        return Err(field("undoStatus","Delayed sending is not supported."));
    }
    if !arg["sendAt"].is_null() {
        return Err(field("sendAt","Delayed sending is not supported (maxDelayedSend is 0)."));
    }
    let email=resolve(&arg["emailId"],ids).filter(|s|!s.is_empty())
        .ok_or_else(|| field("emailId","Unknown emailId."))?;
    let identity=resolve(&arg["identityId"],ids).filter(|s|!s.is_empty())
        .ok_or_else(|| field("identityId","Unknown identityId."))?;
    let identities={
        let mut q=owned.db.prepare("SELECT public_id,email FROM identities WHERE account_id=? ORDER BY id LIMIT 5001")
            .map_err(storage)?;
        let all=q.query_map([account], |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))
            .map_err(storage)?.collect::<rusqlite::Result<Vec<_>>>().map_err(storage)?;
        if all.len()>5000 {return Err(error("requestTooLarge",""));}
        if !all.iter().any(|(id,_)| id==identity) {return Err(field("identityId","Unknown identityId."));}
        all.into_iter().map(|(_,addr)|addr).collect::<Vec<_>>()
    };
    let draft=owned.delivery.load_draft(email).map_err(from_port)?;
    if draft.email!=email {return Err(field("emailId","The email does not exist."));}
    if draft.bytes.len()>MAX_DRAFT {
        return Err(error("tooLarge","The message is larger than the gateway sends."));
    }
    let hash:String=Sha256::digest(&draft.bytes).iter().map(|b|format!("{b:02x}")).collect();
    let now=owned.delivery.now();
    let provider_files=owned.delivery.provider_files_sent();
    if let Some(prior)=duplicate(&owned.db,account,&draft,&hash,&now,provider_files).map_err(storage)? {
        return Ok(Created{view:prior,fresh:None});
    }
    if owned.suspended {return Err(error("serverFail","Delivery requires reconciliation; no repeat send."));}
    if draft.from.is_empty() {return Err(error("forbiddenFrom","The email has no From address."));}
    if draft.from.iter().chain(&draft.sender).any(|v| !covers(&identities,v)) {
        return Err(error("forbiddenFrom","The From or Sender address is not one of this account's identities."));
    }
    let env=envelope(&arg["envelope"],&draft)?;
    if !covers(&identities,&env.from) {
        return Err(error("forbiddenMailFrom","The envelope sender is not one of this account's identities."));
    }
    if owned.delivery.uses_header_recipients() {
        let derived=envelope(&Value::Null,&draft)?;
        let set=|list: &[String]| list.iter().map(|v|v.to_ascii_lowercase()).collect::<BTreeSet<_>>();
        if set(&derived.recipients)!=set(&env.recipients) {
            return Err(field("envelope","This mailbox sends to the header's recipients only."));
        }
    }
    let id=owned.delivery.allocate_submission_id().map_err(from_port)?;
    if id.len()!=21 || !id.starts_with('s') ||
        !id.bytes().skip(1).all(|v| b"abcdefghijklmnopqrstuvwxyz234567".contains(&v)) {
        return Err(error("serverFail",""));
    }
    let receipt=match owned.delivery.deliver(&draft,&env) {
        Ok(receipt)=>receipt,
        Err(DeliveryFailure::Uncertain)=>{
            owned.suspended=true;
            return Err(from_port(DeliveryFailure::Uncertain));
        }
        Err(failure)=>return Err(from_port(failure)),
    };
    let draft_id=draft.email.clone();
    let safe_sent=!provider_files||receipt.sent_email.as_ref().is_some_and(|s|!s.is_empty());
    let delivered=receipt.sent_email.filter(|s|!s.is_empty()).unwrap_or(draft.email);
    let thread=receipt.sent_thread.filter(|s|!s.is_empty()).unwrap_or(draft.thread);
    let mid=if provider_files{draft.message_id}else{
        receipt.delivered_message_id.filter(|s|!s.is_empty()).unwrap_or(draft.message_id)
    };
    let now=owned.delivery.now();
    let status=Value::Object(env.recipients.iter().map(|r| (r.clone(),
        json!({"smtpReply":"250 2.0.0 Accepted","delivered":"queued","displayed":"unknown"}))).collect());
    let values=json!({"mailFrom":{"email":env.from,"parameters":null},
        "rcptTo":env.recipients.iter().map(|e|json!({"email":e,"parameters":null})).collect::<Vec<_>>()});
    let ts=sql_date(&now);
    let written=(|| -> rusqlite::Result<()> {
        let tx=owned.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("INSERT INTO email_submissions(public_id,account_id,identity_id,email_id,thread_id,
            envelope,send_at,undo_status,delivery_status,content_hash,message_id,created_at)
            VALUES(?,?,?,?,?,?,?,'final',?,?,?,?)",
            params![id,account,identity,delivered,thread,values.to_string(),ts,status.to_string(),hash,mid,ts])?;
        tx.execute("INSERT INTO object_changes(account_id,type,object_id,kind,created_at)
            VALUES(?,'EmailSubmission',?,'created',?)",params![account,id,ts])?;
        tx.commit()
    })();
    if written.is_err() || !owned.delivery.delivery_indexed() {
        // Preserve the original "accepted but not recorded" outcome: do not
        // invite a duplicate send. This in-memory fence is not durable.
        owned.suspended=true;
    }
    Ok(Created{view:view(&id,&thread,&date(&now),status),fresh:written.is_ok().then_some((draft_id,delivered,safe_sent,provider_files))})
}

fn objects<'a>(value: &'a Value, key:&str) -> Result<Option<&'a Map<String,Value>>,Value> {
    let v=&value[key];
    if v.is_null() {Ok(None)} else {v.as_object().map(Some).ok_or_else(||error("invalidArguments","Expected an object."))}
}

fn run<D:AccountDelivery>(
    account:&str, owned:&mut Owned<D>, args:&Value, ids:&mut BTreeMap<String,String>,
) -> Result<(Value,Option<Value>),Value> {
    let create_args=objects(args,"create")?;
    let update=objects(args,"update")?;
    let destroy=match &args["destroy"] {
        Value::Null=> &[][..], Value::Array(v)=>v.as_slice(),
        _=>return Err(error("invalidArguments","Expected a destroy array.")),
    };
    let plans=super::submission_plans::plans(args)?;
    if !plans.is_empty()&&!owned.delivery.supports_post_send(){
        return Err(error("unknownMethod",""));
    }
    let count=create_args.map_or(0,Map::len)+update.map_or(0,Map::len)+destroy.len();
    if count>500 {return Err(error("requestTooLarge",""));}
    if !args["ifInState"].is_null() && !args["ifInState"].is_string() {
        return Err(error("invalidArguments","Expected ifInState string."));
    }
    let old=state(&owned.db,account).map_err(storage)?;
    if args["ifInState"].as_str().is_some_and(|v|v!=old.as_str()) {
        return Err(error("stateMismatch",""));
    }

    let mut made=Map::new();
    let mut refused_create=Map::new();
    let mut changed=Map::new();
    let mut refused_update=Map::new();
    let mut deleted=Vec::new();
    let mut refused_delete=Map::new();
    let mut followups=Vec::new();
    for (cid,arg) in create_args.into_iter().flatten() {
        match create(account,owned,arg,ids) {
            Ok(created)=>{
                let sid=created.view["id"].as_str().unwrap_or_default().to_owned();
                if let Some((draft,delivered,safe_sent,provider_files))=created.fresh{
                    if let Some(plan)=plans.get(&format!("#{cid}")){
                        followups.push((if provider_files{delivered}else{draft},plan.clone(),safe_sent));
                    }else if let Some(plan)=plans.get(&sid){
                        followups.push((delivered,plan.clone(),safe_sent));
                    }
                }
                ids.insert(cid.clone(),sid);
                made.insert(cid.clone(),created.view);
            }
            Err(e)=>{refused_create.insert(cid.clone(),e);}
        }
    }
    for (id,patch) in update.into_iter().flatten() {
        let undo:Option<String>=owned.db.query_row("SELECT undo_status FROM email_submissions WHERE account_id=? AND public_id=?",
            params![account,id],|r|r.get(0)).optional().map_err(storage)?;
        let Some(undo)=undo else {refused_update.insert(id.clone(),error("notFound",""));continue;};
        let patch=if patch.is_null() {None} else {patch.as_object()};
        if patch.is_none() && !args["update"][id.as_str()].is_null() {
            refused_update.insert(id.clone(),error("invalidProperties","")); continue;
        }
        if let Some((bad,_))=patch.into_iter().flatten().find(|(k,v)| {
            k.as_str()!="undoStatus" || !v.as_str().is_some_and(|s|s=="canceled"||s==undo.as_str())
        }) {
            refused_update.insert(id.clone(),field(bad,"")); continue;
        }
        if patch.and_then(|m|m.get("undoStatus")).is_some_and(|v|v.as_str()!=Some(undo.as_str())) {
            refused_update.insert(id.clone(),error("cannotUnsend","The message has already been sent."));
        } else { changed.insert(id.clone(),Value::Null); }
    }
    for item in destroy {
        let id=item.as_str().unwrap_or_default();
        let now=sql_date(&owned.delivery.now());
        let tx=owned.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(storage)?;
        if tx.execute("DELETE FROM email_submissions WHERE account_id=? AND public_id=?",
            params![account,id]).map_err(storage)?==0 {
            refused_delete.insert(id.into(),error("notFound",""));
        } else {
            tx.execute("INSERT INTO object_changes(account_id,type,object_id,kind,created_at)
                VALUES(?,'EmailSubmission',?,'destroyed',?)",params![account,id,now]).map_err(storage)?;
            deleted.push(id);
        }
        tx.commit().map_err(storage)?;
    }
    let next=state(&owned.db,account).map_err(storage)?;
    if next!=old {owned.delivery.committed_state(&next);}

    let implicit=if followups.is_empty(){None}else{
        let initial=owned.delivery.mail_state();
        let mut result=super::submission_plans::Results::new(account,initial.as_ref().ok().cloned());
        for (email,action,safe_sent) in followups{
            let outcome=if !safe_sent{
                Err(error("serverFail","Provider accepted delivery but the Sent copy is not yet available. Do not resend."))
            }else if owned.suspended||initial.is_err(){
                Err(error("serverFail","A prior write needs reconciliation."))
            }else{
                super::submission_plans::validate(&action).and_then(|()|{
                    match owned.delivery.finish_sent(&email,&action){
                        Ok(())=>Ok(()),
                        Err(DeliveryFailure::Uncertain|DeliveryFailure::Internal)=>{
                            owned.suspended=true;
                            Err(error("serverFail","Sent filing could not be confirmed; do not repeat delivery."))
                        }
                        Err(DeliveryFailure::MissingDraft)=>Err(error("notFound","")),
                        Err(failure)=>Err(from_port(failure)),
                    }
                })
            };
            result.apply(email,&action,outcome);
        }
        let current=owned.delivery.mail_state().ok().or_else(||initial.ok());
        Some(result.response(current))
    };

    let nonempty=|map:Map<String,Value>|(!map.is_empty()).then_some(map);
    Ok((json!({"accountId":account,"oldState":old,"newState":next,"created":nonempty(made),
        "updated":nonempty(changed),"destroyed":(!deleted.is_empty()).then_some(deleted),
        "notCreated":nonempty(refused_create),"notUpdated":nonempty(refused_update),"notDestroyed":nonempty(refused_delete)}),implicit))
}
