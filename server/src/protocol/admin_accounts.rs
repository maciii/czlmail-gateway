//! Legacy admin account lifecycle over the explicitly owned main catalogue.
//! No HTTP listener is mounted here. Stored admin hashes are never JMAP-app
//! credentials. An outer native transport supplies verified client metadata.
use super::{AdminSession,AdminSessionPort,TrustedPeer,
    admission::{BasicLimiter,ProcessClock},app_password::did_match,
    basic::{Admission,BasicAdmission,VerificationOutcome},
    admin_reads::{envelope,failed,fmt_time,optional_time,rejected},
    registry::canonical,HashBudget};
use argon2::{Algorithm,Argon2,Params,Version};
use base64::{Engine,engine::general_purpose::{STANDARD_NO_PAD,URL_SAFE_NO_PAD}};
use chrono::{DateTime,Duration,Utc};
use http::{HeaderValue,Method,Request,Response,StatusCode,header};
use ring::rand::{SecureRandom,SystemRandom};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
use serde_json::{Value,json};
use sha2::{Digest,Sha256};
use std::{collections::BTreeMap,net::IpAddr,sync::{Arc,Mutex},time::Instant};
use zeroize::Zeroizing;

const MAX_REQUEST:usize=16*1024;
const MAX_COOKIES:usize=8192;
const SESSION_MAX_AGE:i64=30*86400;
const SESSION_IDLE:i64=7*86400;
const DUMMY:&str="$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
#[derive(Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
pub(crate) enum Operation{Setup,Login,Signup,Logout,Password}
pub(crate) fn operation(req:&Request<Vec<u8>>)->Option<Operation>{
    Some(match (req.method(),req.uri().path()){
        (&Method::POST,"/api/admin/setup")=>Operation::Setup,
        (&Method::POST,"/api/admin/login")=>Operation::Login,
        (&Method::POST,"/api/admin/register")=>Operation::Signup,
        (&Method::POST,"/api/admin/logout")=>Operation::Logout,
        (&Method::PUT,"/api/admin/me/password")=>Operation::Password,
        _=>return None,
    })
}
#[derive(Debug,thiserror::Error)]
#[error("owned admin account storage unavailable")]
pub struct AccountsUnavailable;
#[derive(Clone)]
pub struct AdminAccounts{
    shared:Arc<Mutex<State>>,
    secure:bool,
    hashes:HashBudget,
    login:Arc<BasicLimiter<ProcessClock>>,
    oauth_settings:Option<Arc<OAuthSettings>>,
}
struct Setup{key:[u8;32],until:DateTime<Utc>}
struct Bucket{credit:f64,at:Instant}
struct State{db:Connection,setup:Option<Setup>,counters:BTreeMap<(Operation,IpAddr),Bucket>}
struct User{
    internal:i64,public:String,email:String,name:String,role:String,hash:Zeroizing<String>,
    disabled:bool,last:Option<String>,created:Option<String>,
}
fn now()->DateTime<Utc>{std::time::SystemTime::now().into()}
fn shape(at:&DateTime<Utc>)->String{at.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string()}
fn parse(raw:&str)->Option<DateTime<Utc>>{
    let c=canonical(Some(raw))?;
    DateTime::parse_from_rfc3339(&c).ok().map(|x|x.to_utc())
}
fn hash_token(s:&str)->String{Sha256::digest(s.as_bytes()).iter().map(|b|format!("{b:02x}")).collect()}
fn random<const N:usize>()->Result<[u8;N],AccountsUnavailable>{
    let mut bytes=[0;N];
    SystemRandom::new().fill(&mut bytes).map_err(|_|AccountsUnavailable)?;
    Ok(bytes)
}
fn token()->Result<Zeroizing<String>,AccountsUnavailable>{
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(Zeroizing::new(random::<32>()?).as_slice())))
}
fn uuid(at:&DateTime<Utc>)->Result<String,AccountsUnavailable>{
    let mut raw=random::<16>()?;
    raw[..6].copy_from_slice(&at.timestamp_millis().to_be_bytes()[2..]);
    raw[6]=0x70|raw[6]&0x0f;
    raw[8]=0x80|raw[8]&0x3f;
    let hex:String=raw.iter().map(|b|format!("{b:02x}")).collect();
    Ok(format!("{}-{}-{}-{}-{}",&hex[..8],&hex[8..12],&hex[12..16],&hex[16..20],&hex[20..]))
}
fn cookie<'a>(r:&'a Request<Vec<u8>>,wanted:&str)->Option<&'a str>{
    let mut found=None;
    let mut total=0;
    for raw in r.headers().get_all(header::COOKIE){
        total+=raw.as_bytes().len();
        if total>MAX_COOKIES{return None;}
        for item in raw.to_str().ok()?.split(';'){
            if let Some((name,value))=item.trim().split_once('=')&&name==wanted{
                if found.is_some(){return None;}
                let value=value.strip_prefix('"').and_then(|v|v.strip_suffix('"')).unwrap_or(value);
                if value.len()!=43||!value.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-')){
                    return None;
                }
                found=Some(value);
            }
        }
    }
    found
}
fn cookie_header(name:&str,value:&str,secure:bool,http_only:bool,max:i64)->Result<HeaderValue,AccountsUnavailable>{
    HeaderValue::from_str(&format!("{name}={value}; Path=/; Max-Age={max}; SameSite=Lax{}{}",
        if secure{"; Secure"}else{""},if http_only{"; HttpOnly"}else{""})).map_err(|_|AccountsUnavailable)
}
fn err(status:StatusCode,code:u32,name:&str)->Response<Value>{envelope(status,code,name,json!({}))}
fn ok(data:Value)->Response<Value>{envelope(StatusCode::OK,200,"success",data)}
fn bad()->Response<Value>{err(StatusCode::BAD_REQUEST,40000,"invalid_request")}
fn rate(wait:u32)->Response<Value>{
    let mut r=err(StatusCode::TOO_MANY_REQUESTS,42900,"too_many_requests");
    r.headers_mut().insert(header::RETRY_AFTER,wait.into());
    r
}
fn password(s:&str)->bool{(10..=256).contains(&s.chars().count())}
fn email(s:&str)->Option<String>{
    let s=super::app_password::normalized_username(s);
    let (local,domain)=s.split_once('@')?;
    let dot=|p:&str|!p.is_empty()&&!p.starts_with('.')&&!p.ends_with('.')&&!p.contains("..");
    if s.len()>254||!dot(local)||!dot(domain)||
        !local.bytes().all(|b|b.is_ascii_alphanumeric()||b".!#$%&'*+-/=?^_{|}~".contains(&b))||
        !domain.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'.'||b==b'-'){return None;}
    Some(s)
}
fn user_row(row:&rusqlite::Row<'_>)->rusqlite::Result<User>{
    Ok(User{internal:row.get(0)?,public:row.get(1)?,email:row.get(2)?,name:row.get(3)?,role:row.get(4)?,
        hash:Zeroizing::new(row.get(5)?),disabled:row.get(6)?,last:row.get(7)?,created:row.get(8)?})
}
const USERS:&str="SELECT id,public_id,email,name,role,password_hash,disabled,last_login_at,created_at FROM users";
fn view(u:&User)->Result<Value,AccountsUnavailable>{
    Ok(json!({"id":u.public,"email":u.email,"name":u.name,"role":u.role,"disabled":u.disabled,
        "lastLoginAt":optional_time(u.last.clone()).map_err(|_|AccountsUnavailable)?,
        "createdAt":fmt_time(u.created.as_deref()).map_err(|_|AccountsUnavailable)?}))
}
fn new_hash(budget:&HashBudget,password:&str)->Result<String,AccountsUnavailable>{
    let salt=random::<16>()?;
    let guard=budget.acquire().map_err(|_|AccountsUnavailable)?;
    let mut output=Zeroizing::new([0u8;32]);
    let profile=Params::new(19*1024,2,1,Some(32)).map_err(|_|AccountsUnavailable)?;
    Argon2::new(Algorithm::Argon2id,Version::V0x13,profile)
        .hash_password_into(password.as_bytes(),&salt,&mut output[..]).map_err(|_|AccountsUnavailable)?;
    drop(guard);
    let mut encoded="$argon2id$v=19$m=19456,t=2,p=1$".to_owned();
    encoded.push_str(&STANDARD_NO_PAD.encode(salt));
    encoded.push('$');
    encoded.push_str(&STANDARD_NO_PAD.encode(&output[..]));
    Ok(encoded)
}
fn put_session(db:&Connection,user:i64,ip:IpAddr,agent:&str,at:&DateTime<Utc>,session:&str)
    ->Result<(),AccountsUnavailable>{
    let end=at.checked_add_signed(Duration::seconds(SESSION_MAX_AGE)).ok_or(AccountsUnavailable)?;
    let end=shape(&end);
    let stamp=shape(at);
    let mut bound=agent.len().min(256);
    while !agent.is_char_boundary(bound){bound-=1;}
    db.execute("INSERT INTO admin_sessions(token_hash,user_id,ip,user_agent,created_at,last_seen_at,expires_at)
        VALUES(?,?,?,?,?,?,?)",params![hash_token(session),user,ip.to_string(),&agent[..bound],stamp,stamp,end])
        .map_err(|_|AccountsUnavailable)?;
    db.execute("UPDATE users SET last_login_at=?,updated_at=? WHERE id=?",params![stamp,stamp,user])
        .map_err(|_|AccountsUnavailable)?;
    Ok(())
}
fn principal(db:&Connection,r:&Request<Vec<u8>>,at:&DateTime<Utc>)->Result<Option<(i64,User)>,AccountsUnavailable>{
    let Some(cookie)=cookie(r,"gw_session")else{return Ok(None);};
    let row=db.query_row("SELECT id,user_id,last_seen_at,expires_at FROM admin_sessions WHERE token_hash=?",
        [hash_token(cookie)],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?)))
        .optional().map_err(|_|AccountsUnavailable)?;
    let Some((id,user,last,expiry))=row else{return Ok(None);};
    let last=parse(&last).ok_or(AccountsUnavailable)?;
    let expiry=parse(&expiry).ok_or(AccountsUnavailable)?;
    if at>=&expiry||at.signed_duration_since(last).num_seconds()>=SESSION_IDLE{
        let _=db.execute("DELETE FROM admin_sessions WHERE id=?",[id]);
        return Ok(None);
    }
    let actor=db.query_row(&format!("{USERS} WHERE id=? AND disabled=0"),[user],user_row)
        .optional().map_err(|_|AccountsUnavailable)?;
    let Some(actor)=actor else{return Ok(None);};
    if at.signed_duration_since(last).num_seconds()>=60{
        let _=db.execute("UPDATE admin_sessions SET last_seen_at=? WHERE id=?",params![shape(at),id]);
    }
    Ok(Some((id,actor)))
}

impl AdminAccounts{
    pub(crate) fn from_owner(db:Connection,secure:bool)->Self{
        Self{shared:Arc::new(Mutex::new(State{db,setup:None,counters:BTreeMap::new()})),
            secure,hashes:HashBudget::default(),login:Arc::new(BasicLimiter::new(ProcessClock::default())),oauth_settings:None}
    }
    /// Returns a one-time owner token only while there are no users; the
    /// launcher, never a browser request, decides how to hand it to the owner.
    pub fn issue_setup(&self,at:DateTime<Utc>)->Result<Option<Zeroizing<String>>,AccountsUnavailable>{
        let mut state=self.shared.lock().map_err(|_|AccountsUnavailable)?;
        let existed:bool=state.db.query_row("SELECT EXISTS(SELECT 1 FROM users)",[],|r|r.get(0))
            .map_err(|_|AccountsUnavailable)?;
        if existed{return Ok(None);}
        let token=token()?;
        state.setup=Some(Setup{key:Sha256::digest(token.as_bytes()).into(),
            until:at.checked_add_signed(Duration::minutes(30)).ok_or(AccountsUnavailable)?});
        Ok(Some(token))
    }
    fn reply(&self,u:&User,session:&str,csrf:&str)->Result<Response<Value>,AccountsUnavailable>{
        let mut r=ok(view(u)?);
        r.headers_mut().append(header::SET_COOKIE,cookie_header("gw_session",session,self.secure,true,SESSION_MAX_AGE)?);
        r.headers_mut().append(header::SET_COOKIE,cookie_header("csrf_token",csrf,self.secure,false,SESSION_MAX_AGE)?);
        r.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store"));
        Ok(r)
    }
    pub(crate) fn route(&self,op:Operation,req:&Request<Vec<u8>>,at:DateTime<Utc>)->Response<Value>{
        self.route_inner(op,req,at).unwrap_or_else(|_|failed())
    }
    fn route_inner(&self,op:Operation,req:&Request<Vec<u8>>,at:DateTime<Utc>)
        ->Result<Response<Value>,AccountsUnavailable>{
        if req.body().len()>MAX_REQUEST{return Ok(err(StatusCode::PAYLOAD_TOO_LARGE,41300,"request_too_large"));}
        if !req.body().is_empty()&&!req.headers().get(header::CONTENT_TYPE).and_then(|v|v.to_str().ok())
            .and_then(|v|v.split(';').next()).is_some_and(|v|v.trim().eq_ignore_ascii_case("application/json")){
            return Ok(err(StatusCode::UNSUPPORTED_MEDIA_TYPE,41500,"unsupported_media_type"));
        }
        let Some(peer)=req.extensions().get::<TrustedPeer>().map(|t|t.ip())else{return Ok(rejected());};
        let input=if req.body().is_empty()&&op==Operation::Logout{json!({})}else{
            match serde_json::from_slice::<Value>(req.body()) {
                Ok(value) if value.is_object()=>value,
                _=>return Ok(bad()),
            }
        };
        let mut state=self.shared.lock().map_err(|_|AccountsUnavailable)?;
        if matches!(op,Operation::Logout|Operation::Password){
            let Some((id,actor))=principal(&state.db,req,&at)?else{return Ok(rejected());};
            if !super::admin_tasks::csrf(req){return Ok(err(StatusCode::FORBIDDEN,40300,"csrf_failed"));}
            if op==Operation::Logout{
                state.db.execute("DELETE FROM admin_sessions WHERE id=?",[id]).map_err(|_|AccountsUnavailable)?;
                let mut out=ok(json!({}));
                out.headers_mut().append(header::SET_COOKIE,cookie_header("gw_session","",self.secure,true,0)?);
                out.headers_mut().append(header::SET_COOKIE,cookie_header("csrf_token","",self.secure,false,0)?);
                return Ok(out);
            }
            let old=input["currentPassword"].as_str().filter(|s|s.len()<=1024).unwrap_or_default();
            let Some(next)=input["newPassword"].as_str().filter(|s|password(s))else{
                return Ok(err(StatusCode::BAD_REQUEST,40002,"invalid_password"));
            };
            let permit=match self.login.admit(req.extensions(),&actor.email){
                Admission::Allow(p)=>p,Admission::RetryAfter(wait)=>return Ok(rate(wait)),Admission::Reject=>return Ok(rejected()),
            };
            let valid=did_match(&self.hashes,old,&actor.hash).map_err(|_|AccountsUnavailable)?;
            if !valid{return Ok(err(StatusCode::BAD_REQUEST,40007,"wrong_password"));}
            self.login.settle(permit,VerificationOutcome::Accepted);
            let encoded=new_hash(&self.hashes,next)?;
            let tx=state.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_|AccountsUnavailable)?;
            tx.execute("UPDATE users SET password_hash=?,updated_at=? WHERE id=? AND disabled=0",
                params![encoded,shape(&at),actor.internal]).map_err(|_|AccountsUnavailable)?;
            tx.execute("DELETE FROM admin_sessions WHERE user_id=? AND id<>?",params![actor.internal,id])
                .map_err(|_|AccountsUnavailable)?;
            tx.commit().map_err(|_|AccountsUnavailable)?;
            return Ok(ok(json!({})));
        }
        let Some(email)=input["email"].as_str().and_then(email)else{
            return Ok(if op==Operation::Login{bad()}else{err(StatusCode::BAD_REQUEST,40001,"invalid_email")});
        };
        let mut pass:Zeroizing<String>=Zeroizing::new(input["password"].as_str().unwrap_or_default().to_owned());
        // Keep only the owned password material needed by the bounded verifier.
        let agent=req.headers().get(header::USER_AGENT).and_then(|h|h.to_str().ok()).unwrap_or_default();
        if op==Operation::Login{
            if pass.is_empty()||pass.len()>1024{return Ok(bad());}
            let permit=match self.login.admit(req.extensions(),&email){
                Admission::Allow(p)=>p,Admission::RetryAfter(wait)=>return Ok(rate(wait)),Admission::Reject=>return Ok(rejected()),
            };
            let actor=state.db.query_row(&format!("{USERS} WHERE email=?"),[&email],user_row)
                .optional().map_err(|_|AccountsUnavailable)?;
            let check=did_match(&self.hashes,&pass,actor.as_ref().map(|u|u.hash.as_str()).unwrap_or(DUMMY))
                .map_err(|_|AccountsUnavailable)?;
            let Some(mut actor)=actor.filter(|_|check)else{
                return Ok(err(StatusCode::UNAUTHORIZED,40101,"invalid_credentials"));
            };
            self.login.settle(permit,VerificationOutcome::Accepted);
            if actor.disabled{return Ok(err(StatusCode::UNAUTHORIZED,40102,"account_disabled"));}
            let ticket=token()?;
            let csrf=token()?;
            let tx=state.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_|AccountsUnavailable)?;
            put_session(&tx,actor.internal,peer,agent,&at,&ticket)?;
            tx.commit().map_err(|_|AccountsUnavailable)?;
            actor.last=Some(shape(&at));
            return self.reply(&actor,&ticket,&csrf);
        }
        if !password(&pass){return Ok(err(StatusCode::BAD_REQUEST,40002,"invalid_password"));}
        let fallback=email.split_once('@').map(|(user,_)|user).unwrap_or_default();
        let name=input["name"].as_str().unwrap_or_default().trim();
        let name=if name.is_empty(){fallback}else{name};
        if name.is_empty()||name.chars().count()>64{return Ok(err(StatusCode::BAD_REQUEST,40004,"invalid_name"));}
        if op==Operation::Signup{
            let registered:Option<String>=state.db.query_row("SELECT value FROM settings WHERE key='site.registration_open'",
                [],|r|r.get(0)).optional().map_err(|_|AccountsUnavailable)?;
            if registered.as_deref()!=Some("true"){
                return Ok(err(StatusCode::FORBIDDEN,40303,"registration_closed"));
            }
        }
        if let Some(secs)=limit_setup_or_signup(&mut state,op,peer)?{return Ok(rate(secs));}
        if op==Operation::Setup{
            let Some(setup)=state.setup.as_ref()else{return Ok(err(StatusCode::UNAUTHORIZED,40103,"invalid_setup_token"));};
            let presented=input["token"].as_str().filter(|s|s.len()==43).unwrap_or_default();
            let accepted=Sha256::digest(presented.as_bytes()).iter().zip(setup.key)
                .fold(0u8,|different,(a,b)|different|(*a^b))==0;
            if !accepted||at>=setup.until{return Ok(err(StatusCode::UNAUTHORIZED,40103,"invalid_setup_token"));}
        }
        let encoded=new_hash(&self.hashes,&pass)?;
        use zeroize::Zeroize;
        pass.zeroize();
        let signed=token()?;
        let csrf=token()?;
        let public=uuid(&at)?;
        let role=if op==Operation::Setup{"owner"}else{"user"};
        let stamp=shape(&at);
        let tx=state.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_|AccountsUnavailable)?;
        if op==Operation::Setup&&tx.query_row("SELECT EXISTS(SELECT 1 FROM users)",[],|r|r.get::<_,bool>(0))
            .map_err(|_|AccountsUnavailable)?{
            return Ok(err(StatusCode::CONFLICT,40901,"setup_completed"));
        }
        if tx.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE email=?)",[&email],|r|r.get::<_,bool>(0))
            .map_err(|_|AccountsUnavailable)?{
            return Ok(err(StatusCode::CONFLICT,40900,"email_taken"));
        }
        tx.execute("INSERT INTO users(public_id,email,name,password_hash,role,disabled,created_at,updated_at)
            VALUES(?,?,?,?,?,0,?,?)",params![public,email,name,encoded,role,stamp,stamp]).map_err(|_|AccountsUnavailable)?;
        let id=tx.last_insert_rowid();
        put_session(&tx,id,peer,agent,&at,&signed)?;
        let actor=tx.query_row(&format!("{USERS} WHERE id=?"),[id],user_row).map_err(|_|AccountsUnavailable)?;
        tx.commit().map_err(|_|AccountsUnavailable)?;
        if op==Operation::Setup{state.setup=None;}
        self.reply(&actor,&signed,&csrf)
    }
}
fn limit_setup_or_signup(state:&mut State,op:Operation,peer:IpAddr)->Result<Option<u32>,AccountsUnavailable>{
    let (burst,interval)=match op{Operation::Setup=>(10.0,60.0),Operation::Signup=>(5.0,600.0),_=>return Err(AccountsUnavailable)};
    let moment=Instant::now();
    if state.counters.len()>=10_000{
        state.counters.retain(|_, b|b.at.elapsed().as_secs()<6000);
        if state.counters.len()>=10_000&&!state.counters.contains_key(&(op,peer)){return Ok(Some(60));}
    }
    let bucket=state.counters.entry((op,peer)).or_insert(Bucket{credit:burst,at:moment});
    bucket.credit=(bucket.credit+moment.saturating_duration_since(bucket.at).as_secs_f64()/interval).min(burst);
    bucket.at=moment;
    if bucket.credit<1.0{return Ok(Some(((1.0-bucket.credit)*interval).ceil() as u32));}
    bucket.credit-=1.0;
    Ok(None)
}
impl AdminSessionPort for AdminAccounts{
    fn resolve(&self,r:&Request<Vec<u8>>)->AdminSession{
        let Ok(state)=self.shared.lock()else{return AdminSession::StoreFailure;};
        match principal(&state.db,r,&now()){
            Ok(Some((_,user)))=>AdminSession::VerifiedUser(user.public),
            Ok(None)=>AdminSession::Denied,
            Err(_)=>AdminSession::StoreFailure,
        }
    }
    fn refresh_csrf_cookie(&self,r:&Request<Vec<u8>>)->Option<HeaderValue>{
        if cookie(r,"csrf_token").is_some(){return None;}
        token().ok().and_then(|s|cookie_header("csrf_token",&s,self.secure,false,SESSION_MAX_AGE).ok())
    }
}


#[cfg(test)]
mod source_cases{
    use super::*;
    #[test]
    fn native_admin_setup_login_and_logout_write_the_original_session_shape(){
        let conn=Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE users(id INTEGER PRIMARY KEY, public_id TEXT, email TEXT,
            name TEXT, role TEXT, password_hash TEXT, disabled INTEGER, last_login_at TEXT,
            created_at TEXT, updated_at TEXT);
            CREATE TABLE admin_sessions(id INTEGER PRIMARY KEY, token_hash TEXT, user_id INTEGER,
            ip TEXT, user_agent TEXT, created_at TEXT, last_seen_at TEXT, expires_at TEXT);
            CREATE TABLE settings(key TEXT,value TEXT);").unwrap();
        let accounts=AdminAccounts::from_owner(conn,true);
        let at=DateTime::parse_from_rfc3339("2026-12-14T00:00:00Z").unwrap().to_utc();
        let first=accounts.issue_setup(at.clone()).unwrap().unwrap();
        let payload=json!({"token":first.as_str(),"email":"fixture@example.invalid","password":"fictitious-pw-only"});
        let make=|path:&str,body:Value|{
            let mut req=Request::post(path).header(header::CONTENT_TYPE,"application/json")
                .body(serde_json::to_vec(&body).unwrap()).unwrap();
            req.extensions_mut().insert(TrustedPeer::from_transport("192.0.2.41".parse().unwrap()));
            req
        };
        let created=accounts.route(Operation::Setup,&make("/api/admin/setup",payload),at.clone());
        assert_eq!(created.status(),StatusCode::OK);
        assert_eq!(created.body()["data"]["role"],"owner");
        let logged=accounts.route(Operation::Login,&make("/api/admin/login",
            json!({"email":"fixture@example.invalid","password":"fictitious-pw-only"})),at.clone());
        assert_eq!(logged.status(),StatusCode::OK);
        let full=logged.headers().get_all(header::SET_COOKIE).iter().map(|v|
            v.to_str().unwrap().split(';').next().unwrap()).collect::<Vec<_>>();
        let csrf=full.iter().find_map(|v|v.strip_prefix("csrf_token=")).unwrap();
        let mut logout=make("/api/admin/logout",json!({}));
        logout.headers_mut().insert(header::COOKIE,full.join("; ").parse().unwrap());
        logout.headers_mut().insert("x-csrf-token",csrf.parse().unwrap());
        let r=accounts.route(Operation::Logout,&logout,at);
        assert_eq!(r.status(),StatusCode::OK);
        let count:i64=accounts.shared.lock().unwrap().db.query_row("SELECT count(*) FROM admin_sessions",[],|r|r.get(0)).unwrap();
        assert_eq!(count,1);
    }
}
/// Device credentials use the same CSRF-protected legacy admin session and
/// app-password Argon2 format. The full token appears only in the creation
/// response. The account is never selected from a request field.
pub(crate) enum DeviceOperation<'a>{Create,Revoke(&'a str)}
pub(crate) fn device_operation(req:&Request<Vec<u8>>)->Option<DeviceOperation<'_>>{
    let path=req.uri().path();
    if req.method()==Method::POST&&path=="/api/admin/app-passwords"{return Some(DeviceOperation::Create);}
    if req.method()!=Method::DELETE{return None;}
    let id=path.strip_prefix("/api/admin/app-passwords/")?;
    if id.is_empty()||id.len()>128||!id.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'){return None;}
    Some(DeviceOperation::Revoke(id))
}
fn app_base32(bytes:&[u8])->String{
    const ALPHABET:&[u8]=b"abcdefghijklmnopqrstuvwxyz234567";
    let(mut acc,mut bits)=(0u16,0usize);
    let mut output=String::with_capacity((bytes.len()*8).div_ceil(5));
    for b in bytes{
        acc=acc<<8|u16::from(*b);
        bits+=8;
        while bits>=5{
            bits-=5;output.push(ALPHABET[((acc>>bits)&31) as usize] as char);
        }
        acc&=(1<<bits)-1;
    }
    if bits!=0{output.push(ALPHABET[((acc<<(5-bits))&31) as usize] as char);}
    output
}
fn devices_audit(db:&Connection,actor:&User,method:&str,path:&str,peer:IpAddr,at:&DateTime<Utc>)
    ->Result<(),AccountsUnavailable>{
    let id=uuid(at)?;
    db.execute("INSERT INTO audit_logs(public_id,actor_id,actor_email,method,path,params,status,code,msg,ip,trace_id,created_at)
        VALUES(?,?,?,?,?,'{}',200,200,'success',?,'',?)",
        params![id,actor.public,actor.email,method,path,peer.to_string(),shape(at)]).map_err(|_|AccountsUnavailable)?;
    Ok(())
}
impl AdminAccounts{
    pub(crate) fn route_device(&self,req:&Request<Vec<u8>>,op:DeviceOperation<'_>,at:DateTime<Utc>)
        ->(Response<Value>,Option<(String,String)>){
        self.device_inner(req,op,at).unwrap_or_else(|_|(failed(),None))
    }
    fn device_inner(&self,req:&Request<Vec<u8>>,op:DeviceOperation<'_>,at:DateTime<Utc>)
        ->Result<(Response<Value>,Option<(String,String)>),AccountsUnavailable>{
        if req.body().len()>MAX_REQUEST{return Ok((err(StatusCode::PAYLOAD_TOO_LARGE,41300,"request_too_large"),None));}
        let Some(peer)=req.extensions().get::<TrustedPeer>().map(|t|t.ip())else{return Ok((rejected(),None));};
        let mut state=self.shared.lock().map_err(|_|AccountsUnavailable)?;
        let Some((_,actor))=principal(&state.db,req,&at)?else{return Ok((rejected(),None));};
        if !super::admin_tasks::csrf(req){return Ok((err(StatusCode::FORBIDDEN,40300,"csrf_failed"),None));}
        match op{
            DeviceOperation::Create=>{
                if !req.headers().get(header::CONTENT_TYPE).and_then(|v|v.to_str().ok())
                    .and_then(|v|v.split(';').next()).is_some_and(|v|v.trim().eq_ignore_ascii_case("application/json")){
                    return Ok((err(StatusCode::UNSUPPORTED_MEDIA_TYPE,41500,"unsupported_media_type"),None));
                }
                let input=match serde_json::from_slice::<Value>(req.body()){
                    Ok(value) if value.is_object()=>value,_=>return Ok((bad(),None)),
                };
                if !input["name"].is_null()&&!input["name"].is_string(){return Ok((bad(),None));}
                let name=input["name"].as_str().unwrap_or_default().trim();
                if name.is_empty()||name.chars().count()>64{
                    return Ok((err(StatusCode::BAD_REQUEST,40004,"invalid_name"),None));
                }
                for _ in 0..3{
                    let prefix=app_base32(&random::<5>()?);
                    let prefix_view=format!("czl_{prefix}_");
                    let secret=Zeroizing::new(app_base32(&Zeroizing::new(random::<20>()?)[..]));
                    let password=Zeroizing::new(format!("{prefix_view}{}",secret.as_str()));
                    let hash=Zeroizing::new(new_hash(&self.hashes,&password)?);
                    let id=uuid(&at)?;
                    let stamp=shape(&at);
                    let tx=state.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_|AccountsUnavailable)?;
                    let rows=tx.execute("INSERT INTO app_passwords(public_id,user_id,name,prefix,hash,created_at,last_used_ip)
                        VALUES(?,?,?,?,?,?,'') ON CONFLICT(prefix) DO NOTHING",
                        params![id,actor.internal,name,prefix,hash.as_str(),stamp]).map_err(|_|AccountsUnavailable)?;
                    if rows!=1{continue;}
                    devices_audit(&tx,&actor,"POST","/api/admin/app-passwords",peer,&at)?;
                    tx.commit().map_err(|_|AccountsUnavailable)?;
                    let mut r=ok(json!({"id":id,"name":name,"prefix":prefix_view,"password":password.as_str(),
                        "createdAt":fmt_time(Some(&stamp)).map_err(|_|AccountsUnavailable)?,"lastUsedAt":null,"lastUsedIp":""}));
                    r.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store"));
                    return Ok((r,None));
                }
                Err(AccountsUnavailable)
            }
            DeviceOperation::Revoke(id)=>{
                let tx=state.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_|AccountsUnavailable)?;
                if tx.execute("DELETE FROM app_passwords WHERE public_id=? AND user_id=?",
                    params![id,actor.internal]).map_err(|_|AccountsUnavailable)?==0{
                    return Ok((err(StatusCode::NOT_FOUND,40402,"app_password_not_found"),None));
                }
                devices_audit(&tx,&actor,"DELETE",req.uri().path(),peer,&at)?;
                tx.commit().map_err(|_|AccountsUnavailable)?;
                Ok((ok(json!({})),Some((actor.public,id.to_owned()))))
            }
        }
    }
}

/// Owned management of the admin-entered Go OAuth app settings. Returning a
/// settings view never discloses the secret; only the existing keyring can
/// read the ciphertext when an authorized account refreshes.
type OAuthKeyring=std::sync::Arc<crate::go_keyring::LegacyKeyring>;
struct OAuthSettings{keys:OAuthKeyring,base:String}
#[derive(Clone,Copy)]
pub(crate) enum OAuthAppOperation<'a>{List,Put(&'a str),Delete(&'a str)}
pub(crate) fn oauth_app_operation(req:&Request<Vec<u8>>)->Option<OAuthAppOperation<'_>>{
    let path=req.uri().path();
    if req.method()==Method::GET&&path=="/api/admin/oauth-apps"{return Some(OAuthAppOperation::List);}
    let provider=path.strip_prefix("/api/admin/oauth-apps/")?;
    if provider.is_empty()||provider.len()>32||!provider.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'){return None;}
    match req.method(){&Method::PUT=>Some(OAuthAppOperation::Put(provider)),&Method::DELETE=>Some(OAuthAppOperation::Delete(provider)),_=>None}
}
#[derive(Default,serde::Deserialize)]
#[serde(rename_all="camelCase")]
struct OAuthInput{
    #[serde(default)] client_id:String,
    #[serde(default)] client_secret:Option<String>,
    #[serde(default)] tenant:String,
    #[serde(default)] secret_expires_at:Option<String>,
}
impl Drop for OAuthInput{
    fn drop(&mut self){if let Some(s)=self.client_secret.as_mut(){zeroize::Zeroize::zeroize(s);}}
}
static GOOGLE_SCOPES:&[&str]=&["https://mail.google.com/"];
static MICROSOFT_SCOPES:&[&str]=&["offline_access","openid","email","profile",
    "https://outlook.office.com/IMAP.AccessAsUser.All","https://outlook.office.com/SMTP.Send"];
fn oauth_scopes(provider:&str)->Option<&'static [&'static str]>{
    match provider{"google"=>Some(GOOGLE_SCOPES),"microsoft"=>Some(MICROSOFT_SCOPES),_=>None}
}
fn expiry(raw:&str)->Option<DateTime<Utc>>{
    DateTime::parse_from_rfc3339(raw).ok().map(|t|t.to_utc()).or_else(||
        chrono::NaiveDate::parse_from_str(raw,"%Y-%m-%d").ok()?.and_hms_opt(0,0,0).map(|t|t.and_utc()))
}
fn oauth_view(db:&Connection,provider:&str,base:&str,at:&DateTime<Utc>)->Result<Value,AccountsUnavailable>{
    let found:Option<(String,bool,String,Option<String>,Option<String>)>=db.query_row(
        "SELECT client_id,coalesce(client_secret_sealed,'')<>'',coalesce(tenant,''),secret_expires_at,updated_at
         FROM oauth_apps WHERE provider=?",[provider],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))
        .optional().map_err(|_|AccountsUnavailable)?;
    let (id,secret,tenant,expiry,updated)=found.unwrap_or_default();
    let ends=match expiry.as_deref(){None=>None,Some(value)=>Some(parse(value).ok_or(AccountsUnavailable)?)};
    let state=match ends.as_ref(){
        None=>"unknown",
        Some(end) if end<=at=>"expired",
        Some(end) if end.signed_duration_since(*at)<=Duration::days(30)=>"expiring",
        Some(_)=>"ok",
    };
    let mut v=json!({"provider":provider,"configured":!id.is_empty()&&secret,"clientId":id,"hasSecret":secret,
        "redirectUri":format!("{base}/oauth/{provider}/callback"),"scopes":oauth_scopes(provider).ok_or(AccountsUnavailable)?,
        "secretExpiresAt":optional_time(expiry).map_err(|_|AccountsUnavailable)?,
        "secretState":state,"updatedAt":optional_time(updated).map_err(|_|AccountsUnavailable)?});
    if !tenant.is_empty(){v["tenant"]=json!(tenant);}
    // No link initiating tenant-wide permissions until its callback is owned.
    Ok(v)
}
impl AdminAccounts{
    pub(crate) fn with_oauth_settings(mut self,keys:OAuthKeyring,base:&str)->Result<Self,AccountsUnavailable>{
        let base=crate::startup::origin(base.trim()).map_err(|_|AccountsUnavailable)?;
        self.oauth_settings=Some(std::sync::Arc::new(OAuthSettings{keys,base}));
        Ok(self)
    }
    pub(crate) fn route_oauth_app(&self,req:&Request<Vec<u8>>,op:OAuthAppOperation<'_>,now:DateTime<Utc>)->Response<Value>{
        self.oauth_app_inner(req,op,now).unwrap_or_else(|_|failed())
    }
    fn oauth_app_inner(&self,req:&Request<Vec<u8>>,op:OAuthAppOperation<'_>,now:DateTime<Utc>)
        ->Result<Response<Value>,AccountsUnavailable>{
        let settings=self.oauth_settings.as_ref().ok_or(AccountsUnavailable)?;
        if req.body().len()>MAX_REQUEST{return Ok(err(StatusCode::PAYLOAD_TOO_LARGE,41300,"request_too_large"));}
        let Some(peer)=req.extensions().get::<TrustedPeer>().map(|t|t.ip())else{return Ok(rejected());};
        let mut state=self.shared.lock().map_err(|_|AccountsUnavailable)?;
        let Some((_,actor))=principal(&state.db,req,&now)?else{return Ok(rejected());};
        if actor.role!="admin"{return Ok(err(StatusCode::FORBIDDEN,40300,"forbidden"));}
        if matches!(op,OAuthAppOperation::List){
            let entries=["google","microsoft"].into_iter().map(|key|oauth_view(&state.db,key,&settings.base,&now))
                .collect::<Result<Vec<_>,_>>()?;
            return Ok(ok(json!(entries)));
        }
        if !super::admin_tasks::csrf(req){return Ok(err(StatusCode::FORBIDDEN,40300,"csrf_failed"));}
        let provider=match op{OAuthAppOperation::Put(key)|OAuthAppOperation::Delete(key)=>key,
            OAuthAppOperation::List=>return Err(AccountsUnavailable)};
        if oauth_scopes(provider).is_none(){return Ok(err(StatusCode::NOT_FOUND,40432,"oauth_provider_not_found"));}
        if matches!(op,OAuthAppOperation::Delete(_)){
            let tx=state.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_|AccountsUnavailable)?;
            tx.execute("DELETE FROM oauth_apps WHERE provider=?",[provider]).map_err(|_|AccountsUnavailable)?;
            devices_audit(&tx,&actor,"DELETE",req.uri().path(),peer,&now)?;
            tx.commit().map_err(|_|AccountsUnavailable)?;
            return Ok(ok(json!({})));
        }
        if !req.headers().get(header::CONTENT_TYPE).and_then(|v|v.to_str().ok())
            .and_then(|v|v.split(';').next()).is_some_and(|v|v.trim().eq_ignore_ascii_case("application/json")){
            return Ok(err(StatusCode::UNSUPPORTED_MEDIA_TYPE,41500,"unsupported_media_type"));
        }
        let input:OAuthInput=match serde_json::from_slice(req.body()){Ok(v)=>v,Err(_)=>return Ok(bad())};
        let id=input.client_id.trim();
        if id.is_empty()||id.len()>256||id.chars().any(char::is_whitespace){
            return Ok(err(StatusCode::BAD_REQUEST,40041,"invalid_client_id"));
        }
        let tenant=input.tenant.trim();
        if tenant.len()>64||!tenant.bytes().all(|b|b.is_ascii_alphanumeric()||b".-".contains(&b)){return Ok(bad());}
        let expires=match input.secret_expires_at.as_deref(){
            None|Some("")=>None,
            Some(raw)=>match expiry(raw){
                Some(value)=>Some(shape(&value)),None=>return Ok(err(StatusCode::BAD_REQUEST,40040,"invalid_secret_expiry")),
            },
        };
        let tx=state.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_|AccountsUnavailable)?;
        let sealed=if let Some(secret)=input.client_secret.as_deref().filter(|s|!s.is_empty()){
            if secret.len()>1024||secret.as_bytes().contains(&0){return Ok(err(StatusCode::BAD_REQUEST,40038,"missing_client_secret"));}
            settings.keys.seal(crate::go_keyring::Purpose::OAuthClient,&crate::legacy_rotation::AssociatedData{
                table:"oauth_apps",row:provider,column:"client_secret_sealed",
            },secret.as_bytes()).map_err(|_|AccountsUnavailable)?
        }else{
            tx.query_row("SELECT coalesce(client_secret_sealed,'') FROM oauth_apps WHERE provider=?",
                [provider],|r|r.get::<_,String>(0)).optional().map_err(|_|AccountsUnavailable)?.unwrap_or_default()
        };
        if sealed.is_empty(){return Ok(err(StatusCode::BAD_REQUEST,40038,"missing_client_secret"));}
        let at=shape(&now);
        tx.execute("INSERT INTO oauth_apps(provider,client_id,client_secret_sealed,tenant,secret_expires_at,updated_at,updated_by)
            VALUES(?,?,?,?,?,?,?) ON CONFLICT(provider) DO UPDATE SET client_id=excluded.client_id,
            client_secret_sealed=excluded.client_secret_sealed,tenant=excluded.tenant,secret_expires_at=excluded.secret_expires_at,
            updated_at=excluded.updated_at,updated_by=excluded.updated_by",
            params![provider,id,sealed,tenant,expires,at,actor.public]).map_err(|_|AccountsUnavailable)?;
        devices_audit(&tx,&actor,"PUT",req.uri().path(),peer,&now)?;
        let response=oauth_view(&tx,provider,&settings.base,&now)?;
        tx.commit().map_err(|_|AccountsUnavailable)?;
        Ok(ok(response))
    }
}
