//! Native legacy IMAP account endpoint preparation. Only a separately opted-in
//! owned launcher may decrypt named credentials. HTTP input cannot create an
//! upstream profile or choose a host here.
use crate::{go_keyring::{LegacyKeyring,Purpose},legacy_rotation::AssociatedData};
use rusqlite::{Connection,OptionalExtension,params};
use std::{net::IpAddr,time::Duration};
use zeroize::Zeroizing;

pub(crate) const TIMEOUT:Duration=Duration::from_secs(30);
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Security{ImplicitTls,StartTls}
#[derive(Debug,thiserror::Error,PartialEq,Eq)]
pub enum ProviderError{
    #[error("Rust external providers are not enabled")]
    Disabled,
    #[error("legacy account is not owned, enabled, or available")]
    Account,
    #[error("old provider configuration needs a separately supported path")]
    Unsupported,
    #[error("unsafe or invalid provider address")]
    Address,
    #[error("the provider's stored credentials are unavailable")]
    Key,
    #[error("provider account operation is busy")]
    Busy,
    #[error("provider transport unavailable")]
    Transport,
    #[error("provider protocol reply could not be validated")]
    Protocol,
    #[error("provider authentication was declined")]
    Authentication,
    #[error("upstream has authenticated but the mailbox is not yet connected")]
    NotConnected,
    #[error("provider declined authentication or a command")]
    Rejected,
    #[error("provider outcome was not acknowledged; do not automatically replay")]
    Uncertain,
}
pub struct Endpoint{
    pub(crate) host:String,pub(crate) port:u16,pub(crate) security:Security,
    pub(crate) username:String,pub(crate) password:Zeroizing<Vec<u8>>,
    pub(crate) private_addresses:bool,
}
pub struct ImapProfile{pub(crate) imap:Endpoint,pub(crate) smtp:Option<Endpoint>}
/// An explicit opt-in is mandatory. None of the candidate HTTP/CLI paths
/// currently grant this capability automatically from a saved row or cookie.
pub struct ProviderPermit{account:String,actor:String}
impl ProviderPermit{
    pub(crate) fn own(
        db:&Connection,explicit:bool,actor:&str,account:&str,
    )->Result<Self,ProviderError>{
        if !explicit{return Err(ProviderError::Disabled);}
        if !crate::mailindex::Index::valid_id(account)||actor.is_empty(){return Err(ProviderError::Account);}
        let visible:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM upstreams a JOIN users u ON u.id=a.user_id
            WHERE a.public_id=? AND u.public_id=? AND a.paused=0 AND u.disabled=0)",
            params![account,actor],|r|r.get(0)).map_err(|_|ProviderError::Account)?;
        if !visible{return Err(ProviderError::Account);}
        Ok(Self{account:account.into(),actor:actor.into()})
    }
}
fn security(s:&str)->Result<Security,ProviderError>{
    match s{
        "tls"=>Ok(Security::ImplicitTls),
        "starttls"=>Ok(Security::StartTls),
        // Never put real credentials onto an unencrypted connection. An
        // explicit legacy plaintext mode is not migrated into this candidate.
        _=>Err(ProviderError::Unsupported),
    }
}
fn hostname(s:&str)->bool{
    !s.is_empty()&&s.len()<=253&&(s.parse::<IpAddr>().is_ok()||s.split('.').all(|label|{
        !label.is_empty()&&label.len()<=63&&!label.starts_with('-')&&!label.ends_with('-')&&
            label.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')
    }))
}
fn endpoint(host:String,port:i64,tls:&str,user:String,password:Zeroizing<Vec<u8>>,private_addresses:bool)
    ->Result<Endpoint,ProviderError>{
    let host=host.trim().trim_end_matches('.').to_ascii_lowercase();
    if !hostname(&host)||user.is_empty()||user.len()>254||user.chars().any(char::is_control)||
        password.is_empty()||password.len()>1024||password.iter().any(|b|matches!(b,&0|&b'\r'|&b'\n')){
        return Err(ProviderError::Address);
    }
    let port=u16::try_from(port).ok().filter(|p|*p!=0).ok_or(ProviderError::Address)?;
    Ok(Endpoint{host,port,security:security(tls)?,username:user,password,private_addresses})
}
fn open(ring:&LegacyKeyring,account:&str,col:&str,cipher:&str)->Result<Zeroizing<Vec<u8>>,ProviderError>{
    ring.open(Purpose::UpstreamSecret,&AssociatedData{table:"upstreams",row:account,column:col},cipher)
        .map_err(|_|ProviderError::Key)
}
pub(crate) fn imap_profile(
    db:&Connection,ring:&LegacyKeyring,permit:&ProviderPermit,
)->Result<ImapProfile,ProviderError>{
    let row=db.query_row("SELECT a.kind,a.proxy_mode,
        coalesce(a.imap_host,''),coalesce(a.imap_port,0),coalesce(a.imap_tls,''),coalesce(a.imap_username,''),
        coalesce(a.password_sealed,''),coalesce(a.smtp_host,''),coalesce(a.smtp_port,0),
        coalesce(a.smtp_tls,''),coalesce(a.smtp_username,''),coalesce(a.smtp_password_sealed,'')
        FROM upstreams a JOIN users u ON u.id=a.user_id
        WHERE a.public_id=? AND u.public_id=? AND a.paused=0 AND u.disabled=0",
        params![permit.account,permit.actor],|r|Ok((
            r.get::<_,String>(0)?,r.get::<_,String>(1)?,
            r.get::<_,String>(2)?,r.get::<_,i64>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?,r.get::<_,String>(6)?,
            r.get::<_,String>(7)?,r.get::<_,i64>(8)?,r.get::<_,String>(9)?,r.get::<_,String>(10)?,r.get::<_,String>(11)?)))
        .optional().map_err(|_|ProviderError::Account)?;
    let Some((kind,proxy,ih,ip,it,iu,ic,sh,sp,st,su,sc))=row else{return Err(ProviderError::Account);};
    if kind!="imap"{return Err(ProviderError::Unsupported);}
    check_proxy(db,&proxy)?;
    let private_addresses:Option<String>=db.query_row("SELECT value FROM settings WHERE key='security.allow_private_networks'",
        [],|r|r.get(0)).optional().map_err(|_|ProviderError::Account)?;
    let allow_private=private_addresses.as_deref()==Some("true");
    let smtp=if sh.is_empty(){None}else{
        let user=if su.is_empty(){iu.clone()}else{su};
        let auth=if sc.is_empty(){open(ring,&permit.account,"password_sealed",&ic)?}
            else{open(ring,&permit.account,"smtp_password_sealed",&sc)?};
        Some(endpoint(sh,sp,&st,user,auth,allow_private)?)
    };
    let auth=open(ring,&permit.account,"password_sealed",&ic)?;
    Ok(ImapProfile{imap:endpoint(ih,ip,&it,iu,auth,allow_private)?,smtp})
}

pub(crate) fn safe_addr(ip:IpAddr,allow_private:bool)->bool{
    if ip.is_multicast()||ip.is_unspecified(){return false;}
    if allow_private{return true;}
    match ip.to_canonical(){
        IpAddr::V4(v)=>{
            let [a,b,c,_]=v.octets();
            !v.is_loopback()&&!v.is_private()&&!v.is_link_local()&&!v.is_broadcast()&&!v.is_documentation()
                &&a!=0&&a<224&&!(a==100&&(64..=127).contains(&b))&&!(a==198&&(b==18||b==19))
                &&!(a==192&&b==0&&c==0)
        }
        IpAddr::V6(v)=>!v.is_loopback()&&!v.is_unicast_link_local()&&!v.is_unique_local()&&
            (v.segments()[0]&0xe000)==0x2000&&!(v.segments()[0]==0x2001&&v.segments()[1]==0x0db8),
    }
}

/// The legacy Microsoft provider speaks Outlook/Exchange IMAP + SMTP using
/// OAuth. Never send an Outlook bearer to an arbitrary saved mail hostname.
pub(super) fn microsoft_profile(db:&Connection,permit:&ProviderPermit)->Result<ImapProfile,ProviderError>{
    let (proxy,email,ih,ip,it,iu,sh,sp,st,su):(String,String,String,i64,String,String,String,i64,String,String)=db.query_row(
        "SELECT a.proxy_mode,a.email,coalesce(a.imap_host,''),coalesce(a.imap_port,0),coalesce(a.imap_tls,''),
            coalesce(a.imap_username,''),coalesce(a.smtp_host,''),coalesce(a.smtp_port,0),coalesce(a.smtp_tls,''),coalesce(a.smtp_username,'')
            FROM upstreams a JOIN users u ON u.id=a.user_id WHERE a.public_id=? AND u.public_id=?
            AND a.kind='microsoft' AND a.paused=0 AND u.disabled=0",
        params![permit.account,permit.actor],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,
            r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?))).optional().map_err(|_|ProviderError::Account)?
        .ok_or(ProviderError::Account)?;
    check_proxy(db,&proxy)?;
    let iuser=if iu.is_empty(){email}else{iu};
    let suser=if su.is_empty(){iuser.clone()}else{su};
    let allowed_user=|s:&str|!s.is_empty()&&s.len()<=254&&!s.chars().any(char::is_control);
    if !allowed_user(&iuser)||!allowed_user(&suser)||
        !ih.is_empty()&&!ih.eq_ignore_ascii_case("outlook.office365.com")||!matches!(ip,0|993)||
        !it.is_empty()&&it!="tls"||!matches!(sp,0|587)||!st.is_empty()&&st!="starttls"{
        return Err(ProviderError::Unsupported);
    }
    let smtp_host=if sh.is_empty(){"smtp.office365.com".to_owned()}else{sh.to_ascii_lowercase()};
    if !matches!(smtp_host.as_str(),"smtp.office365.com"|"smtp-mail.outlook.com"){return Err(ProviderError::Unsupported);}
    Ok(ImapProfile{
        imap:Endpoint{host:"outlook.office365.com".into(),port:993,security:Security::ImplicitTls,
            username:iuser,password:Zeroizing::new(Vec::new()),private_addresses:false},
        smtp:Some(Endpoint{host:smtp_host,port:587,security:Security::StartTls,
            username:suser,password:Zeroizing::new(Vec::new()),private_addresses:false}),
    })
}
pub(super) fn owned_kind(db:&Connection,permit:&ProviderPermit)->Result<String,ProviderError>{
    db.query_row("SELECT a.kind FROM upstreams a JOIN users u ON u.id=a.user_id
        WHERE a.public_id=? AND u.public_id=? AND a.paused=0 AND u.disabled=0",
        params![permit.account,permit.actor],|r|r.get(0)).optional()
        .map_err(|_|ProviderError::Protocol)?.ok_or(ProviderError::Account)
}
fn check_proxy(db:&Connection,proxy:&str)->Result<(),ProviderError>{
    if !matches!(proxy,"none"|"follow"){return Err(ProviderError::Unsupported);}
    if proxy=="follow"{
        let configured:Option<String>=db.query_row("SELECT value FROM settings WHERE key='proxy.default'",[],|r|r.get(0))
            .optional().map_err(|_|ProviderError::Protocol)?;
        if configured.as_deref().is_some_and(|v|!v.is_empty()&&v!="\"\""&&v!="null"){
            return Err(ProviderError::Unsupported);
        }
    }
    Ok(())
}

pub(super) fn gmail_profile(db:&Connection,permit:&ProviderPermit)->Result<ImapProfile,ProviderError>{
    let (proxy,email,host,port,tls,user):(String,String,String,i64,String,String)=db.query_row(
        "SELECT a.proxy_mode,a.email,coalesce(a.imap_host,''),coalesce(a.imap_port,0),coalesce(a.imap_tls,''),
            coalesce(a.imap_username,'') FROM upstreams a JOIN users u ON u.id=a.user_id
            WHERE a.public_id=? AND u.public_id=? AND a.kind='gmail' AND a.paused=0 AND u.disabled=0",
        params![permit.account,permit.actor],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?)))
        .optional().map_err(|_|ProviderError::Protocol)?.ok_or(ProviderError::Account)?;
    check_proxy(db,&proxy)?;
    let account=if user.is_empty(){email}else{user};
    if account.is_empty()||account.len()>254||account.chars().any(char::is_control)
        ||!host.is_empty()&&!host.eq_ignore_ascii_case("imap.gmail.com")||!matches!(port,0|993)
        ||!tls.is_empty()&&tls!="tls"{return Err(ProviderError::Unsupported);}
    Ok(ImapProfile{imap:Endpoint{host:"imap.gmail.com".into(),port:993,security:Security::ImplicitTls,
        username:account,password:Zeroizing::new(Vec::new()),private_addresses:false},smtp:None})
}
