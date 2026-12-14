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
    if kind!="imap"||!matches!(proxy.as_str(),"none"|"follow"){return Err(ProviderError::Unsupported);}
    if proxy=="follow"{
        let proxy:Option<String>=db.query_row("SELECT value FROM settings WHERE key='proxy.default'",
            [],|r|r.get(0)).optional().map_err(|_|ProviderError::Account)?;
        // A configured proxy must not silently be bypassed.
        if proxy.as_deref().is_some_and(|v|!v.is_empty()&&v!="\"\""&&v!="null"){
            return Err(ProviderError::Unsupported);
        }
    }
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
