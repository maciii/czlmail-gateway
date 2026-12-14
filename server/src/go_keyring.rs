//! Go-compatible envelope codec, compiled only in the explicit Rust keyring
//! feature. Nothing reads an environment, discovers a key, or logs secret data.
use base64::{Engine,engine::general_purpose::{STANDARD,URL_SAFE_NO_PAD}};
use ring::{aead,hkdf,rand::{SecureRandom,SystemRandom}};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
use zeroize::Zeroizing;
use chrono::{DateTime,Utc};
use crate::legacy_rotation::{AssociatedData,DetachedEnvelopeCodec,RotateError};

const KEY_LEN:usize=32;
const NONCE_LEN:usize=12;
const CHECK:&str="master_key_check";
const VERSION:&str="master_key_version";
const MARKER:&[u8]=b"czlmail-gateway master key check";
const MAX_ENVELOPE:usize=8*1024*1024;
const CHECK_AAD:AssociatedData<'static>=AssociatedData{table:"meta",row:CHECK,column:"value"};

#[derive(Clone,Copy)]
pub enum Purpose{UpstreamSecret,OAuthClient,ProxySecret,KeyCheck,PushKey}
impl Purpose{
    fn info(self)->&'static [u8]{
        match self{
            Self::UpstreamSecret=>b"czlmail-gateway/upstream-secret",
            Self::OAuthClient=>b"czlmail-gateway/oauth-client",
            Self::ProxySecret=>b"czlmail-gateway/proxy-secret",
            Self::KeyCheck=>b"czlmail-gateway/key-check",
            Self::PushKey=>b"czlmail-gateway/push-key",
        }
    }
    fn named(s:&str)->Option<Self>{
        match s{
            "upstream-secret"=>Some(Self::UpstreamSecret),"oauth-client"=>Some(Self::OAuthClient),
            "proxy-secret"=>Some(Self::ProxySecret),"key-check"=>Some(Self::KeyCheck),
            "push-key"=>Some(Self::PushKey),_=>None,
        }
    }
}

#[derive(Debug,thiserror::Error,PartialEq,Eq)]
pub enum KeyError{
    #[error("the master key is not a 32-byte legacy base64 value")]
    Shape,
    #[error("could not open the legacy sealed value")]
    Open,
    #[error("could not seal the legacy value")]
    Seal,
    #[error("the legacy catalogue key metadata is inconsistent")]
    Metadata,
    #[error("legacy keyring storage is unavailable")]
    Storage,
}
pub struct MasterKey(Zeroizing<[u8;KEY_LEN]>);
impl MasterKey{
    /// Copy the decoded 32 bytes into a zeroized allocation. Do not retain or
    /// log the caller's encoded buffer; the owning launcher controls its life.
    pub fn parse(encoded:&str)->Result<Self,KeyError>{
        let cleaned=Zeroizing::new(encoded.trim().chars().filter(|c|!matches!(c,'\r'|'\n')).collect::<String>());
        if cleaned.len()>48{return Err(KeyError::Shape);}
        let mut bytes=Zeroizing::new([0u8;KEY_LEN+2]);
        if STANDARD.decode_slice(cleaned.as_bytes(),&mut bytes[..]).or_else(|_|
            URL_SAFE_NO_PAD.decode_slice(cleaned.as_bytes(),&mut bytes[..])).ok()!=Some(KEY_LEN){
            return Err(KeyError::Shape);
        }
        let mut key=Zeroizing::new([0u8;KEY_LEN]);
        key.copy_from_slice(&bytes[..KEY_LEN]);
        Ok(Self(key))
    }
}
struct Length;
impl hkdf::KeyType for Length{fn len(&self)->usize{KEY_LEN}}
fn key(root:&MasterKey,purpose:Purpose)->Result<aead::LessSafeKey,KeyError>{
    let salt=hkdf::Salt::new(hkdf::HKDF_SHA256,&[]);
    let prk=salt.extract(&root.0[..]);
    let context=[purpose.info()];
    let okm=prk.expand(&context,Length).map_err(|_|KeyError::Open)?;
    let mut derived=Zeroizing::new([0u8;KEY_LEN]);
    okm.fill(&mut derived[..]).map_err(|_|KeyError::Open)?;
    let key=aead::UnboundKey::new(&aead::AES_256_GCM,&derived[..]).map_err(|_|KeyError::Open)?;
    Ok(aead::LessSafeKey::new(key))
}
fn exact_version(s:&str)->Option<(u32,&str)>{
    let (head,body)=s.split_once('.')?;
    let v=head.strip_prefix('v')?;
    if !v.bytes().all(|b|b.is_ascii_digit())||body.is_empty()||body.len()>MAX_ENVELOPE{return None;}
    Some((v.parse::<u32>().ok().filter(|n|*n!=0)?,body))
}
fn open_one(root:&MasterKey,version:u32,purpose:Purpose,aad:&AssociatedData<'_>,s:&str)
    ->Result<Zeroizing<Vec<u8>>,KeyError>{
    let (actual,body)=exact_version(s).ok_or(KeyError::Open)?;
    if actual!=version{return Err(KeyError::Open);}
    let mut decoded=Zeroizing::new(URL_SAFE_NO_PAD.decode(body).map_err(|_|KeyError::Open)?);
    if decoded.len()<NONCE_LEN+aead::AES_256_GCM.tag_len(){return Err(KeyError::Open);}
    let nonce=aead::Nonce::try_assume_unique_for_key(&decoded[..NONCE_LEN]).map_err(|_|KeyError::Open)?;
    let aad=aad.go_bytes();
    let mut result=Zeroizing::new(decoded.split_off(NONCE_LEN));
    let len=key(root,purpose)?.open_in_place(nonce,aead::Aad::from(aad),&mut result[..])
        .map_err(|_|KeyError::Open)?.len();
    result.truncate(len);
    Ok(result)
}
fn seal_one(root:&MasterKey,version:u32,purpose:Purpose,aad:&AssociatedData<'_>,plain:&[u8])
    ->Result<String,KeyError>{
    if version==0||plain.len()>MAX_ENVELOPE/2{return Err(KeyError::Seal);}
    let mut nonce=[0u8;NONCE_LEN];
    SystemRandom::new().fill(&mut nonce).map_err(|_|KeyError::Seal)?;
    let mut c=Zeroizing::new(plain.to_vec());
    key(root,purpose).map_err(|_|KeyError::Seal)?
        .seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(aad.go_bytes()),&mut *c).map_err(|_|KeyError::Seal)?;
    let mut body=Vec::with_capacity(c.len()+NONCE_LEN);
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&c);
    Ok(format!("v{version}.{}",URL_SAFE_NO_PAD.encode(body)))
}
fn meta(db:&Connection,key:&str)->Result<Option<String>,KeyError>{
    db.query_row("SELECT value FROM meta WHERE key=?",[key],|r|r.get(0)).optional().map_err(|_|KeyError::Storage)
}
fn marker_valid(value:&[u8])->bool{
    value.len()==MARKER.len()&&value.iter().zip(MARKER).fold(0u8,|unmatched,(a,b)|unmatched|(*a^*b))==0
}
pub struct LegacyKeyring{version:u32,root:MasterKey}
impl LegacyKeyring{
    pub fn version(&self)->u32{self.version}
    pub fn load_existing(db:&Connection,root:MasterKey)->Result<Self,KeyError>{
        let old=meta(db,VERSION)?.ok_or(KeyError::Metadata)?;
        let version=old.parse::<u32>().ok().filter(|n|*n!=0).ok_or(KeyError::Metadata)?;
        let sealed=meta(db,CHECK)?.ok_or(KeyError::Metadata)?;
        let decrypted=open_one(&root,version,Purpose::KeyCheck,&CHECK_AAD,&sealed)?;
        if !marker_valid(&decrypted){return Err(KeyError::Open);}
        Ok(Self{version,root})
    }
    /// Explicit first boot on an already created, owner-empty schema. If a
    /// partial catalogue or any old key exists, do not replace its metadata.
    pub fn initialize_empty(db:&mut Connection,root:MasterKey,now:DateTime<Utc>)->Result<Self,KeyError>{
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_|KeyError::Storage)?;
        let untouched:bool=tx.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM users)
                AND NOT EXISTS(SELECT 1 FROM upstreams)
                AND NOT EXISTS(SELECT 1 FROM push_subscriptions)
                AND NOT EXISTS(SELECT 1 FROM oauth_apps)
                AND NOT EXISTS(SELECT 1 FROM settings WHERE key='proxy.default_password' AND value!='')",
            [],|r|r.get(0)).map_err(|_|KeyError::Storage)?;
        if !untouched||meta(&tx,VERSION)?.is_some()||meta(&tx,CHECK)?.is_some(){
            return Err(KeyError::Metadata);
        }
        let sealed=seal_one(&root,1,Purpose::KeyCheck,&CHECK_AAD,MARKER)?;
        let at=now.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
        for (name,value) in [(VERSION,"1"),(CHECK,sealed.as_str())]{
            tx.execute("INSERT INTO meta(key,value,updated_at) VALUES(?,?,?)",params![name,value,at])
                .map_err(|_|KeyError::Storage)?;
        }
        tx.commit().map_err(|_|KeyError::Storage)?;
        Ok(Self{root,version:1})
    }
    pub fn open(&self,purpose:Purpose,aad:&AssociatedData<'_>,sealed:&str)->Result<Zeroizing<Vec<u8>>,KeyError>{
        open_one(&self.root,self.version,purpose,aad,sealed)
    }
    pub fn seal(&self,purpose:Purpose,aad:&AssociatedData<'_>,plain:&[u8])->Result<String,KeyError>{
        seal_one(&self.root,self.version,purpose,aad,plain)
    }
}
/// Used by the exact Go-data transaction only while a copy is stopped.
pub struct Rotation{old:MasterKey,next:MasterKey}
impl Rotation{pub fn new(old:MasterKey,next:MasterKey)->Self{Self{old,next}}}
impl DetachedEnvelopeCodec for Rotation{
    fn confirm_check(&mut self,version:u32,aad:&AssociatedData<'_>,marker:&[u8],sealed:&str)->bool{
        marker==MARKER&&open_one(&self.old,version,Purpose::KeyCheck,aad,sealed).is_ok_and(|s|marker_valid(&s))
    }
    fn reseal(&mut self,current:u32,next:u32,purpose:&str,aad:&AssociatedData<'_>,sealed:&str)->Result<String,RotateError>{
        let purpose=Purpose::named(purpose).ok_or(RotateError::Codec)?;
        let plain=open_one(&self.old,current,purpose,aad,sealed).map_err(|_|RotateError::Codec)?;
        seal_one(&self.next,next,purpose,aad,&plain).map_err(|_|RotateError::Codec)
    }
    fn next_check(&mut self,version:u32,aad:&AssociatedData<'_>,marker:&[u8])->Result<String,RotateError>{
        if marker!=MARKER{return Err(RotateError::Codec);}
        seal_one(&self.next,version,Purpose::KeyCheck,aad,marker).map_err(|_|RotateError::Codec)
    }
}

#[cfg(test)]
mod source_cases{
    use super::*;
    #[test]
    fn bound_envelope_rejects_different_account_column_and_purpose(){
        let root=MasterKey::parse("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
        let original=AssociatedData{table:"upstreams",row:"fictional-a",column:"password_sealed"};
        let second=AssociatedData{table:"upstreams",row:"fictional-b",column:"password_sealed"};
        let other=AssociatedData{table:"upstreams",row:"fictional-a",column:"smtp_password_sealed"};
        let blob=seal_one(&root,3,Purpose::UpstreamSecret,&original,b"detached fixture").unwrap();
        assert_eq!(open_one(&root,3,Purpose::UpstreamSecret,&original,&blob).unwrap().as_slice(),b"detached fixture");
        assert!(open_one(&root,3,Purpose::UpstreamSecret,&second,&blob).is_err());
        assert!(open_one(&root,3,Purpose::UpstreamSecret,&other,&blob).is_err());
        assert!(open_one(&root,3,Purpose::ProxySecret,&original,&blob).is_err());
        assert!(open_one(&root,4,Purpose::UpstreamSecret,&original,&blob).is_err());
    }
}
