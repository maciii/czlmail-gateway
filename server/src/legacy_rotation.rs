//! Atomic *detached* rotation of the existing Go catalogue envelope columns.
//! No cipher, plaintext, key bytes, environment lookup or CLI activation is
//! implemented here. The supplied codec is trusted and owns synthetic keys.
use chrono::{DateTime,Utc};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};

const CHECK:&str="master_key_check";
const VERSION:&str="master_key_version";
const LIMIT:usize=20_000;
const CHECK_MARKER:&[u8]=b"czlmail-gateway master key check";
pub struct AssociatedData<'a>{
    pub table:&'a str,
    pub row:&'a str,
    pub column:&'a str,
}
impl AssociatedData<'_>{
    pub fn go_bytes(&self)->Vec<u8>{
        [self.table,self.row,self.column].join("\0").into_bytes()
    }
}
const KEY_CHECK:AssociatedData<'static>=AssociatedData{table:"meta",row:CHECK,column:"value"};
#[derive(Clone,Copy)]
struct Slot{
    table:&'static str,row:&'static str,col:&'static str,purpose:&'static str,only:&'static str,
}
const SLOTS:[Slot;8]=[
    Slot{table:"upstreams",row:"public_id",col:"password_sealed",purpose:"upstream-secret",only:"1=1"},
    Slot{table:"upstreams",row:"public_id",col:"smtp_password_sealed",purpose:"upstream-secret",only:"1=1"},
    Slot{table:"upstreams",row:"public_id",col:"oauth_token_sealed",purpose:"upstream-secret",only:"1=1"},
    Slot{table:"upstreams",row:"public_id",col:"proxy_password_sealed",purpose:"proxy-secret",only:"1=1"},
    Slot{table:"settings",row:"key",col:"value",purpose:"proxy-secret",only:"key='proxy.default_password'"},
    Slot{table:"oauth_apps",row:"provider",col:"client_secret_sealed",purpose:"oauth-client",only:"1=1"},
    Slot{table:"push_subscriptions",row:"public_id",col:"url",purpose:"push-key",only:"1=1"},
    Slot{table:"push_subscriptions",row:"public_id",col:"auth",purpose:"push-key",only:"1=1"},
];
#[derive(Debug,thiserror::Error,PartialEq,Eq)]
pub enum RotateError{
    #[error("there is no complete existing legacy key envelope")]
    NoExistingKey,
    #[error("legacy key version or envelope is invalid")]
    InvalidEnvelope,
    #[error("the old detached key did not validate")]
    WrongKey,
    #[error("detached codec could not rewrap an envelope")]
    Codec,
    #[error("atomic detached storage transaction failed")]
    Store,
}
/// The adapter authenticates the old version and purpose, and uses a fresh
/// nonce for every resealed record. Never implement this port with production
/// credentials or with a reversible marker outside a single isolated fixture.
pub trait DetachedEnvelopeCodec{
    fn confirm_check(&mut self,version:u32,aad:&AssociatedData<'_>,marker:&[u8],sealed:&str)->bool;
    fn reseal(&mut self,current:u32,next:u32,purpose:&str,aad:&AssociatedData<'_>,sealed:&str)
        ->Result<String,RotateError>;
    fn next_check(&mut self,version:u32,aad:&AssociatedData<'_>,marker:&[u8])
        ->Result<String,RotateError>;
}
fn stored_version(s:&str)->Option<u32>{
    let (tag,body)=s.split_once('.')?;
    let version=tag.strip_prefix('v')?;
    if version.is_empty()||!version.bytes().all(|b|b.is_ascii_digit())||body.is_empty()||
        !body.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-')){
        return None;
    }
    version.parse::<u32>().ok().filter(|v|*v!=0)
}
fn db_error(_:rusqlite::Error)->RotateError{RotateError::Store}
fn meta(db:&Connection,key:&str)->Result<Option<String>,RotateError>{
    db.query_row("SELECT value FROM meta WHERE key=?",[key],|r|r.get(0)).optional().map_err(db_error)
}
pub(crate) fn rotate(db:&mut Connection,codec:&mut impl DetachedEnvelopeCodec,now:DateTime<Utc>)
    ->Result<usize,RotateError>{
    let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_error)?;
    let version=meta(&tx,VERSION)?.ok_or(RotateError::NoExistingKey)?;
    let sealed=meta(&tx,CHECK)?.filter(|s|!s.is_empty()).ok_or(RotateError::NoExistingKey)?;
    let old=version.parse::<u32>().ok().filter(|v|*v!=0).ok_or(RotateError::InvalidEnvelope)?;
    if stored_version(&sealed)!=Some(old){return Err(RotateError::InvalidEnvelope);}
    if !codec.confirm_check(old,&KEY_CHECK,CHECK_MARKER,&sealed){return Err(RotateError::WrongKey);}
    let next=old.checked_add(1).ok_or(RotateError::InvalidEnvelope)?;
    let timestamp=now.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
    let mut count=0;
    for slot in SLOTS{
        // SQL identifiers and WHERE clauses come from this fixed migration
        // inventory, never from an HTTP request or from the codec.
        let query=format!("SELECT {},{} FROM {} WHERE ({}) AND {} IS NOT NULL AND {} != '' ORDER BY {} LIMIT {}",
            slot.row,slot.col,slot.table,slot.only,slot.col,slot.col,slot.row,LIMIT+1);
        let rows={
            let mut q=tx.prepare(&query).map_err(db_error)?;
            q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).map_err(db_error)?
                .collect::<rusqlite::Result<Vec<_>>>().map_err(db_error)?
        };
        if rows.len()>LIMIT{return Err(RotateError::Store);}
        let update=format!("UPDATE {} SET {}=?,updated_at=? WHERE {}=?",slot.table,slot.col,slot.row);
        for (row,sealed) in rows{
            if row.is_empty()||stored_version(&sealed)!=Some(old){return Err(RotateError::InvalidEnvelope);}
            let aad=AssociatedData{table:slot.table,row:&row,column:slot.col};
            let new=codec.reseal(old,next,slot.purpose,&aad,&sealed).map_err(|_|RotateError::Codec)?;
            if stored_version(&new)!=Some(next){return Err(RotateError::Codec);}
            if tx.execute(&update,params![new,timestamp,row]).map_err(db_error)?!=1{
                return Err(RotateError::Store);
            }
            count+=1;
        }
    }
    let check=codec.next_check(next,&KEY_CHECK,CHECK_MARKER).map_err(|_|RotateError::Codec)?;
    if stored_version(&check)!=Some(next){return Err(RotateError::Codec);}
    for (key,value) in [(VERSION,next.to_string()),(CHECK,check)]{
        if tx.execute("UPDATE meta SET value=?,updated_at=? WHERE key=?",params![value,timestamp,key])
            .map_err(db_error)?!=1{return Err(RotateError::Store);}
    }
    tx.commit().map_err(db_error)?;
    Ok(count)
}

#[cfg(test)]
mod tests{
    use super::*;
    struct Markers{ reject:&'static str }
    impl DetachedEnvelopeCodec for Markers{
        fn confirm_check(&mut self,version:u32,aad:&AssociatedData<'_>,marker:&[u8],_:&str)->bool{
            version==1&&aad.go_bytes()==b"meta\0master_key_check\0value"&&marker==CHECK_MARKER
        }
        fn reseal(&mut self,_:u32,next:u32,_:&str,aad:&AssociatedData<'_>,_:&str)->Result<String,RotateError>{
            if aad.column==self.reject{Err(RotateError::Codec)}else{Ok(format!("v{next}.not_ciphertext"))}
        }
        fn next_check(&mut self,version:u32,_:&AssociatedData<'_>,_:&[u8])->Result<String,RotateError>{
            Ok(format!("v{version}.test_check"))
        }
    }
    #[test]
    fn last_slot_failure_rolls_back_earlier_envelopes_and_key_version(){
        let mut db=Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE meta(key PRIMARY KEY,value,updated_at);
            INSERT INTO meta(key,value) VALUES('master_key_version','1'),('master_key_check','v1.test_check');
            CREATE TABLE upstreams(public_id,password_sealed,smtp_password_sealed,oauth_token_sealed,proxy_password_sealed,updated_at);
            INSERT INTO upstreams(public_id,password_sealed) VALUES('fake','v1.not_ciphertext');
            CREATE TABLE settings(key,value,updated_at);
            INSERT INTO settings(key,value) VALUES('proxy.default_password','v1.not_ciphertext'),('proxy.default','not-a-secret');
            CREATE TABLE oauth_apps(provider,client_secret_sealed,updated_at);
            CREATE TABLE push_subscriptions(public_id,url,auth,updated_at);
            INSERT INTO push_subscriptions(public_id,url,auth) VALUES('empty','v1.not_ciphertext','v1.not_ciphertext');").unwrap();
        let now=DateTime::parse_from_rfc3339("2026-12-14T03:00:00Z").unwrap().to_utc();
        assert_eq!(rotate(&mut db,&mut Markers{reject:"auth"},now.clone()),Err(RotateError::Codec));
        assert_eq!(meta(&db,VERSION).unwrap().as_deref(),Some("1"));
        let original:String=db.query_row("SELECT password_sealed FROM upstreams",[],|r|r.get(0)).unwrap();
        assert_eq!(original,"v1.not_ciphertext");
        assert_eq!(rotate(&mut db,&mut Markers{reject:"never"},now),Ok(4));
        assert_eq!(meta(&db,VERSION).unwrap().as_deref(),Some("2"));
        let untouched:String=db.query_row("SELECT value FROM settings WHERE key='proxy.default'",[],|r|r.get(0)).unwrap();
        assert_eq!(untouched,"not-a-secret");
    }
}
