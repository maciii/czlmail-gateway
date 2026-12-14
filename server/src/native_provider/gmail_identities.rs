//! Import an authoritative Gmail send-as roster into the existing Go identity projection.
//! Only the existing account-linked OAuth grant may read this roster. No Gmail settings
//! writes, new scopes, provider grants, or authorization are performed by this module.
use super::{ProviderError as Error,NativeAccount,oauth_https::SendAs};
use chrono::{DateTime,Utc};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},time::{Duration,Instant}};

pub(super) struct Catalogue{db:Connection,user:String,account:String,next:Option<Instant>}
impl Catalogue{
    pub(super) fn owned(db:Connection,user:&str,account:&str)->Self{
        Self{db,user:user.to_owned(),account:account.to_owned(),next:None}
    }

    pub(super) fn refresh_primary(&mut self,now:DateTime<Utc>)->Result<Option<String>,Error>{
        let when=Instant::now();
        if self.next.is_some_and(|next|when<next){return Ok(None);}
        self.next=Some(when+Duration::from_secs(60));
        let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
        let address:String=tx.query_row("SELECT a.email FROM upstreams a JOIN users u ON u.id=a.user_id
            WHERE a.public_id=? AND a.kind IN ('imap','microsoft') AND a.paused=0 AND u.public_id=? AND u.disabled=0",
            params![self.account,self.user],|r|r.get(0)).map_err(db)?;
        let address=email(&address).ok_or(Error::Account)?;
        let prior=tx.query_row("SELECT public_id,email FROM identities WHERE account_id=? AND source='primary' ORDER BY id LIMIT 1",
            [&self.account],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).optional().map_err(db)?;
        let at=now.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
        let (id,kind)=if let Some((id,old))=prior{
            if old.eq_ignore_ascii_case(&address){return Ok(None);}
            tx.execute("UPDATE identities SET email=?,updated_at=? WHERE account_id=? AND public_id=? AND source='primary'",
                params![address,at,self.account,id]).map_err(db)?;
            (id,"updated")
        }else{
            let id=super::new_alias_id().ok_or(Error::Key)?;
            tx.execute("INSERT INTO identities(public_id,account_id,source,provider_key,email,name,reply_to,bcc,
                text_signature,html_signature,created_at,updated_at) VALUES(?,?,'primary','',?,'','','','','',?,?)",
                params![id,self.account,address,at,at]).map_err(db)?;
            (id,"created")
        };
        tx.execute("INSERT INTO object_changes(account_id,type,object_id,kind,created_at)
            VALUES(?,'Identity',?,?,?)",params![self.account,id,kind,at]).map_err(db)?;
        let seq=tx.last_insert_rowid().to_string();
        tx.commit().map_err(db)?;
        Ok(Some(seq))
    }
    pub(super) fn learn_server_sent(&mut self)->Result<(),Error>{
        // Only replace the still-automatic mode for this exact active owner.
        // Explicit operator overrides cannot be overwritten by observation.
        self.db.execute("UPDATE upstreams SET sent_copy='server' WHERE public_id=? AND sent_copy='auto'
            AND kind IN ('imap','microsoft') AND paused=0 AND user_id IN
            (SELECT id FROM users WHERE public_id=? AND disabled=0)",params![self.account,self.user]).map_err(db)?;
        Ok(())
    }

    pub(super) fn refresh(&mut self,index:&Connection,provider:&mut NativeAccount,now:DateTime<Utc>)
        ->Result<Option<String>,Error>{
        let when=Instant::now();
        if self.next.is_some_and(|next|when<next){return Ok(None);}
        self.next=Some(when+Duration::from_secs(300));
        let list=provider.gmail_send_as()?;
        let changed=sync(&mut self.db,index,&self.user,&self.account,list,now)?;
        self.next=Some(when+Duration::from_secs(6*3600));
        Ok(changed)
    }
}
fn db(_:rusqlite::Error)->Error{Error::Protocol}
fn stable(text:&str)->String{
    let digest=Sha256::digest(text.as_bytes());
    let table=b"abcdefghijklmnopqrstuvwxyz234567";
    let (mut acc,mut bits)=(0u32,0);
    let mut out=String::from("i");
    for byte in digest{
        acc=(acc<<8)|u32::from(byte);bits+=8;
        while bits>=5{
            bits-=5;out.push(table[((acc>>bits)&31) as usize] as char);
            if out.len()==21{return out;}
        }
    }
    out
}
fn email(raw:&str)->Option<String>{
    let normalized=raw.trim().to_ascii_lowercase();
    let (left,right)=normalized.split_once('@')?;
    if normalized.len()>254||left.is_empty()||right.is_empty()||right.contains('@')
        ||!normalized.bytes().all(|b|(0x21..=0x7e).contains(&b)&&!b"<>(),;:\\\"[]".contains(&b)){
        return None;
    }
    Some(normalized)
}
fn display(index:&Connection,address:&str)->String{
    let query=(||->rusqlite::Result<_>{
        let mut q=index.prepare("SELECT from_addr FROM emails WHERE lower(from_addr) LIKE '%'||?||'%'
            AND orphaned_from='' ORDER BY received_at DESC LIMIT 20")?;
        let rows=q.query_map([address],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    })();
    for data in query.unwrap_or_default(){
        if let Ok(values)=serde_json::from_str::<Vec<serde_json::Value>>(&data){
            for v in values{
                if v["email"].as_str().is_some_and(|s|s.eq_ignore_ascii_case(address)){
                    if let Some(name)=v["name"].as_str().map(str::trim).filter(|s|!s.is_empty()&&s.len()<=256){return name.into();}
                }
            }
        }
    }
    String::new()
}
fn sync(main:&mut Connection,index:&Connection,user:&str,account:&str,list:Vec<SendAs>,now:DateTime<Utc>)
    ->Result<Option<String>,Error>{
    let tx=main.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
    let address:String=tx.query_row("SELECT a.email FROM upstreams a JOIN users u ON u.id=a.user_id
        WHERE a.public_id=? AND a.kind='gmail' AND a.paused=0 AND u.public_id=? AND u.disabled=0",
        params![account,user],|r|r.get(0)).map_err(db)?;
    let physical=email(&address).ok_or(Error::Account)?;
    let primary=list.iter().filter(|r|r.is_primary).collect::<Vec<_>>();
    if primary.len()!=1||email(&primary[0].send_as_email).as_deref()!=Some(physical.as_str()){return Err(Error::Account);}
    let mut eligible=BTreeMap::new();
    for row in list{
        if !row.is_primary&&row.verification_status!="accepted"{continue;}
        let Some(addr)=email(&row.send_as_email)else{continue;};
        let key=stable(&addr);
        eligible.entry(key).or_insert((addr,row));
    }
    if !eligible.contains_key(&stable(&physical)){return Err(Error::Account);}
    let have={
        let mut q=tx.prepare("SELECT coalesce(nullif(provider_key,''),public_id),public_id,email,name
            FROM identities WHERE account_id=? AND source='provider' ORDER BY id LIMIT 2049").map_err(db)?;
        q.query_map([account],|r|Ok((r.get::<_,String>(0)?,(r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?))))
            .map_err(db)?.collect::<rusqlite::Result<Vec<_>>>().map_err(db)?
    };
    if have.len()>2048{return Err(Error::Unsupported);}
    let mut by=BTreeMap::new();
    for (k,v) in have{if by.insert(k,v).is_some(){return Err(Error::Unsupported);}}
    let at=now.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
    let mut changes=Vec::new();
    let mut seen=BTreeSet::new();
    for (key,(addr,row)) in eligible{
        seen.insert(key.clone());
        let name=if row.display_name.is_empty(){display(index,&addr)}else{row.display_name};
        if name.len()>256||row.signature.len()>65536{continue;}
        if let Some((id,old,saved_name))=by.get(&key){
            if *old!=addr||saved_name.is_empty()&&!name.is_empty(){
                tx.execute("UPDATE identities SET email=?,name=CASE WHEN name='' THEN ? ELSE name END,updated_at=?
                    WHERE account_id=? AND public_id=? AND source='provider'",params![addr,name,at,account,id]).map_err(db)?;
                changes.push((id.clone(),"updated"));
            }
            continue;
        }
        let id=stable(&format!("{account}/{key}"));
        let reply=if row.reply_to_address.is_empty(){String::new()}else{
            let Some(valid)=email(&row.reply_to_address)else{continue;};
            serde_json::json!([{"name":null,"email":valid}]).to_string()
        };
        tx.execute("INSERT INTO identities(public_id,account_id,source,provider_key,email,name,reply_to,bcc,
            text_signature,html_signature,created_at,updated_at) VALUES(?,?,'provider',?,?,?,?,'','',?,?,?)",
            params![id,account,key,addr,name,reply,row.signature,at,at]).map_err(db)?;
        changes.push((id,"created"));
    }
    for (key,(id,_,_)) in by{
        if !seen.contains(&key){
            tx.execute("DELETE FROM identities WHERE account_id=? AND public_id=? AND source='provider'",params![account,id]).map_err(db)?;
            changes.push((id,"destroyed"));
        }
    }
    for (id,kind) in &changes{
        tx.execute("INSERT INTO object_changes(account_id,type,object_id,kind,created_at)
            VALUES(?,'Identity',?,?,?)",params![account,id,kind,at]).map_err(db)?;
    }
    let state=if changes.is_empty(){None}else{
        let newest:i64=tx.query_row("SELECT max(seq) FROM object_changes WHERE account_id=? AND type='Identity'",
            [account],|r|r.get(0)).map_err(db)?;
        Some(newest.to_string())
    };
    tx.commit().map_err(db)?;
    Ok(state)
}
