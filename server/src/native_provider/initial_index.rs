//! First native sync on a not-yet-visible Go-shaped index. Restore progress
//! from the existing physical keys; publish the first state only when every
//! listed folder has been checked against a complete provider inventory.
use super::{imap_wire::RemoteFolder,native_append::{id,Incoming,StoreMode,store_in}},
    super::ProviderError;
use chrono::{DateTime,Utc};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
use std::collections::{BTreeMap,BTreeSet};

fn storage(_:rusqlite::Error)->ProviderError{ProviderError::Protocol}
fn not_ready(db:&Connection)->Result<(),ProviderError>{
    let flag:bool=db.query_row("SELECT ready FROM index_meta WHERE id=1",[],|r|r.get(0)).map_err(storage)?;
    if flag{return Err(ProviderError::Unsupported);}
    Ok(())
}
fn at(d:&DateTime<Utc>)->String{d.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string()}
pub(super) fn role(f:&RemoteFolder)->&'static str{
    if f.name.eq_ignore_ascii_case("INBOX"){return "inbox";}
    for (attribute,role) in [("\\sent","sent"),("\\drafts","drafts"),("\\trash","trash"),
        ("\\junk","junk"),("\\archive","archive"),("\\all","all"),("\\flagged","flagged"),("\\important","important")]{
        if f.attributes.iter().any(|a|a.eq_ignore_ascii_case(attribute)){return role;}
    }
    ""
}
pub(super) fn sort(role:&str)->u8{
    match role{"inbox"=>1,"drafts"=>2,"sent"=>3,"archive"=>4,"junk"=>5,"trash"=>6,_=>10}
}
pub(crate) struct InitialFolder{
    pub public:String,pub name:String,pub no_select:bool,
}
pub(crate) fn roster(db:&mut Connection,folders:&[RemoteFolder])->Result<Vec<InitialFolder>,ProviderError>{
    if folders.is_empty()||folders.len()>4096{return Err(ProviderError::Protocol);}
    let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(storage)?;
    not_ready(&tx)?;
    let mut output=Vec::new();
    let mut ids=BTreeMap::new();
    let existing={
        let mut q=tx.prepare("SELECT id,name FROM mailboxes WHERE virtual=0").map_err(storage)?;
        q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).map_err(storage)?
            .collect::<rusqlite::Result<BTreeMap<String,String>>>().map_err(storage)?
    };
    if existing.values().any(|name|!folders.iter().any(|f|&f.name==name)){
        // Never discard an existing mailbox on a truncated or changed list.
        return Err(ProviderError::Unsupported);
    }
    for f in folders{
        if ids.contains_key(&f.name){return Err(ProviderError::Protocol);}
        let public=match existing.iter().find(|(_,name)|*name==&f.name){
            Some((id,_))=>id.clone(),None=>id('m',10,16).map_err(|_|ProviderError::Protocol)?,
        };
        let delim=f.delimiter.map(String::from).unwrap_or_default();
        let encoded=serde_json::to_string(&f.attributes).map_err(|_|ProviderError::Protocol)?;
        tx.execute("INSERT INTO mailboxes(id,name,delimiter,parent_id,role,attrs,no_select,subscribed,sort_order,
            upstream_id,hidden,virtual,label,uid_validity,uid_next,highest_mod_seq,messages,unseen)
            VALUES(?,?,?,'',?,?,?,1,?,'',0,0,'',0,0,0,0,0)
            ON CONFLICT(id) DO UPDATE SET name=excluded.name,delimiter=excluded.delimiter,role=excluded.role,
            attrs=excluded.attrs,no_select=excluded.no_select,sort_order=excluded.sort_order",
            params![public,f.name,delim,role(f),encoded,f.no_select,sort(role(f))]).map_err(storage)?;
        ids.insert(f.name.clone(),public.clone());
        output.push(InitialFolder{public,name:f.name.clone(),no_select:f.no_select});
    }
    for f in folders{
        let parent=f.delimiter.and_then(|d|f.name.rsplit_once(d)).and_then(|(parent,_)|ids.get(parent))
            .map(String::as_str).unwrap_or_default();
        tx.execute("UPDATE mailboxes SET parent_id=? WHERE id=?",params![parent,ids[&f.name]]).map_err(storage)?;
    }
    tx.commit().map_err(storage)?;
    Ok(output)
}
pub(crate) fn begin_folder(db:&mut Connection,mailbox:&str,epoch:u32)->Result<BTreeSet<u32>,ProviderError>{
    if epoch==0{return Err(ProviderError::Protocol);}
    let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(storage)?;
    not_ready(&tx)?;
    let base:u32=tx.query_row("SELECT uid_validity FROM mailboxes WHERE id=? AND virtual=0 AND no_select=0",
        [mailbox],|r|r.get(0)).map_err(storage)?;
    if base!=0&&base!=epoch{return Err(ProviderError::Unsupported);}
    tx.execute("UPDATE mailboxes SET uid_validity=? WHERE id=?",params![epoch,mailbox]).map_err(storage)?;
    let known={
        let mut q=tx.prepare("SELECT uid FROM memberships WHERE mailbox_id=? ORDER BY uid LIMIT 20001").map_err(storage)?;
        q.query_map([mailbox],|r|r.get::<_,u32>(0)).map_err(storage)?
            .collect::<rusqlite::Result<BTreeSet<_>>>().map_err(storage)?
    };
    if known.len()>20_000{return Err(ProviderError::Unsupported);}
    tx.commit().map_err(storage)?;
    Ok(known)
}
pub(crate) struct Marker{
    pub public:String,pub epoch:u32,pub next:u32,pub modseq:u64,pub known:BTreeSet<u32>,
}
pub(crate) fn publish(db:&mut Connection,complete:&[Marker],when:DateTime<Utc>)
    ->Result<BTreeMap<&'static str,String>,ProviderError>{
    let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(storage)?;
    not_ready(&tx)?;
    let total:i64=tx.query_row("SELECT count(*) FROM mailboxes WHERE no_select=0 AND virtual=0",[],|r|r.get(0)).map_err(storage)?;
    if complete.len() as i64!=total{return Err(ProviderError::Protocol);}
    let mut unique=BTreeSet::new();
    let at=at(&when);
    for folder in complete{
        if folder.epoch==0||folder.next==0||folder.modseq>i64::MAX as u64||
            !unique.insert(folder.public.clone())||folder.known.len()>20_000||
            folder.known.iter().any(|n|*n==0||*n>=folder.next){return Err(ProviderError::Protocol);}
        let covered={
            let mut q=tx.prepare("SELECT uid FROM memberships WHERE mailbox_id=? ORDER BY uid LIMIT 20001").map_err(storage)?;
            q.query_map([&folder.public],|r|r.get::<_,u32>(0)).map_err(storage)?
                .collect::<rusqlite::Result<BTreeSet<_>>>().map_err(storage)?
        };
        if covered!=folder.known{return Err(ProviderError::Unsupported);}
        if tx.execute("UPDATE mailboxes SET uid_next=?,highest_mod_seq=?,messages=?,synced_at=?,changed_at=?
            WHERE id=? AND uid_validity=? AND virtual=0 AND no_select=0",
            params![folder.next,folder.modseq,covered.len() as i64,at,at,folder.public,folder.epoch]).map_err(storage)?!=1{
            return Err(ProviderError::Protocol);
        }
    }
    let generation=tx.query_row("SELECT generation FROM index_meta WHERE id=1 AND seq=0 AND mailbox_seq=0
        AND email_seq=0 AND thread_seq=0",[],|r|r.get::<_,i64>(0)).map_err(storage)?;
    if tx.execute("UPDATE index_meta SET ready=1,updated_at=? WHERE id=1 AND ready=0",[at]).map_err(storage)?!=1{
        return Err(ProviderError::Protocol);
    }
    tx.commit().map_err(storage)?;
    Ok(["Mailbox","Email","Thread"].into_iter().map(|t|(t,format!("{generation}-0"))).collect())
}
pub(crate) fn store_initial(
    db:&mut Connection,mailbox:&str,epoch:u32,uid:u32,words:&BTreeSet<String>,modseq:u64,
    raw:super::imap_wire::RemoteMessage,now:DateTime<Utc>,
)->Result<(),ProviderError>{
    store_in(db,mailbox,epoch,uid,words,&raw.raw,raw.received,now,
        Incoming{upstream:raw.upstream_id,thread:raw.upstream_thread,modseq,mode:StoreMode::Initial,body_structure:raw.layout,attachment:raw.attachment})
        .map(|_|()).map_err(|_|ProviderError::Protocol)
}

pub(crate) fn refresh_flags(db:&mut Connection,mailbox:&str,epoch:u32,
    flags:&BTreeMap<u32,super::imap_wire::Observed>,
)->Result<(),ProviderError>{
    let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(storage)?;
    not_ready(&tx)?;
    let current:u32=tx.query_row("SELECT uid_validity FROM mailboxes WHERE id=? AND virtual=0",
        [mailbox],|r|r.get(0)).map_err(storage)?;
    if epoch!=current{return Err(ProviderError::Protocol);}
    let count:i64=tx.query_row("SELECT count(*) FROM memberships WHERE mailbox_id=?",
        [mailbox],|r|r.get(0)).map_err(storage)?;
    if count!=flags.len() as i64{return Err(ProviderError::Unsupported);}
    for (uid,remote) in flags{
        let has_uid:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM memberships WHERE mailbox_id=? AND uid=?)",
            params![mailbox,uid],|r|r.get(0)).map_err(storage)?;
        if !has_uid{return Err(ProviderError::Unsupported);}
        let words=remote.flags.iter().map(String::as_str).collect();
        crate::mailindex::keyword_tx::apply(&tx,mailbox,*uid,&words,remote.modseq).map_err(storage)?;
    }
    tx.commit().map_err(storage)
}
