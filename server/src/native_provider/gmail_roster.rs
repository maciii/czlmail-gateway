//! The legacy Gmail topology: hidden All Mail + real Trash/Spam, with every
//! visible label represented as a virtual mailbox. No mutation at Google.
use super::{ProviderError as Error,imap_wire::RemoteFolder,native_append::{id,state_frame,States}};
use chrono::{DateTime,Utc};
use rusqlite::{Connection,TransactionBehavior,params};
use std::collections::{BTreeMap,BTreeSet};

fn db<T>(_:T)->Error{Error::Protocol}
#[derive(Clone,Debug,Eq,PartialEq)]
pub(super) struct Folder{
    pub name:String,pub label:String,pub role:&'static str,pub delim:String,pub attrs:Vec<String>,
    pub physical:bool,pub hidden:bool,
}
pub(super) fn classify(remote:&[RemoteFolder])->Result<Vec<Folder>,Error>{
    if remote.len()>4096{return Err(Error::Unsupported);}
    let mut seen=BTreeSet::new();
    let mut out=Vec::new();
    let mut roles=BTreeSet::new();
    for f in remote{
        if !seen.insert(f.name.clone()){return Err(Error::Protocol);}
        let has=|x:&str|f.attributes.iter().any(|a|a.eq_ignore_ascii_case(x));
        let (physical,hidden,label,role)=if has("\\All"){(true,true,String::new(),"all")}
            else if has("\\Trash"){(true,false,String::new(),"trash")}
            else if has("\\Junk"){(true,false,String::new(),"junk")}
            else if f.no_select||has("\\Flagged")||has("\\Important"){continue;}
            else if f.name.eq_ignore_ascii_case("INBOX"){(false,false,"\\Inbox".into(),"inbox")}
            else if has("\\Sent"){(false,false,"\\Sent".into(),"sent")}
            else if has("\\Drafts"){(false,false,"\\Draft".into(),"drafts")}
            else{(false,false,f.name.clone(),"")};
        if !role.is_empty()&&!roles.insert(role){return Err(Error::Unsupported);}
        if physical&&f.no_select{return Err(Error::Unsupported);}
        out.push(Folder{name:f.name.clone(),label,role,delim:f.delimiter.map(String::from).unwrap_or_default(),
            attrs:f.attributes.clone(),physical,hidden});
    }
    if !["all","trash","junk","inbox"].into_iter().all(|k|roles.contains(k)){return Err(Error::Unsupported);}
    let all=out.iter().find(|f|f.role=="all").ok_or(Error::Unsupported)?;
    let archive=all.name.rsplit_once('/').filter(|(prefix,_)|!prefix.is_empty()).map_or_else(
        ||"Archive".into(),|(prefix,_)|format!("{prefix}/Archive"));
    if out.iter().any(|f|f.name==archive){return Err(Error::Unsupported);}
    out.push(Folder{name:archive,label:String::new(),role:"archive",delim:"/".into(),attrs:Vec::new(),physical:false,hidden:false});
    out.sort_by(|a,b|a.name.cmp(&b.name));
    Ok(out)
}
#[derive(PartialEq,Eq)]
struct IndexFolder{
    id:String,name:String,role:String,delim:String,label:String,parent:String,
    attrs:String,virtual_row:bool,hidden:bool,
}
fn old(dbx:&Connection)->Result<Vec<IndexFolder>,Error>{
    let mut q=dbx.prepare("SELECT id,name,role,delimiter,label,parent_id,attrs,virtual,hidden
        FROM mailboxes ORDER BY id LIMIT 4097").map_err(db)?;
    let rows=q.query_map([],|r|Ok(IndexFolder{id:r.get(0)?,name:r.get(1)?,role:r.get(2)?,delim:r.get(3)?,
        label:r.get(4)?,parent:r.get(5)?,attrs:r.get(6)?,virtual_row:r.get(7)?,hidden:r.get(8)?}))
        .map_err(db)?.collect::<rusqlite::Result<Vec<_>>>().map_err(db)?;
    if rows.len()>4096{return Err(Error::Unsupported);}
    Ok(rows)
}
fn clock(now:DateTime<Utc>)->String{now.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string()}
fn rss(f:&Folder)->String{
    if f.physical{format!("role:{}",f.role)}else if f.role=="archive"{"virtual-archive".into()}
    else{format!("label:{}",f.label)}
}
fn existing(f:&IndexFolder)->String{
    if !f.virtual_row{format!("role:{}",f.role)}
    else if f.role=="archive"&&f.label.is_empty(){"virtual-archive".into()}
    else{format!("label:{}",super::gmail_index::canonical_label(&f.label))}
}
pub(super) struct ResultSet{pub physical:Vec<(String,Folder)>,pub changes:States}
/// Update topology under the same old-index transaction. Existing physical
/// IDs do not disappear; label disappearance is handled only when the caller
/// also owns a complete All Mail round, not by this roster pre-pass.
pub(super) fn merge(dbx:&mut Connection,roster:&[Folder],now:DateTime<Utc>)->Result<ResultSet,Error>{
    let tx=dbx.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
    let (generation,seq,ready):(i64,i64,bool)=tx.query_row("SELECT generation,seq,ready FROM index_meta WHERE id=1",
        [],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(db)?;
    let old=old(&tx)?;
    let indexed=old.iter().map(|r|(existing(r),r)).collect::<BTreeMap<_,_>>();
    if indexed.len()!=old.len(){return Err(Error::Unsupported);}
    let keys=roster.iter().map(rss).collect::<BTreeSet<_>>();
    if keys.len()!=roster.len()||indexed.keys().any(|k|!keys.contains(k)){return Err(Error::Unsupported);}
    let mut ids=BTreeMap::new();
    for f in roster{
        let key=rss(f);
        let ordered=if let Some(prior)=indexed.get(&key){prior.id.clone()}else{id('m',10,16).map_err(db)?};
        ids.insert(key,ordered);
    }
    let names=roster.iter().map(|f|(f.name.as_str(),f)).collect::<BTreeMap<_,_>>();
    let mut records=Vec::new();
    let mut physical=Vec::new();
    let at=clock(now);
    for f in roster{
        let key=rss(f);
        let id=&ids[&key];
        let parent=if !f.role.is_empty()||f.delim.is_empty(){""}else{
            f.name.rsplit_once(f.delim.as_str()).and_then(|(p,_)|names.get(p)).filter(|f|!f.physical)
                .and_then(|n|ids.get(&rss(n))).map(String::as_str).unwrap_or("")
        };
        let attrs=serde_json::to_string(&f.attrs).map_err(db)?;
        let sort=super::initial_index::sort(f.role);
        if let Some(prior)=indexed.get(&key){
            if (f.physical&&prior.name!=f.name)||prior.hidden!=f.hidden||prior.virtual_row==f.physical{
                return Err(Error::Unsupported);
            }
            let visible=prior.name!=f.name||prior.role!=f.role||prior.parent!=parent;
            if visible||prior.delim!=f.delim||prior.attrs!=attrs{
                if tx.execute("UPDATE mailboxes SET name=?,role=?,parent_id=?,delimiter=?,attrs=?,sort_order=?,changed_at=?
                    WHERE id=?",params![f.name,f.role,parent,f.delim,attrs,sort,at,id]).map_err(db)?!=1{return Err(Error::Protocol);}
                if visible&&!f.hidden{records.push(("Mailbox",id.clone(),"updated"));}
            }
        }else{
            tx.execute("INSERT INTO mailboxes(id,name,delimiter,parent_id,role,attrs,no_select,subscribed,sort_order,upstream_id,
                hidden,virtual,label,uid_validity,uid_next,highest_mod_seq,messages,unseen,changed_at)
                VALUES(?,?,?,?,?,?,0,1,?,'',?,?,?,0,0,0,0,0,?)",
                params![id,f.name,f.delim,parent,f.role,attrs,sort,f.hidden,!f.physical,f.label,at]).map_err(db)?;
            if !f.hidden{records.push(("Mailbox",id.clone(),"created"));}
        }
        if f.physical{physical.push((id.clone(),f.clone()));}
    }
    let changes=if ready&&!records.is_empty(){state_frame(&tx,generation,seq,records,&at).map_err(db)?}
        else{States::new()};
    tx.commit().map_err(db)?;
    Ok(ResultSet{physical,changes})
}
