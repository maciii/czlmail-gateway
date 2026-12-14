//! The legacy Gmail topology: hidden All Mail + real Trash/Spam, with every
//! visible label represented as a virtual mailbox. No mutation at Google.
use super::{ProviderError as Error,imap_wire::RemoteFolder,native_append::{id,state_frame,States}};
use chrono::{DateTime,Utc};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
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
    if keys.len()!=roster.len(){return Err(Error::Unsupported);}
    let vanished=indexed.iter().filter_map(|(key,row)|(!keys.contains(key)).then_some(*row)).collect::<Vec<_>>();
    if vanished.iter().any(|r|!ready||!r.virtual_row||r.label.is_empty()||r.label.starts_with('\\')||!r.role.is_empty()){
        return Err(Error::Unsupported);
    }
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
    if !vanished.is_empty(){
        drop_labels(&tx,&vanished,&ids["virtual-archive"],&ids["role:all"],&mut records)?;
        let mut seen=BTreeSet::new();
        records.retain(|(kind,id,_)|seen.insert((*kind,id.clone())));
    }
    let changes=if ready&&!records.is_empty(){state_frame(&tx,generation,seq,records,&at).map_err(db)?}
        else{States::new()};
    tx.commit().map_err(db)?;
    Ok(ResultSet{physical,changes})
}

pub(super) struct VirtualLabel{pub id:String,pub label:String,pub parent:String,pub name:String}
pub(super) fn user_label(dbx:&Connection,id:&str)->Result<VirtualLabel,Error>{
    let found=dbx.query_row("SELECT id,label,parent_id,name FROM mailboxes
        WHERE id=? AND virtual=1 AND hidden=0 AND role='' AND label<>''",
        [id],|r|Ok(VirtualLabel{id:r.get(0)?,label:r.get(1)?,parent:r.get(2)?,name:r.get(3)?}))
        .optional().map_err(db)?.ok_or(Error::Account)?;
    if (found.label.starts_with('\\')||found.label.starts_with('^')){return Err(Error::Rejected);}
    Ok(found)
}
pub(super) fn user_path(dbx:&Connection,parent:&str,leaf:&str)->Result<String,Error>{
    if leaf.is_empty()||leaf.chars().count()>490||leaf.contains('/')||(leaf.starts_with('\\')||leaf.starts_with('^'))
        ||leaf.chars().any(char::is_control){return Err(Error::Rejected);}
    if parent.is_empty(){return Ok(leaf.into());}
    let folder=user_label(dbx,parent)?;
    let full=folder.label+"/"+leaf;
    if full.len()>1024{return Err(Error::Rejected);}
    Ok(full)
}
pub(super) struct Rename{pub id:String,pub before:String,pub after:String,pub previous_parent:String}
pub(super) fn label_rename_plan(dbx:&Connection,source:&VirtualLabel,destination:&str)->Result<Vec<Rename>,Error>{
    let stem=source.label.clone()+"/";
    if destination.starts_with(&stem){return Err(Error::Rejected);}
    let found=old(dbx)?;
    let plan=found.iter().filter_map(|row|{
        if row.id==source.id || row.virtual_row&&!row.label.is_empty()&&row.label.starts_with(&stem){
            Some(Rename{id:row.id.clone(),before:row.label.clone(),after:destination.to_owned()+&row.label[source.label.len()..],
                previous_parent:row.parent.clone()})
        }else{None}
    }).collect::<Vec<_>>();
    if plan.is_empty()||plan.len()>100||plan.iter().any(|x|found.iter().any(|b|b.name==x.after)){
        return Err(Error::Rejected);
    }
    Ok(plan)
}
pub(super) fn renamed_labels(dbx:&mut Connection,root:&str,parent:&str,plan:&[Rename],now:DateTime<Utc>)->Result<States,Error>{
    let tx=dbx.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
    if !parent.is_empty(){user_label(&tx,parent)?;}
    let (generation,seq)=tx.query_row("SELECT generation,seq FROM index_meta WHERE id=1 AND ready=1",
        [],|r|Ok((r.get(0)?,r.get(1)?))).map_err(db)?;
    let at=clock(now);
    let mut records=Vec::new();
    for row in plan{
        let previous=user_label(&tx,&row.id)?;
        if previous.label!=row.before||previous.parent!=row.previous_parent{return Err(Error::Uncertain);}
        let parent=if row.id==root{parent}else{row.previous_parent.as_str()};
        if tx.execute("UPDATE mailboxes SET label=?1,name=?1,parent_id=?2,changed_at=?3
            WHERE id=?4 AND label=?5 AND NOT EXISTS(SELECT 1 FROM mailboxes WHERE name=?1)",
            params![row.after,parent,at,row.id,row.before]).map_err(db)?!=1{return Err(Error::Uncertain);}
        records.push(("Mailbox",row.id.clone(),"updated"));
    }
    let states=state_frame(&tx,generation,seq,records,&at).map_err(db)?;
    tx.commit().map_err(db)?;
    Ok(states)
}
fn drop_labels(tx:&rusqlite::Transaction<'_>,removed:&[&IndexFolder],archive:&str,all:&str,
    records:&mut Vec<(&'static str,String,&'static str)>,
)->Result<(),Error>{
    let mut affected=BTreeMap::new();
    for row in removed{
        let mut q=tx.prepare("SELECT m.email_id,m.uid FROM memberships m
            JOIN memberships p ON m.email_id=p.email_id AND p.mailbox_id=? AND p.uid=m.uid
            WHERE m.mailbox_id=? ORDER BY m.email_id LIMIT 20001").map_err(db)?;
        let placed=q.query_map(params![all,row.id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,u32>(1)?)))
            .map_err(db)?.collect::<rusqlite::Result<Vec<_>>>().map_err(db)?;
        let count:i64=tx.query_row("SELECT count(*) FROM memberships WHERE mailbox_id=?",[&row.id],|r|r.get(0)).map_err(db)?;
        if count!=placed.len() as i64||placed.len()>20_000{return Err(Error::Unsupported);}
        affected.extend(placed);
        tx.execute("DELETE FROM memberships WHERE mailbox_id=?",[&row.id]).map_err(db)?;
        if tx.execute("DELETE FROM mailboxes WHERE id=? AND virtual=1 AND label=?",
            params![row.id,row.label]).map_err(db)?!=1{return Err(Error::Protocol);}
        records.push(("Mailbox",row.id.clone(),"destroyed"));
    }
    let mut added_archive=false;
    for (id,uid) in affected{
        let has:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM memberships m JOIN mailboxes b ON m.mailbox_id=b.id
            WHERE m.email_id=? AND b.virtual=1)",[&id],|r|r.get(0)).map_err(db)?;
        if !has{
            if tx.execute("INSERT INTO memberships(mailbox_id,uid,email_id,mod_seq) VALUES(?,?,?,0)",
                params![archive,uid,id]).map_err(db)?!=1{return Err(Error::Protocol);}
            added_archive=true;
        }
        records.push(("Email",id,"updated"));
    }
    if added_archive{records.push(("Mailbox",archive.into(),"counts"));}
    Ok(())
}
