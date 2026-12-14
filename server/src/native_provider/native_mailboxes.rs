//! Legacy physical mailbox writes. Remote success is not acknowledged to JMAP
//! until its exact name/epoch has been observed and the old index commits.
use super::{ProviderError,SelectPoint,imap_wire::RemoteFolder,native_append::{self,States},
    native_mutate_index::{self,Placement}};
use chrono::{DateTime,Utc};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
use std::collections::{BTreeMap,BTreeSet};
type E=ProviderError;
fn db<T>(_:T)->E{E::Protocol}
#[derive(Clone,PartialEq,Eq)]
pub(super) struct Row{
    pub id:String,pub name:String,pub delim:String,pub parent:String,pub epoch:u32,pub no_select:bool,pub role:String,
}
fn columns(r:&rusqlite::Row<'_>)->rusqlite::Result<Row>{
    Ok(Row{id:r.get(0)?,name:r.get(1)?,delim:r.get(2)?,parent:r.get(3)?,epoch:r.get(4)?,no_select:r.get(5)?,role:r.get(6)?})
}
pub(super) fn get(dbx:&Connection,id:&str)->Result<Row,E>{
    dbx.query_row("SELECT id,name,delimiter,parent_id,uid_validity,no_select,role
        FROM mailboxes WHERE id=? AND virtual=0 AND hidden=0",[id],columns)
        .optional().map_err(db)?.ok_or(E::Account)
}
fn roster(dbx:&Connection)->Result<Vec<Row>,E>{
    let mut q=dbx.prepare("SELECT id,name,delimiter,parent_id,uid_validity,no_select,role
        FROM mailboxes WHERE virtual=0 AND hidden=0 ORDER BY id LIMIT 4097").map_err(db)?;
    let rows=q.query_map([],columns).map_err(db)?.collect::<rusqlite::Result<Vec<_>>>().map_err(db)?;
    if rows.len()>4096{return Err(E::Unsupported);}
    Ok(rows)
}
fn at(when:DateTime<Utc>)->String{when.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string()}
fn rev(dbx:&Connection)->Result<(i64,i64),E>{
    dbx.query_row("SELECT generation,seq FROM index_meta WHERE id=1 AND ready=1",
        [],|r|Ok((r.get(0)?,r.get(1)?))).map_err(db)
}
pub(super) struct Location{pub full:String,pub delim:String,pub parent:Option<Row>}
pub(super) fn location(dbx:&Connection,parent:&str,name:&str,default:Option<char>)->Result<Location,E>{
    if name.is_empty()||name.chars().count()>490||name.chars().any(char::is_control)
        ||name.eq_ignore_ascii_case("INBOX"){return Err(E::Rejected);}
    let (prefix,delim,p)=if parent.is_empty(){
        (String::new(),default.map(String::from).unwrap_or_default(),None)
    }else{
        let p=get(dbx,parent)?;
        if p.delim.is_empty(){return Err(E::Rejected);}
        (p.name.clone()+&p.delim,p.delim.clone(),Some(p))
    };
    if !delim.is_empty()&&name.contains(&delim){return Err(E::Rejected);}
    let full=prefix+name;
    if full.len()>1024{return Err(E::Rejected);}
    Ok(Location{full,delim,parent:p})
}
pub(super) fn created(
    index:&mut Connection,location:&Location,list:&RemoteFolder,point:SelectPoint,when:DateTime<Utc>,
)->Result<(String,States),E>{
    if list.name!=location.full||list.no_select||list.delimiter.map(String::from).unwrap_or_default()!=location.delim
        ||point.uid_validity==0||point.uid_next==0||point.exists!=0{return Err(E::Uncertain);}
    let tx=index.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
    if let Some(parent)=&location.parent{
        if get(&tx,&parent.id)?!=*parent{return Err(E::Uncertain);}
    }
    let id=native_append::id('m',10,16).map_err(db)?;
    let parent=location.parent.as_ref().map_or("",|p|p.id.as_str());
    let time=at(when);
    // ID, rank, local role, empty subscriptions/flags data and epoch use the
    // same existing physical mailbox columns as an ordinary Go CREATE.
    if tx.execute("INSERT INTO mailboxes(id,name,delimiter,parent_id,role,attrs,no_select,subscribed,sort_order,
        upstream_id,hidden,virtual,label,uid_validity,uid_next,highest_mod_seq,messages,unseen,changed_at,synced_at)
        SELECT ?,?,?,?,'','[]',0,1,10,'',0,0,'',?,?,?,0,0,?,?
        WHERE NOT EXISTS(SELECT 1 FROM mailboxes WHERE virtual=0 AND name=?)",
        params![id,location.full,location.delim,parent,point.uid_validity,point.uid_next,point.highest_modseq,
            time,time,location.full]).map_err(db)?!=1{return Err(E::Uncertain);}
    let (generation,seq)=rev(&tx)?;
    let states=native_append::state_frame(&tx,generation,seq,vec![("Mailbox",id.clone(),"created")],&time).map_err(db)?;
    tx.commit().map_err(db)?;
    Ok((id,states))
}
pub(super) fn rename_plan(dbx:&Connection,source:&Row,dest:&Location)->Result<Vec<(Row,String)>,E>{
    if source.role=="inbox"||source.name.eq_ignore_ascii_case("INBOX")||source.delim!=dest.delim{
        return Err(E::Rejected);
    }
    let prefix=source.name.clone()+&source.delim;
    if !source.delim.is_empty()&&dest.full.starts_with(&prefix){return Err(E::Rejected);}
    let rows=roster(dbx)?;
    let plan=rows.iter().filter_map(|r|if r.id==source.id{
        Some((r.clone(),dest.full.clone()))
    }else if !source.delim.is_empty()&&r.name.starts_with(&prefix){
        Some((r.clone(),dest.full.clone()+&r.name[source.name.len()..]))
    }else{None}).collect::<Vec<_>>();
    if plan.is_empty()||plan.len()>100{return Err(E::Unsupported);}
    if plan.iter().any(|(_,next)|rows.iter().any(|r|r.name==*next)){
        return Err(E::Rejected);
    }
    Ok(plan)
}
pub(super) fn renamed(
    index:&mut Connection,source:&Row,dest:&Location,planned:&[(Row,String)],when:DateTime<Utc>,
)->Result<States,E>{
    let tx=index.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
    if get(&tx,&source.id)?!=*source||rename_plan(&tx,source,dest)?.as_slice()!=planned{return Err(E::Uncertain);}
    if let Some(parent)=&dest.parent{
        if get(&tx,&parent.id)?!=*parent{return Err(E::Uncertain);}
    }
    let mut changes=Vec::new();
    let time=at(when);
    for (row,path) in planned{
        let parent=if row.id==source.id{dest.parent.as_ref().map_or("",|p|p.id.as_str())}else{row.parent.as_str()};
        if tx.execute("UPDATE mailboxes SET name=?,parent_id=?,changed_at=? WHERE id=? AND name=?",
            params![path,parent,time,row.id,row.name]).map_err(db)?!=1{return Err(E::Uncertain);}
        changes.push(("Mailbox",row.id.clone(),"updated"));
    }
    let (generation,seq)=rev(&tx)?;
    let states=native_append::state_frame(&tx,generation,seq,changes,&time).map_err(db)?;
    tx.commit().map_err(db)?;
    Ok(states)
}
pub(super) fn deletable(dbx:&Connection,row:&Row)->Result<BTreeMap<u32,String>,E>{
    if row.role=="inbox"||row.name.eq_ignore_ascii_case("INBOX"){return Err(E::Rejected);}
    let blocked:bool=dbx.query_row("SELECT EXISTS(SELECT 1 FROM mailboxes WHERE parent_id=?1)
        OR EXISTS(SELECT 1 FROM emails WHERE orphaned_from=?1)",[&row.id],|r|r.get(0)).map_err(db)?;
    if blocked{return Err(E::Rejected);}
    let links={
        let mut q=dbx.prepare("SELECT uid,email_id FROM memberships WHERE mailbox_id=? ORDER BY uid LIMIT 501").map_err(db)?;
        q.query_map([&row.id],|r|Ok((r.get::<_,u32>(0)?,r.get::<_,String>(1)?))).map_err(db)?
            .collect::<rusqlite::Result<BTreeMap<_,_>>>().map_err(db)?
    };
    if links.len()>500||links.contains_key(&0)||links.values().collect::<BTreeSet<_>>().len()!=links.len(){
        return Err(E::Unsupported);
    }
    for (uid,id) in &links{
        let source=native_mutate_index::locate(dbx,id).map_err(db)?.ok_or(E::Protocol)?;
        if source.uid!=*uid||source.epoch!=row.epoch||source.mailbox!=row.id{return Err(E::Protocol);}
    }
    Ok(links)
}
pub(super) fn deleted(
    index:&mut Connection,row:&Row,links:&BTreeMap<u32,String>,when:DateTime<Utc>,
)->Result<States,E>{
    let tx=index.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
    if get(&tx,&row.id)?!=*row||deletable(&tx,row)?!=*links{return Err(E::Uncertain);}
    let mut states=States::new();
    for (uid,id) in links{
        let located=Placement{email:id.clone(),mailbox:row.id.clone(),name:row.name.clone(),epoch:row.epoch,uid:*uid};
        states.extend(native_mutate_index::destroy_in(&tx,&located,when).map_err(db)?);
    }
    if tx.execute("DELETE FROM mailboxes WHERE id=? AND name=?",params![row.id,row.name]).map_err(db)?!=1{
        return Err(E::Uncertain);
    }
    let (generation,seq)=rev(&tx)?;
    states.extend(native_append::state_frame(&tx,generation,seq,vec![("Mailbox",row.id.clone(),"destroyed")],
        &at(when)).map_err(db)?);
    tx.commit().map_err(db)?;
    Ok(states)
}
