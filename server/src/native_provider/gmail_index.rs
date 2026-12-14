//! Gmail's existing All Mail memberships and their virtual label projections.
//! No writes to Gmail and no sharing with a different account. This round
//! only admits identities already indexed by Go and a complete matching
//! physical inventory; unknown additions/removals wait for the full importer.
use super::{NativeAccount,ProviderError as Error,SelectPoint,native_append::{States,state_frame}};
use chrono::{DateTime,Utc};
use rusqlite::{Connection,Transaction,TransactionBehavior,params};
use std::collections::{BTreeMap,BTreeSet};

type Change=(&'static str,String,&'static str);
#[derive(PartialEq,Eq)]
pub(super) struct Seen{
    pub key:String,pub labels:BTreeSet<String>,pub words:BTreeSet<String>,pub modseq:u64,
}
#[derive(PartialEq,Eq)]
pub(super) struct Snapshot{pub point:SelectPoint,pub labels:BTreeMap<u32,Seen>}
pub(super) fn canonical_label(raw:&str)->String{
    if !raw.starts_with('\\'){return raw.into();}
    match raw.to_ascii_lowercase().as_str(){
        "\\inbox"=>"\\Inbox","\\sent"=>"\\Sent","\\draft"|"\\drafts"=>"\\Draft","\\starred"|"\\flagged"=>"\\Starred",
        "\\important"=>"\\Important","\\trash"=>"\\Trash","\\spam"|"\\junk"=>"\\Spam",_=>raw,
    }.into()
}
fn hidden(raw:&str)->bool{
    matches!(raw,"\\Starred"|"\\Important"|"\\Trash"|"\\Spam")||raw.starts_with('^')||
        raw.to_ascii_uppercase().starts_with("CATEGORY_")
}
#[derive(PartialEq,Eq)]
struct Graph{all:String,name:String,epoch:u32,archives:String,mapped:BTreeMap<String,String>}
#[derive(Clone,PartialEq,Eq)]
struct Placed{uid:u32,id:String,key:String,modseq:u64}
fn db<T>(_:T)->Error{Error::Protocol}
fn graph(index:&Connection)->Result<Graph,Error>{
    let mut q=index.prepare("SELECT id,name,uid_validity,role,hidden,virtual,coalesce(label,'') FROM mailboxes
        WHERE virtual=1 OR hidden=1 ORDER BY id LIMIT 4097").map_err(db)?;
    let rows=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,u32>(2)?,
        r.get::<_,String>(3)?,r.get::<_,bool>(4)?,r.get::<_,bool>(5)?,r.get::<_,String>(6)?)))
        .map_err(db)?.collect::<rusqlite::Result<Vec<_>>>().map_err(db)?;
    if rows.len()>4096{return Err(Error::Unsupported);}
    let(mut all,mut archive)=(None,None);
    let mut mapped=BTreeMap::new();
    for (id,name,epoch,role,is_hidden,is_virtual,label) in rows{
        if is_hidden{
            if is_virtual||role!="all"||epoch==0||all.replace((id,name,epoch)).is_some(){return Err(Error::Unsupported);}
        }else if label.is_empty(){
            if role!="archive"||archive.replace(id).is_some(){return Err(Error::Unsupported);}
        }else if mapped.insert(canonical_label(&label),id).is_some(){return Err(Error::Unsupported);}
    }
    let (all,name,epoch)=all.ok_or(Error::Unsupported)?;
    let archives=archive.ok_or(Error::Unsupported)?;
    Ok(Graph{all,name,epoch,archives,mapped})
}
fn placements(index:&Connection,all:&str)->Result<Vec<Placed>,Error>{
    let mut q=index.prepare("SELECT m.uid,e.id,coalesce(e.upstream_id,''),m.mod_seq
        FROM memberships m JOIN emails e ON e.id=m.email_id
        WHERE m.mailbox_id=? AND e.orphaned_from='' ORDER BY m.uid LIMIT 20001").map_err(db)?;
    let links=q.query_map([all],|r|Ok(Placed{uid:r.get(0)?,id:r.get(1)?,key:r.get(2)?,modseq:r.get(3)?}))
        .map_err(db)?.collect::<rusqlite::Result<Vec<_>>>().map_err(db)?;
    let count:i64=index.query_row("SELECT count(*) FROM memberships WHERE mailbox_id=?",[all],|r|r.get(0)).map_err(db)?;
    if links.len()>20_000||count!=links.len() as i64{return Err(Error::Unsupported);}
    Ok(links)
}
fn rev(dbx:&Connection)->Result<(i64,i64),Error>{
    dbx.query_row("SELECT generation,seq FROM index_meta WHERE id=1 AND ready=1",[],|r|Ok((r.get(0)?,r.get(1)?))).map_err(db)
}
fn membership(tx:&Transaction<'_>,p:&Placed)->Result<BTreeMap<String,u32>,Error>{
    let mut query=tx.prepare("SELECT m.mailbox_id,m.uid FROM memberships m JOIN mailboxes b ON b.id=m.mailbox_id
        WHERE m.email_id=? AND b.virtual=1 ORDER BY m.mailbox_id LIMIT 4097").map_err(db)?;
    let raw=query.query_map([&p.id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,u32>(1)?)))
        .map_err(db)?.collect::<rusqlite::Result<Vec<_>>>().map_err(db)?;
    if raw.len()>4096||raw.iter().any(|(_,old)|*old!=p.uid){return Err(Error::Unsupported);}
    let n=raw.len();
    let result=raw.into_iter().collect::<BTreeMap<_,_>>();
    if result.len()!=n{return Err(Error::Unsupported);}
    Ok(result)
}
fn set_virtual(tx:&Transaction<'_>,p:&Placed,graph:&Graph,seen:&Seen,changes:&mut Vec<Change>)->Result<(),Error>{
    let mut desired=seen.labels.iter().filter(|x|!hidden(x)).filter_map(|l|graph.mapped.get(l)).cloned()
        .collect::<BTreeSet<_>>();
    if desired.is_empty(){desired.insert(graph.archives.clone());}
    let have=membership(tx,p)?;
    let mut changed=false;
    for leave in have.keys().filter(|id|!desired.contains(*id)){
        if tx.execute("DELETE FROM memberships WHERE mailbox_id=? AND email_id=? AND uid=?",params![leave,p.id,p.uid])
            .map_err(db)?!=1{return Err(Error::Protocol);}
        changed=true;
        changes.push(("Mailbox",leave.clone(),"counts"));
    }
    for enter in desired.into_iter().filter(|id|!have.contains_key(id)){
        // Virtual rows use their physical All Mail UID. A stale row belonging
        // to another email must fail rather than be overwritten.
        if tx.execute("INSERT INTO memberships(mailbox_id,uid,email_id,mod_seq) VALUES(?,?,?,0)",
            params![enter,p.uid,p.id]).map_err(db)?!=1{return Err(Error::Protocol);}
        changed=true;
        changes.push(("Mailbox",enter,"counts"));
    }
    if changed{changes.push(("Email",p.id.clone(),"updated"));}
    Ok(())
}
fn shown(provider:&mut NativeAccount,expected:&Graph)->Result<(),Error>{
    let mut labels=BTreeSet::new();
    let mut all=0;
    for f in provider.list_folders()?{
        let has=|tag:&str|f.attributes.iter().any(|a|a.eq_ignore_ascii_case(tag));
        if has("\\All"){if f.name!=expected.name{return Err(Error::Unsupported);}all+=1;continue;}
        if has("\\Trash")||has("\\Junk")||has("\\Flagged")||has("\\Important")||f.no_select{continue;}
        let label=if f.name.eq_ignore_ascii_case("INBOX"){"\\Inbox".into()}
            else if has("\\Sent"){"\\Sent".into()}
            else if has("\\Drafts"){"\\Draft".into()}
            else{f.name};
        if !labels.insert(label){return Err(Error::Unsupported);}
    }
    if all!=1||labels.iter().ne(expected.mapped.keys()){return Err(Error::Unsupported);}
    Ok(())
}
fn local_matches(graph:&Graph,local:&[Placed],remote:&Snapshot)->bool{
    graph.epoch==remote.point.uid_validity&&remote.labels.len()>=local.len()&&local.iter().all(|p|
        remote.labels.get(&p.uid).is_some_and(|r|r.key==p.key&&(r.modseq==0||r.modseq>=p.modseq)))
}

fn read_pending(provider:&mut NativeAccount,source:&Graph,local:&[Placed],snap:&Snapshot)
    ->Result<BTreeMap<u32,super::imap_wire::RemoteMessage>,Error>{
    // Additions in All Mail may also be moves out of Spam/Trash. Until the
    // other physical zones are observed in the same round, do not duplicate
    // an existing stable ID across two physical rows.
    if !local_matches(source,local,snap){return Err(Error::Unsupported);}
    let known=local.iter().map(|p|p.uid).collect::<BTreeSet<_>>();
    let unseen=snap.labels.keys().filter(|uid|!known.contains(uid)).copied().collect::<Vec<_>>();
    if unseen.len()>150{return Err(Error::Unsupported);}
    let mut bytes=0usize;
    let mut out=BTreeMap::new();
    for uid in unseen{
        let record=provider.fetch_initial(&source.name,source.epoch,uid)?;
        bytes=bytes.checked_add(record.raw.len()).filter(|n|*n<=96*1024*1024).ok_or(Error::Unsupported)?;
        if record.upstream_id!=snap.labels[&uid].key||!record.upstream_thread.starts_with("gm:"){
            return Err(Error::Unsupported);
        }
        out.insert(uid,record);
    }
    Ok(out)
}
fn add_emails(tx:&Transaction<'_>,source:&Graph,seen:&Snapshot,new:BTreeMap<u32,super::imap_wire::RemoteMessage>,
    now:DateTime<Utc>,
)->Result<(Vec<Placed>,States),Error>{
    let mut changes=States::new();
    let mut works=Vec::new();
    for (uid,new) in new{
        let observed=&seen.labels[&uid];
        let already:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM emails WHERE upstream_id=?)",
            [&observed.key],|r|r.get(0)).map_err(db)?;
        if already{return Err(Error::Unsupported);}
        let inserted=super::native_append::store_owned(tx,&source.all,source.epoch,uid,&observed.words,&new.raw,new.received,now,
            super::native_append::Incoming{upstream:new.upstream_id,thread:new.upstream_thread,modseq:observed.modseq,
                mode:super::native_append::StoreMode::GmailExisting,body_structure:new.layout,attachment:new.attachment})
            .map_err(db)?;
        works.push(Placed{uid,id:inserted.id,key:observed.key.clone(),modseq:observed.modseq});
        changes.extend(inserted.states);
    }
    Ok((works,changes))
}
pub(super) fn refresh(dbx:&mut Connection,provider:&mut NativeAccount,now:DateTime<Utc>)->Result<States,Error>{
    let source=graph(dbx)?;
    shown(provider,&source)?;
    let baseline=rev(dbx)?;
    let local=placements(dbx,&source.all)?;
    let snapshot=provider.gmail_observation(&source.name)?;
    let new=read_pending(provider,&source,&local,&snapshot)?;
    if provider.gmail_observation(&source.name)?!=snapshot{
        return Err(Error::Unsupported);
    }
    shown(provider,&source)?;
    let tx=dbx.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
    if !provider.ready()||rev(&tx)?!=baseline||graph(&tx)?!=source||placements(&tx,&source.all)?!=local{
        return Err(Error::Unsupported);
    }
    let (fresh,mut states)=add_emails(&tx,&source,&snapshot,new,now)?;
    let created=fresh.iter().map(|p|p.id.as_str()).collect::<BTreeSet<_>>();
    let mut changes=Vec::new();
    for p in local.iter().chain(&fresh){
        let seen=&snapshot.labels[&p.uid];
        let words=seen.words.iter().map(String::as_str).collect();
        if let Some((email,boxes))=crate::mailindex::keyword_tx::apply(&tx,&source.all,p.uid,&words,seen.modseq)
            .map_err(db)?{
            changes.push(("Email",email,"updated"));
            changes.extend(boxes.into_iter().map(|b|("Mailbox",b,"counts")));
        }
        set_virtual(&tx,p,&source,seen,&mut changes)?;
    }
    let at=now.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
    let mut seen=BTreeSet::new();
    changes.retain(|(t,i,_)|!(*t=="Email"&&created.contains(i.as_str()))&&seen.insert((*t,i.clone())));
    let point=snapshot.point;
    if tx.execute("UPDATE mailboxes SET uid_next=?,highest_mod_seq=?,messages=?,synced_at=?
        WHERE id=? AND uid_validity=? AND hidden=1 AND virtual=0",
        params![point.uid_next,point.highest_modseq,point.exists,at,source.all,point.uid_validity])
        .map_err(db)?!=1{return Err(Error::Protocol);}
    if !changes.is_empty(){
        let (generation,seq)=rev(&tx)?;
        states.extend(state_frame(&tx,generation,seq,changes,&at).map_err(db)?);
    }
    if !provider.ready(){return Err(Error::Account);}
    tx.commit().map_err(db)?;
    Ok(states)
}

/// Initial Gmail build in the existing Go schema. Ready stays false until
/// all physical zones and the label roster are stable, with the same
/// memberships verified twice. No early partial JMAP event is published.
pub(super) fn first(dbx:&mut Connection,provider:&mut NativeAccount,now:DateTime<Utc>)
    ->Result<super::InitialResult,Error>{
    use super::{
        InitialResult,initial_index::{self,Marker},gmail_roster, native_append::{Incoming,StoreMode,store_owned},
    };
    if !provider.is_gmail()||!provider.ready(){return Err(Error::Account);}
    let initial=gmail_roster::classify(&provider.list_folders()?)?;
    let mut built=gmail_roster::merge(dbx,&initial,now)?;
    built.physical.sort_by_key(|(_,folder)|if folder.role=="all"{0}else{1});
    let mut rounds=Vec::new();
    let mut imported=0usize;
    let mut applied=0usize;
    for (id,folder) in &built.physical{
        let snapshot=provider.gmail_observation(&folder.name)?;
        let base=initial_index::begin_folder(dbx,id,snapshot.point.uid_validity)?;
        if !base.is_subset(&snapshot.labels.keys().copied().collect()){
            return Err(Error::Unsupported);
        }
        let old=placements(dbx,id)?;
        if old.iter().any(|p|snapshot.labels.get(&p.uid).is_none_or(|r|r.key!=p.key)){
            return Err(Error::Unsupported);
        }
        let graph=graph(dbx)?;
        let mut wait=snapshot.labels.keys().filter(|uid|!base.contains(uid)).copied().collect::<Vec<_>>();
        wait.sort_unstable_by(|a,b|b.cmp(a));
        for uid in wait{
            if imported>=100{return Ok(InitialResult::More{imported});}
            let observed=snapshot.labels.get(&uid).ok_or(Error::Protocol)?;
            let raw=provider.fetch_initial(&folder.name,snapshot.point.uid_validity,uid)?;
            applied=applied.saturating_add(raw.raw.len());
            if applied>96*1024*1024{return Ok(InitialResult::More{imported});}
            if raw.upstream_id!=observed.key||!raw.upstream_thread.starts_with("gm:")||!provider.ready(){
                return Err(Error::Unsupported);
            }
            let tx=dbx.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
            let exists:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM emails WHERE upstream_id=?)",
                [&observed.key],|r|r.get(0)).map_err(db)?;
            if exists{return Err(Error::Unsupported);}
            let app=store_owned(&tx,id,snapshot.point.uid_validity,uid,&observed.words,&raw.raw,
                raw.received,now,Incoming{upstream:raw.upstream_id,thread:raw.upstream_thread,
                    modseq:observed.modseq,mode:StoreMode::GmailInitial,body_structure:raw.layout,attachment:raw.attachment})
                .map_err(db)?;
            if folder.hidden{
                let placed=Placed{uid,id:app.id,key:observed.key.clone(),modseq:observed.modseq};
                set_virtual(&tx,&placed,&graph,observed,&mut Vec::new())?;
            }
            if !provider.ready(){return Err(Error::Account);}
            tx.commit().map_err(db)?;
            imported+=1;
        }
        // A resumed round may have fresh labels/flags on already indexed UIDs.
        let stable=provider.gmail_observation(&folder.name)?;
        if stable!=snapshot{return Ok(InitialResult::More{imported});}
        let tx=dbx.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
        for p in placements(&tx,id)?{
            let observed=snapshot.labels.get(&p.uid).filter(|s|s.key==p.key).ok_or(Error::Unsupported)?;
            let words=observed.words.iter().map(String::as_str).collect();
            crate::mailindex::keyword_tx::apply(&tx,id,p.uid,&words,observed.modseq).map_err(db)?;
            if folder.hidden{set_virtual(&tx,&p,&graph,observed,&mut Vec::new())?;}
        }
        if !provider.ready(){return Err(Error::Account);}
        tx.commit().map_err(db)?;
        rounds.push((id.clone(),folder.name.clone(),snapshot));
    }
    if gmail_roster::classify(&provider.list_folders()?)?!=initial{return Ok(InitialResult::More{imported});}
    let mut marks=Vec::new();
    for (id,name,snapshot) in rounds{
        if provider.gmail_observation(&name)?!=snapshot{return Ok(InitialResult::More{imported});}
        marks.push(Marker{public:id,epoch:snapshot.point.uid_validity,next:snapshot.point.uid_next,
            modseq:snapshot.point.highest_modseq,known:snapshot.labels.into_keys().collect()});
    }
    if !provider.ready(){return Err(Error::Account);}
    let states=initial_index::publish(dbx,&marks,now)?;
    Ok(InitialResult::Ready{imported,states})
}

// Gmail physical zones have globally stable message ids, even when a message
// is moved between All Mail, Trash, and Spam. Take a full account evidence
// set before treating an absence as destruction.
struct Zone{id:String,folder:super::gmail_roster::Folder,epoch:u32,old:Vec<Placed>,point:Snapshot}
fn zone_epoch(dbx:&Connection,id:&str)->Result<u32,Error>{
    dbx.query_row("SELECT uid_validity FROM mailboxes WHERE id=? AND virtual=0",[id],|r|r.get(0)).map_err(db)
}
fn drop_virtual(tx:&Transaction<'_>,p:&Placed,changes:&mut Vec<Change>)->Result<(),Error>{
    for (id,_uid) in membership(tx,p)?{
        if tx.execute("DELETE FROM memberships WHERE mailbox_id=? AND email_id=?",[&id,&p.id])
            .map_err(db)?!=1{return Err(Error::Protocol);}
        changes.push(("Mailbox",id,"counts"));
    }
    Ok(())
}
fn detach_source(tx:&Transaction<'_>,p:&Placed,zone:&Zone,changes:&mut Vec<Change>)->Result<(),Error>{
    drop_virtual(tx,p,changes)?;
    if tx.execute("DELETE FROM memberships WHERE mailbox_id=? AND uid=? AND email_id=?",
        params![zone.id,p.uid,p.id]).map_err(db)?!=1{return Err(Error::Protocol);}
    changes.push(("Mailbox",zone.id.clone(),"counts"));
    Ok(())
}
fn destroy_detached(
    tx:&Transaction<'_>,p:&Placed,now:DateTime<Utc>,changes:&mut Vec<Change>,
)->Result<(),Error>{
    // All memberships were independently fenced before detaching. A remaining
    // placement would make this elimination unsafe.
    let left:i64=tx.query_row("SELECT count(*) FROM memberships WHERE email_id=?",[&p.id],|r|r.get(0)).map_err(db)?;
    if left!=0{return Err(Error::Unsupported);}
    let (thread,draft,layout):(String,bool,String)=tx.query_row(
        "SELECT thread_id,draft,coalesce(body_structure,'') FROM emails WHERE id=? AND upstream_id=?",
        params![p.id,p.key],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(db)?;
    if draft{
        let previous=now.checked_sub_signed(chrono::Duration::hours(24)).ok_or(Error::Protocol)?;
        let cutoff=previous.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
        let at=now.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
        tx.execute("DELETE FROM deleted_drafts WHERE julianday(deleted_at)<=julianday(?)",[cutoff]).map_err(db)?;
        tx.execute("INSERT INTO deleted_drafts(email_id,body_structure,deleted_at) VALUES(?,?,?)
            ON CONFLICT(email_id) DO UPDATE SET body_structure=excluded.body_structure,deleted_at=excluded.deleted_at",
            params![p.id,layout,at]).map_err(db)?;
    }
    tx.execute("DELETE FROM email_refs WHERE email_id=?",[&p.id]).map_err(db)?;
    if tx.execute("DELETE FROM emails WHERE id=? AND upstream_id=?",params![p.id,p.key]).map_err(db)?!=1{
        return Err(Error::Protocol);
    }
    let more:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM emails WHERE thread_id=?)",[&thread],|r|r.get(0)).map_err(db)?;
    changes.push(("Email",p.id.clone(),"destroyed"));
    changes.push(("Thread",thread,if more{"updated"}else{"destroyed"}));
    Ok(())
}
type Position=(usize,u32);
pub(super) fn all_zones(
    dbx:&mut Connection,provider:&mut NativeAccount,roster:&[super::gmail_roster::Folder],
    physical:&[(String,super::gmail_roster::Folder)],now:DateTime<Utc>,
)->Result<States,Error>{
    use super::native_append::{Incoming,StoreMode,store_owned};
    let labels=graph(dbx)?;
    let revision=rev(dbx)?;
    if physical.len()!=3{return Err(Error::Unsupported);}
    let mut zones=Vec::new();
    let mut previously=BTreeMap::<String,(usize,Placed)>::new();
    let mut remote=BTreeMap::<String,Position>::new();
    let mut total=0usize;
    for (id,f) in physical{
        let n=zones.len();
        let epoch=zone_epoch(dbx,id)?;
        let before=placements(dbx,id)?;
        let snapshot=provider.gmail_observation(&f.name)?;
        total=total.saturating_add(before.len()).saturating_add(snapshot.labels.len());
        if total>120_000{return Err(Error::Unsupported);}
        for p in &before{
            if !p.key.starts_with("gm:")||previously.insert(p.key.clone(),(n,p.clone())).is_some(){
                return Err(Error::Unsupported);
            }
        }
        for (uid,p) in &snapshot.labels{
            if remote.insert(p.key.clone(),(n,*uid)).is_some(){return Err(Error::Unsupported);}
        }
        zones.push(Zone{id:id.clone(),folder:f.clone(),epoch,old:before,point:snapshot});
    }
    let mut fresh=BTreeMap::new();
    let mut bytes=0usize;
    for (key,(zone,uid)) in remote.iter().filter(|(k,_)|!previously.contains_key(*k)){
        if fresh.len()>=150{return Err(Error::Unsupported);}
        let owner=&zones[*zone];
        let raw=provider.fetch_initial(&owner.folder.name,owner.point.point.uid_validity,*uid)?;
        bytes=bytes.checked_add(raw.raw.len()).filter(|b|*b<=120*1024*1024).ok_or(Error::Unsupported)?;
        if raw.upstream_id!=*key||!raw.upstream_thread.starts_with("gm:"){return Err(Error::Unsupported);}
        fresh.insert(key.clone(),raw);
    }
    if super::gmail_roster::classify(&provider.list_folders()?)?.as_slice()!=roster{return Err(Error::Unsupported);}
    for zone in &zones{
        if provider.gmail_observation(&zone.folder.name)?!=zone.point{return Err(Error::Unsupported);}
    }
    let tx=dbx.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
    if !provider.ready()||rev(&tx)?!=revision||graph(&tx)?!=labels{return Err(Error::Unsupported);}
    for zone in &zones{
        if zone_epoch(&tx,&zone.id)?!=zone.epoch||placements(&tx,&zone.id)?!=zone.old{return Err(Error::Unsupported);}
    }
    let mut change=Vec::new();
    let mut carry=BTreeMap::new();
    let mut vanished=Vec::new();
    for (key,(index,p)) in previously{
        let zone=&zones[index];
        // Exclude an additional physical placement outside the complete Gmail
        // zones and ensure the inactive row cannot identify another message.
        let physical_count:i64=tx.query_row("SELECT count(*) FROM memberships m JOIN mailboxes b ON m.mailbox_id=b.id
            WHERE m.email_id=? AND b.virtual=0",[&p.id],|r|r.get(0)).map_err(db)?;
        if physical_count!=1{return Err(Error::Unsupported);}
        match remote.get(&key){
            Some((at,uid)) if *at==index&&*uid==p.uid&&zone.epoch==zone.point.point.uid_validity=>{carry.insert(key,(*at,p,false));}
            Some((at,uid))=>{
                detach_source(&tx,&p,zone,&mut change)?;
                let next=Placed{id:p.id,key:p.key,uid:*uid,modseq:0};
                if at!=&index{change.push(("Email",next.id.clone(),"updated"));}
                carry.insert(key,(*at,next,true));
            }
            None=>{
                detach_source(&tx,&p,zone,&mut change)?;
                vanished.push(p);
            }
        }
    }
    for p in vanished{destroy_detached(&tx,&p,now,&mut change)?;}
    let stamp=now.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
    for z in &zones{
        let point=z.point.point;
        if tx.execute("UPDATE mailboxes SET uid_validity=?,uid_next=?,highest_mod_seq=?,messages=?,synced_at=?
            WHERE id=? AND uid_validity=? AND virtual=0",
            params![point.uid_validity,point.uid_next,point.highest_modseq,point.exists,stamp,z.id,z.epoch])
            .map_err(db)?!=1{return Err(Error::Protocol);}
    }
    let mut states=States::new();
    let mut created=BTreeSet::new();
    for (key,raw) in fresh{
        let stale:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM emails WHERE upstream_id=?)",[&key],|r|r.get(0)).map_err(db)?;
        if stale{return Err(Error::Unsupported);}
        let (zone,uid)=remote[&key];
        let owner=&zones[zone];
        let observed=&owner.point.labels[&uid];
        let verdict=store_owned(&tx,&owner.id,owner.point.point.uid_validity,uid,&observed.words,&raw.raw,raw.received,now,
            Incoming{upstream:raw.upstream_id,thread:raw.upstream_thread,modseq:observed.modseq,
                mode:StoreMode::GmailExisting,body_structure:raw.layout,attachment:raw.attachment}).map_err(db)?;
        created.insert(verdict.id.clone());
        states.extend(verdict.states);
        carry.insert(key.clone(),(zone,Placed{id:verdict.id,key,uid,modseq:observed.modseq},false));
    }
    for (_, (zone,p,rebound)) in carry{
        let owner=&zones[zone];
        let observed=&owner.point.labels[&p.uid];
        if rebound{
            if tx.execute("INSERT INTO memberships(mailbox_id,uid,email_id,mod_seq) VALUES(?,?,?,0)",
                params![owner.id,p.uid,p.id]).map_err(db)?!=1{return Err(Error::Protocol);}
            change.push(("Mailbox",owner.id.clone(),"counts"));
        }
        let words=observed.words.iter().map(String::as_str).collect();
        if let Some((mail,boxes))=crate::mailindex::keyword_tx::apply(&tx,&owner.id,p.uid,&words,observed.modseq).map_err(db)?{
            change.push(("Email",mail,"updated"));
            change.extend(boxes.into_iter().map(|id|("Mailbox",id,"counts")));
        }
        if owner.folder.hidden{
            if rebound{
                tx.execute("UPDATE emails SET trash_labels='' WHERE id=?",[&p.id]).map_err(db)?;
            }
            set_virtual(&tx,&p,&labels,observed,&mut change)?;
        }else{drop_virtual(&tx,&p,&mut change)?;}
    }
    let mut offset=BTreeMap::new();
    let mut records:Vec<Change>=Vec::new();
    for (kind,id,op) in change{
        if kind=="Email"&&created.contains(&id){continue;}
        let key=(kind,id.clone());
        if let Some(i)=offset.get(&key).copied(){
            let current:&mut Change=records.get_mut(i).ok_or(Error::Protocol)?;
            if op=="destroyed"{current.2=op;}
        }else{
            offset.insert(key,records.len());
            records.push((kind,id,op));
        }
    }
    if !records.is_empty(){
        let (generation,seq)=rev(&tx)?;
        states.extend(state_frame(&tx,generation,seq,records,&stamp).map_err(db)?);
    }
    if !provider.ready(){return Err(Error::Account);}
    tx.execute("UPDATE index_meta SET last_full_sync=?,updated_at=? WHERE id=1 AND ready=1",
        params![stamp,stamp]).map_err(db)?;
    tx.commit().map_err(db)?;
    Ok(states)
}
