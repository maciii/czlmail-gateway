//! Gmail's existing All Mail memberships and their virtual label projections.
//! No writes to Gmail and no sharing with a different account. This round
//! only admits identities already indexed by Go and a complete matching
//! physical inventory; unknown additions/removals wait for the full importer.
use super::{NativeAccount,ProviderError as Error,SelectPoint,native_append::{States,state_frame}};
use chrono::{DateTime,Utc};
use rusqlite::{Connection,OptionalExtension,Transaction,TransactionBehavior,params};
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
    all_zones_with(dbx,provider,roster,physical,now,&WriteMetadata::default())
}
pub(super) fn all_zones_with(
    dbx:&mut Connection,provider:&mut NativeAccount,roster:&[super::gmail_roster::Folder],
    physical:&[(String,super::gmail_roster::Folder)],now:DateTime<Utc>,metadata:&WriteMetadata,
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
    let mut remembered=BTreeSet::new();
    for (_, (zone,p,rebound)) in carry{
        let owner=&zones[zone];
        let observed=&owner.point.labels[&p.uid];
        if let Some(labels)=metadata.trash_before.get(&p.id){
            if !matches!(owner.folder.role,"trash"|"junk")||labels.is_some()&&owner.folder.role!="trash"{
                return Err(Error::Uncertain);
            }
            let saved=labels.as_ref().map(|set|serde_json::to_string(set)).transpose().map_err(db)?.unwrap_or_default();
            if tx.execute("UPDATE emails SET trash_labels=? WHERE id=?",params![saved,p.id]).map_err(db)?!=1{
                return Err(Error::Uncertain);
            }
            remembered.insert(p.id.clone());
        }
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
    if remembered.len()!=metadata.trash_before.len(){return Err(Error::Uncertain);}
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

/// Exact All Mail ownership for a native label patch. A colliding or orphaned
/// account row is not a remotely writable placement.
pub(super) struct LabelWrite{
    graph:Graph,source:Placed,
    pub folder:String,pub epoch:u32,pub uid:u32,pub key:String,
    pub add:BTreeSet<String>,pub remove:BTreeSet<String>,
}
pub(super) fn label_plan(index:&Connection,id:&str,delta:&crate::protocol::batch_email::Delta)
    ->Result<LabelWrite,Error>{
    let graph=graph(index)?;
    let matching=index.query_row("SELECT m.uid,e.id,e.upstream_id,m.mod_seq FROM memberships m
        JOIN emails e ON e.id=m.email_id WHERE m.mailbox_id=? AND e.id=? AND e.orphaned_from=''",
        params![graph.all,id],|r|Ok(Placed{uid:r.get(0)?,id:r.get(1)?,key:r.get(2)?,modseq:r.get(3)?}))
        .optional().map_err(db)?.ok_or(Error::Account)?;
    let physical:i64=index.query_row("SELECT count(*) FROM memberships m JOIN mailboxes b ON b.id=m.mailbox_id
        WHERE m.email_id=? AND b.virtual=0",[id],|r|r.get(0)).map_err(db)?;
    if matching.uid==0||!matching.key.starts_with("gm:")||physical!=1{return Err(Error::Unsupported);}
    let mut add=BTreeSet::new();
    let mut remove=BTreeSet::new();
    let lookup=|id:&str|graph.mapped.iter().find_map(|(label,known)|(known==id).then(||label.clone()));
    for id in &delta.add{
        if *id==graph.archives{remove.insert("\\Inbox".into());continue;}
        add.insert(lookup(id).ok_or(Error::Unsupported)?);
    }
    for id in &delta.remove{
        if *id==graph.archives{continue;}
        remove.insert(lookup(id).ok_or(Error::Unsupported)?);
    }
    remove.retain(|label|!add.contains(label));
    Ok(LabelWrite{folder:graph.name.clone(),epoch:graph.epoch,uid:matching.uid,key:matching.key.clone(),graph,
        source:matching,add,remove})
}
pub(super) fn label_commit(index:&mut Connection,w:&LabelWrite,seen:&Seen,now:DateTime<Utc>)->Result<States,Error>{
    let tx=index.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
    if graph(&tx)?!=w.graph||seen.key!=w.key||!w.add.is_subset(&seen.labels)||!w.remove.is_disjoint(&seen.labels){
        return Err(Error::Uncertain);
    }
    let found:Option<(String,String,u64)>=tx.query_row(
        "SELECT m.email_id,e.upstream_id,m.mod_seq FROM memberships m JOIN emails e ON e.id=m.email_id
         WHERE m.mailbox_id=? AND m.uid=? AND orphaned_from=''",
        params![w.graph.all,w.uid],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(db)?;
    if found.is_none_or(|(email,key,modseq)|email!=w.source.id||key!=w.key||(seen.modseq!=0&&seen.modseq<modseq)){
        return Err(Error::Uncertain);
    }
    let (generation,seq)=rev(&tx)?;
    let mut updated=Vec::new();
    let words=seen.words.iter().map(String::as_str).collect();
    if let Some((email,boxes))=crate::mailindex::keyword_tx::apply(&tx,&w.graph.all,w.uid,&words,seen.modseq).map_err(db)?{
        updated.push(("Email",email,"updated"));
        updated.extend(boxes.into_iter().map(|id|("Mailbox",id,"counts")));
    }
    set_virtual(&tx,&w.source,&w.graph,seen,&mut updated)?;
    let mut distinct=BTreeSet::new();
    updated.retain(|(kind,id,_)|distinct.insert((*kind,id.clone())));
    let at=now.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
    let states=if updated.is_empty(){States::new()}else{state_frame(&tx,generation,seq,updated,&at).map_err(db)?};
    tx.commit().map_err(db)?;
    Ok(states)
}

pub(super) struct Located{pub uid:u32,pub seen:Seen}
#[derive(Clone)]
pub(super) struct GmailFolder{pub id:String,pub name:String,pub epoch:u32,pub role:String}
pub(super) struct GmailObject{
    pub email:String,pub uid:u32,pub key:String,pub box_info:GmailFolder,pub remembered:BTreeSet<String>,
}
pub(super) fn gmail_folder(dbx:&Connection,role:&str)->Result<GmailFolder,Error>{
    dbx.query_row("SELECT id,name,uid_validity,role FROM mailboxes
        WHERE virtual=0 AND no_select=0 AND role=? AND uid_validity>0 ORDER BY id LIMIT 1",
        [role],|r|Ok(GmailFolder{id:r.get(0)?,name:r.get(1)?,epoch:r.get(2)?,role:r.get(3)?}))
        .optional().map_err(db)?.ok_or(Error::Unsupported)
}
pub(super) fn gmail_object(dbx:&Connection,id:&str)->Result<GmailObject,Error>{
    let mut q=dbx.prepare("SELECT m.uid,coalesce(e.upstream_id,''),b.id,b.name,b.uid_validity,b.role,coalesce(e.trash_labels,'')
        FROM memberships m JOIN emails e ON e.id=m.email_id JOIN mailboxes b ON b.id=m.mailbox_id
        WHERE e.id=? AND e.orphaned_from='' AND b.virtual=0 AND b.role IN ('all','trash','junk') LIMIT 2").map_err(db)?;
    let mut rows=q.query([id]).map_err(db)?;
    let r=rows.next().map_err(db)?.ok_or(Error::Account)?;
    let inbox: GmailFolder=GmailFolder{id:r.get(2).map_err(db)?,name:r.get(3).map_err(db)?,
        epoch:r.get(4).map_err(db)?,role:r.get(5).map_err(db)?};
    let key:String=r.get(1).map_err(db)?;
    let uid:u32=r.get(0).map_err(db)?;
    let remembered:String=r.get(6).map_err(db)?;
    if rows.next().map_err(db)?.is_some()||uid==0||inbox.epoch==0||
        key.strip_prefix("gm:").and_then(|s|s.parse::<u64>().ok()).is_none_or(|n|n==0){
        return Err(Error::Unsupported);
    }
    let previous=if remembered.is_empty(){BTreeSet::new()}else{
        serde_json::from_str::<Vec<String>>(&remembered).map_err(db)?.into_iter().map(|s|canonical_label(&s)).collect()
    };
    Ok(GmailObject{email:id.into(),uid,key,box_info:inbox,remembered:previous})
}
pub(super) enum Authority{ExistingLabels,ToZone(GmailFolder,bool),Restore{all:GmailFolder,into:String,labels:BTreeSet<String>}}
pub(super) fn physical_plan(dbx:&Connection,p:&GmailObject,delta:&crate::protocol::batch_email::Delta)->Result<Authority,Error>{
    let mut add=BTreeSet::new();
    let mut rem=BTreeSet::new();
    let mut archive=false;
    let mut trash=false;
    let mut spam=false;
    let mut leave=false;
    let row=|id:&str|dbx.query_row("SELECT role,virtual,coalesce(label,'') FROM mailboxes WHERE id=? AND hidden=0",[id],
        |r|Ok((r.get::<_,String>(0)?,r.get::<_,bool>(1)?,r.get::<_,String>(2)?)))
        .optional().map_err(db)?.ok_or(Error::Account);
    for id in &delta.add{
        let (role,is_virtual,label)=row(id)?;
        match (role.as_str(),is_virtual,label.is_empty()){
            ("trash",false,_)=>trash=true,
            ("junk",false,_)=>spam=true,
            ("archive",true,true)=>archive=true,
            (_,true,false)=>{add.insert(canonical_label(&label));}
            _=>return Err(Error::Unsupported),
        }
    }
    for id in &delta.remove{
        let (_,is_virtual,label)=row(id)?;
        if *id==p.box_info.id{leave=true;}
        else if is_virtual&&!label.is_empty(){rem.insert(canonical_label(&label));}
    }
    if trash&&p.box_info.role!="trash"{return Ok(Authority::ToZone(gmail_folder(dbx,"trash")?,true));}
    if spam&&p.box_info.role!="junk"{return Ok(Authority::ToZone(gmail_folder(dbx,"junk")?,false));}
    if p.box_info.role!="all"&&(leave||!add.is_empty()||archive){
        let all=gmail_folder(dbx,"all")?;
        let mut labels=if p.box_info.role=="trash"{p.remembered.clone()}else{BTreeSet::new()};
        labels.extend(add);
        if p.box_info.role=="junk"&&labels.is_empty()&&!archive{labels.insert("\\Inbox".into());}
        if archive{rem.insert("\\Inbox".into());}
        labels.retain(|name|!rem.contains(name));
        let into=if let Some(key)=labels.first(){
            dbx.query_row("SELECT name FROM mailboxes WHERE virtual=1 AND hidden=0 AND label=? LIMIT 1",
                [key],|r|r.get::<_,String>(0)).optional().map_err(db)?.unwrap_or_else(||all.name.clone())
        }else{all.name.clone()};
        return Ok(Authority::Restore{all,into,labels});
    }
    if p.box_info.role!="all"{
        // A no-op such as adding the same physical mailbox must not be
        // interpreted as a label mutation against hidden All Mail.
        if add.is_empty()&&rem.is_empty(){return Ok(Authority::ToZone(p.box_info.clone(),false));}
        return Err(Error::Unsupported);
    }
    Ok(Authority::ExistingLabels)
}
#[derive(Default)]
pub(super) struct WriteMetadata{
    // Keep exact Go Trash metadata only for moves this Rust writer performed.
    pub trash_before:BTreeMap<String,Option<BTreeSet<String>>>,
}

pub(super) struct GmailUpload{pub folder:String,pub home:GmailFolder,pub label:Option<String>}
pub(super) fn upload_folder(dbx:&Connection,id:&str)->Result<GmailUpload,Error>{
    let value=dbx.query_row("SELECT id,name,uid_validity,role,virtual,label,no_select
        FROM mailboxes WHERE id=? AND hidden=0",[id],|r|Ok((
            GmailFolder{id:r.get(0)?,name:r.get(1)?,epoch:r.get(2)?,role:r.get(3)?},
            r.get::<_,bool>(4)?,r.get::<_,String>(5)?,r.get::<_,bool>(6)?,
        ))).optional().map_err(db)?.ok_or(Error::Account)?;
    let (folder,is_virtual,label,no_select)=value;
    if no_select{return Err(Error::Rejected);}
    if is_virtual{
        let home=gmail_folder(dbx,"all")?;
        return Ok(if label.is_empty(){
            GmailUpload{folder:home.name.clone(),home,label:None}
        }else{
            GmailUpload{folder:folder.name,home,label:Some(canonical_label(&label))}
        });
    }
    if !matches!(folder.role.as_str(),"trash"|"junk")||folder.epoch==0{return Err(Error::Unsupported);}
    Ok(GmailUpload{folder:folder.name.clone(),home:folder,label:None})
}
pub(super) fn commit_upload(dbx:&mut Connection,upload:&GmailUpload,actual:u32,matched:Seen,
    raw:super::imap_wire::RemoteMessage,now:DateTime<Utc>,
)->Result<(String,States),Error>{
    use super::native_append::{Incoming,StoreMode,store_owned};
    if matched.key!=raw.upstream_id||!raw.upstream_thread.starts_with("gm:")
        ||upload.label.as_ref().is_some_and(|k|!matched.labels.contains(k)){
        return Err(Error::Uncertain);
    }
    let tx=dbx.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
    let graph=graph(&tx)?;
    if zone_epoch(&tx,&upload.home.id)?!=upload.home.epoch{return Err(Error::Uncertain);}
    let already:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM emails WHERE upstream_id=?)",
        [&matched.key],|r|r.get(0)).map_err(db)?;
    if already{return Err(Error::Uncertain);}
    let recorded=store_owned(&tx,&upload.home.id,upload.home.epoch,actual,&matched.words,&raw.raw,raw.received,now,
        Incoming{upstream:raw.upstream_id,thread:raw.upstream_thread,modseq:matched.modseq,mode:StoreMode::GmailExisting,
            body_structure:raw.layout,attachment:raw.attachment}).map_err(db)?;
    let mut states=recorded.states;
    if upload.home.role=="all"{
        let mut changes=Vec::new();
        let placed=Placed{id:recorded.id.clone(),uid:actual,key:matched.key.clone(),modseq:matched.modseq};
        set_virtual(&tx,&placed,&graph,&matched,&mut changes)?;
        changes.retain(|(kind,_,_)|*kind!="Email"); // creation already recorded
        if !changes.is_empty(){
            let (generation,seq)=rev(&tx)?;
            let at=now.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
            states.extend(state_frame(&tx,generation,seq,changes,&at).map_err(db)?);
        }
    }
    tx.commit().map_err(db)?;
    Ok((recorded.id,states))
}

pub(super) fn sent_draft(
    dbx:&mut Connection,from:&GmailObject,home:&GmailFolder,uid:u32,seen:Seen,
    raw:super::imap_wire::RemoteMessage,now:DateTime<Utc>,
)->Result<(String,States,String),Error>{
    if seen.key!=raw.upstream_id||!seen.labels.contains("\\Sent")||seen.words.contains("$draft"){
        return Err(Error::Uncertain);
    }
    let message_id=super::native_append::facts(&raw.raw).map_err(db)?.message_id;
    let tx=dbx.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
    let labels=graph(&tx)?;
    let (thread,mut states)=super::native_append::replace_known(&tx,&from.email,&from.key,&from.box_info.id,from.uid,
        from.box_info.epoch,&home.id,uid,home.epoch,true,&seen.words,raw,seen.modseq,now).map_err(db)?;
    let placed=Placed{id:from.email.clone(),uid,key:seen.key.clone(),modseq:seen.modseq};
    let mut changes=Vec::new();
    set_virtual(&tx,&placed,&labels,&seen,&mut changes)?;
    changes.retain(|(kind,_,_)|*kind!="Email");
    if !changes.is_empty(){
        let (generation,seq)=rev(&tx)?;
        let at=now.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
        states.extend(state_frame(&tx,generation,seq,changes,&at).map_err(db)?);
    }
    tx.commit().map_err(db)?;
    Ok((thread,states,message_id))
}
