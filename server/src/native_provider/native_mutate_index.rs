//! SQLite commit of a provider-confirmed physical Move or Expunge.
//! Never move/suppress a different row from a stale UID or UIDVALIDITY.
use chrono::{DateTime,Duration,Utc};
use rusqlite::{Connection,OptionalExtension,Transaction,TransactionBehavior,params};
use super::native_append::{StoreError,States,state_frame};

#[derive(Clone)]
pub(crate) struct Placement{
    pub email:String,pub mailbox:String,pub name:String,pub epoch:u32,pub uid:u32,
}
pub(crate) struct Mailbox{pub name:String,pub epoch:u32}
fn fail(_:rusqlite::Error)->StoreError{StoreError}
pub(crate) fn locate(db:&Connection,email:&str)->Result<Option<Placement>,StoreError>{
    let mut q=db.prepare("SELECT m.mailbox_id,b.name,b.uid_validity,m.uid
        FROM memberships m JOIN mailboxes b ON b.id=m.mailbox_id JOIN emails e ON e.id=m.email_id
        WHERE e.id=? AND e.orphaned_from='' AND b.hidden=0 AND b.virtual=0 AND b.no_select=0 LIMIT 2").map_err(fail)?;
    let now=q.query_map([email],|r|Ok(Placement{email:email.into(),mailbox:r.get(0)?,name:r.get(1)?,
        epoch:r.get(2)?,uid:r.get(3)?})).map_err(fail)?
        .collect::<rusqlite::Result<Vec<_>>>().map_err(fail)?;
    if now.len()>1{return Err(StoreError);}
    if let Some(first)=now.first(){
        let exact:i64=db.query_row("SELECT count(*) FROM memberships WHERE email_id=?",[email],|r|r.get(0)).map_err(fail)?;
        if exact!=1||first.epoch==0||first.uid==0{return Err(StoreError);}
    }
    Ok(now.into_iter().next())
}
pub(crate) fn mailbox(db:&Connection,id:&str)->Result<Option<Mailbox>,StoreError>{
    db.query_row("SELECT name,uid_validity FROM mailboxes WHERE id=? AND virtual=0 AND hidden=0 AND no_select=0",
        [id],|r|Ok(Mailbox{name:r.get(0)?,epoch:r.get(1)?})).optional().map_err(fail)
}
fn guard(tx:&Transaction<'_>,old:&Placement)->Result<(i64,i64),StoreError>{
    let current=locate(tx,&old.email)?.ok_or(StoreError)?;
    if current.uid!=old.uid||current.epoch!=old.epoch||current.mailbox!=old.mailbox||current.name!=old.name{
        return Err(StoreError);
    }
    let placements:i64=tx.query_row("SELECT count(*) FROM memberships WHERE email_id=?",[&old.email],|r|r.get(0)).map_err(fail)?;
    if placements!=1{return Err(StoreError);}
    tx.query_row("SELECT generation,seq FROM index_meta WHERE id=1 AND ready=1",
        [],|r|Ok((r.get(0)?,r.get(1)?))).map_err(fail)
}
fn stamp(now:DateTime<Utc>)->String{now.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string()}
pub(crate) fn move_ack(
    db:&mut Connection,old:&Placement,target:&str,expected:&Mailbox,target_uid:u32,now:DateTime<Utc>,
)->Result<States,StoreError>{
    let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(fail)?;
    let result=move_in(&tx,old,target,expected,target_uid,now)?;
    tx.commit().map_err(fail)?;
    Ok(result)
}
pub(super) fn move_in(
    tx:&Transaction<'_>,old:&Placement,target:&str,expected:&Mailbox,target_uid:u32,now:DateTime<Utc>,
)->Result<States,StoreError>{
    if target_uid==0||(target==old.mailbox&&target_uid==old.uid){return Err(StoreError);}
    let (generation,seq)=guard(&tx,old)?;
    let located=mailbox(&tx,target)?.ok_or(StoreError)?;
    if located.name!=expected.name||located.epoch==0||located.epoch!=expected.epoch{
        return Err(StoreError);
    }
    if tx.execute("DELETE FROM memberships WHERE mailbox_id=? AND uid=? AND email_id=?",
        params![old.mailbox,old.uid,old.email]).map_err(fail)?!=1{return Err(StoreError);}
    if tx.execute("INSERT INTO memberships(mailbox_id,uid,email_id,mod_seq) VALUES(?,?,?,0)",
        params![target,target_uid,old.email]).map_err(fail)?!=1{return Err(StoreError);}
    let states=if old.mailbox==target{States::new()}else{
        state_frame(&tx,generation,seq,vec![("Email",old.email.clone(),"updated"),
            ("Mailbox",old.mailbox.clone(),"counts"),("Mailbox",target.into(),"counts")],&stamp(now))?
    };
    Ok(states)
}
pub(crate) fn destroy_ack(db:&mut Connection,old:&Placement,now:DateTime<Utc>)->Result<States,StoreError>{
    let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(fail)?;
    let result=destroy_in(&tx,old,now)?;
    tx.commit().map_err(fail)?;
    Ok(result)
}
pub(super) fn destroy_in(tx:&Transaction<'_>,old:&Placement,now:DateTime<Utc>)->Result<States,StoreError>{
    let (generation,seq)=guard(&tx,old)?;
    let (thread,draft,structure):(String,bool,String)=tx.query_row(
        "SELECT thread_id,draft,coalesce(body_structure,'') FROM emails WHERE id=?",
        [&old.email],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(fail)?;
    let at=stamp(now.clone());
    if draft{
        let cutoff=now.checked_sub_signed(Duration::hours(24)).ok_or(StoreError)?;
        tx.execute("DELETE FROM deleted_drafts WHERE julianday(deleted_at)<=julianday(?)",
            [stamp(cutoff)]).map_err(fail)?;
        tx.execute("INSERT INTO deleted_drafts(email_id,body_structure,deleted_at) VALUES(?,?,?)
            ON CONFLICT(email_id) DO UPDATE SET body_structure=excluded.body_structure,deleted_at=excluded.deleted_at",
            params![old.email,structure,at]).map_err(fail)?;
    }
    if tx.execute("DELETE FROM memberships WHERE mailbox_id=? AND uid=? AND email_id=?",
        params![old.mailbox,old.uid,old.email]).map_err(fail)?!=1{return Err(StoreError);}
    tx.execute("DELETE FROM email_refs WHERE email_id=?",[&old.email]).map_err(fail)?;
    if tx.execute("DELETE FROM emails WHERE id=?",[&old.email]).map_err(fail)?!=1{return Err(StoreError);}
    let remains:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM emails WHERE thread_id=?)",
        [&thread],|r|r.get(0)).map_err(fail)?;
    let states=state_frame(&tx,generation,seq,vec![("Email",old.email.clone(),"destroyed"),
        ("Thread",thread,if remains{"updated"}else{"destroyed"}),("Mailbox",old.mailbox.clone(),"counts")],&at)?;
    Ok(states)
}
