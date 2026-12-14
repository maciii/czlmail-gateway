//! Main/account schema startup for the explicitly owned Rust candidate.
//! Existing files are inspected but never migrated in place. A brand new
//! candidate folder is initialized with the Go table/column/index layout.
use chrono::{DateTime,Utc};
use rusqlite::{Connection,OpenFlags,TransactionBehavior,params};
use std::{fs::{self,File,OpenOptions},path::{Path,PathBuf},time::Duration};

const MAIN:&str=include_str!("legacy_main.sql");
const ACCOUNT:&str=include_str!("legacy_index.sql");
const LEASE:&str=".czlmail-rust-owner";
const INCOMPLETE:&str=".czlmail-rust-incomplete";

#[derive(Debug,thiserror::Error,PartialEq,Eq)]
pub enum SchemaError{
    #[error("the existing database has an unsupported Go layout")]
    Layout,
    #[error("the explicit Rust data-root lease could not be acquired")]
    Busy,
    #[error("an empty owned candidate directory could not be created")]
    Ownership,
    #[error("the candidate database could not be opened")]
    Storage,
}
fn sql(_:rusqlite::Error)->SchemaError{SchemaError::Storage}
fn fs_error(_:std::io::Error)->SchemaError{SchemaError::Ownership}
fn ordinary(m:&fs::Metadata)->bool{
    if m.file_type().is_symlink(){return false;}
    #[cfg(windows)] {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes()&0x400!=0{return false;}
    }
    true
}
fn directory(p:&Path)->Result<(),SchemaError>{
    let m=fs::symlink_metadata(p).map_err(fs_error)?;
    if ordinary(&m)&&m.is_dir(){Ok(())}else{Err(SchemaError::Ownership)}
}
fn leaf(p:&Path)->Result<(),SchemaError>{
    let m=fs::symlink_metadata(p).map_err(fs_error)?;
    if ordinary(&m)&&m.is_file(){Ok(())}else{Err(SchemaError::Ownership)}
}
fn new_file(path:&Path)->Result<File,SchemaError>{
    let mut opts=OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]{
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).map_err(fs_error)
}
fn create_dir(path:&Path)->Result<(),SchemaError>{
    let mut builder=fs::DirBuilder::new();
    #[cfg(unix)]{
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).map_err(fs_error)
}
fn exists(path:&Path)->Result<bool,SchemaError>{
    match fs::symlink_metadata(path){
        Ok(_)=>Ok(true),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),
        Err(e)=>Err(fs_error(e)),
    }
}
fn canonical_dir(path:&Path)->Result<PathBuf,SchemaError>{
    if !path.is_absolute()||path.parent().is_none()||
        path.components().any(|c|matches!(c,std::path::Component::ParentDir)){
        return Err(SchemaError::Ownership);
    }
    for ancestor in path.ancestors(){directory(ancestor)?;}
    path.canonicalize().map_err(fs_error)
}
fn exclusive_copy_file(path:&Path)->Result<Connection,SchemaError>{
    leaf(path)?;
    let db=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NOFOLLOW)
        .map_err(sql)?;
    db.busy_timeout(Duration::from_secs(5)).map_err(sql)?;
    db.pragma_update(None,"trusted_schema",false).map_err(sql)?;
    db.pragma_update(None,"foreign_keys",true).map_err(sql)?;
    Ok(db)
}
fn initialize(db:&mut Connection,ddl:&str)->Result<(),SchemaError>{
    // Same Go writer pragmas; the caller only reaches this for a newly
    // created path. Existing files never have their journal mode changed.
    db.pragma_update(None,"journal_mode","WAL").map_err(sql)?;
    db.pragma_update(None,"synchronous","NORMAL").map_err(sql)?;
    let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sql)?;
    tx.execute_batch(ddl).map_err(sql)?;
    tx.commit().map_err(sql)
}

/// File lease coordinates Rust owners only. Old Go does not participate: it
/// must already be stopped and outside the caller-owned snapshot. Keep this
/// object alive until the application and all support connections are closed.
pub struct CatalogueLease{path:PathBuf,_file:File}
impl CatalogueLease{
    fn take(path:PathBuf)->Result<Self,SchemaError>{
        let lease=path.join(LEASE);
        let file=match new_file(&lease){
            Ok(f)=>f,
            Err(_) if exists(&lease)?=>{
                leaf(&lease)?;
                OpenOptions::new().read(true).write(true).open(&lease).map_err(fs_error)?
            }
            Err(e)=>return Err(e),
        };
        file.try_lock().map_err(|_|SchemaError::Busy)?;
        Ok(Self{path,_file:file})
    }
    pub fn open_closed_copy(path:&Path)->Result<Self,SchemaError>{
        let path=canonical_dir(path)?;
        if exists(&path.join(INCOMPLETE))?{return Err(SchemaError::Layout);}
        let owned=Self::take(path)?;
        let catalogue=owned.open_main()?;
        inspect_main(&catalogue)?;
        drop(catalogue);
        Ok(owned)
    }
    /// Only create a new empty fixture root. Never use for a populated
    /// path, and never delete an incomplete path on the user's behalf.
    pub fn create_empty(path:&Path)->Result<Self,SchemaError>{
        let parent=path.parent().ok_or(SchemaError::Ownership)?;
        canonical_dir(parent)?;
        create_dir(path)?;
        let path=canonical_dir(path)?;
        let _marker=new_file(&path.join(INCOMPLETE))?;
        let leased=Self::take(path.clone())?;
        for sub in ["upstreams","blobs","cache","cache/mail"]{create_dir(&path.join(sub))?;}
        drop(new_file(&path.join("gateway.sqlite"))?);
        let mut db=leased.open_main()?;
        initialize(&mut db,MAIN)?;
        inspect_main(&db)?;
        drop(db);
        drop(_marker);
        fs::remove_file(path.join(INCOMPLETE)).map_err(fs_error)?;
        Ok(leased)
    }
    pub(crate) fn open_main(&self)->Result<Connection,SchemaError>{
        exclusive_copy_file(&self.path.join("gateway.sqlite"))
    }
    pub(crate) fn root(&self)->&Path{&self.path}
    #[cfg(feature="provider-source")]
    pub(crate) fn account_index_exists(&self,account:&str)->Result<bool,SchemaError>{
        if !crate::mailindex::Index::valid_id(account){return Err(SchemaError::Ownership);}
        let root=self.path.join("upstreams");
        directory(&root)?;
        let candidate=root.join(format!("{account}.sqlite"));
        if exists(&candidate)?{leaf(&candidate)?;return Ok(true);}
        Ok(false)
    }
    pub fn create_account_index(&mut self,account:&str,now:DateTime<Utc>)->Result<(),SchemaError>{
        if !crate::mailindex::Index::valid_id(account){return Err(SchemaError::Ownership);}
        let root=self.path.join("upstreams");
        directory(&root)?;
        let leaf=root.join(format!("{account}.sqlite"));
        drop(new_file(&leaf)?);
        let mut db=exclusive_copy_file(&leaf)?;
        db.pragma_update(None,"journal_mode","WAL").map_err(sql)?;
        db.pragma_update(None,"synchronous","NORMAL").map_err(sql)?;
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sql)?;
        tx.execute_batch(ACCOUNT).map_err(sql)?;
        let stamp=now.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
        tx.execute("INSERT INTO index_meta(id,generation,seq,mailbox_seq,email_seq,thread_seq,min_seq,ready,updated_at)
            VALUES(1,?,0,0,0,0,0,0,?)",params![now.timestamp(),stamp]).map_err(sql)?;
        tx.commit().map_err(sql)?;
        inspect_index(&db)?;
        Ok(())
    }
}
#[cfg(feature="provider-source")]
pub(crate) fn owned_provider_attempt_path(root:&Path)->Result<PathBuf,SchemaError>{
    // This name is independent of upstream folders and hidden from Go.
    let verified=canonical_dir(root)?;
    let path=verified.join(".czlmail-rust-provider-intents.sqlite");
    if !exists(&path)? {
        match new_file(&path){
            Ok(file)=>file.sync_all().map_err(fs_error)?,
            Err(_) if exists(&path)?=>{},
            Err(e)=>return Err(e),
        }
    }
    leaf(&path)?;
    Ok(path)
}

fn inspect(db:&Connection,layouts:&[(&str,&[&str])])->Result<(),SchemaError>{
    for (table,columns) in layouts{
        let is_table:bool=db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)",[table],|r|r.get(0)
        ).map_err(sql)?;
        if !is_table{return Err(SchemaError::Layout);}
        let mut q=db.prepare("SELECT name FROM pragma_table_info(?)").map_err(sql)?;
        let known=q.query_map([table],|r|r.get::<_,String>(0)).map_err(sql)?
            .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>().map_err(sql)?;
        if columns.iter().any(|column|!known.contains(*column)){return Err(SchemaError::Layout);}
    }
    Ok(())
}
pub fn inspect_main(db:&Connection)->Result<(),SchemaError>{
    inspect(db,&[
        ("meta",&["key","value","updated_at"]),
        ("settings",&["key","value","updated_at","updated_by"]),
        ("users",&["id","public_id","email","name","password_hash","role","disabled","last_login_at","created_at","updated_at"]),
        ("admin_sessions",&["id","token_hash","user_id","ip","user_agent","created_at","last_seen_at","expires_at"]),
        ("app_passwords",&["id","public_id","user_id","name","prefix","hash","last_used_at","last_used_ip","created_at"]),
        ("audit_logs",&["id","public_id","actor_id","actor_email","method","path","params","status","code","ip","trace_id","created_at"]),
        ("push_subscriptions",&["id","public_id","user_public_id","credential_id","device_client_id","url","p256dh","auth",
            "verification_code","verified","expires","types","email_push","created_at","updated_at"]),
        ("upstreams",&["id","public_id","user_id","kind","name","email","imap_host","imap_port","imap_tls","imap_username",
            "smtp_host","smtp_port","smtp_tls","smtp_username","password_sealed","smtp_password_sealed","oauth_token_sealed",
            "proxy_mode","proxy_url","proxy_password_sealed","paused","is_default","address_pending","status","status_code",
            "status_since","last_error","server_caps","sent_copy"]),
        ("upstream_metric_hours",&["account_id","hour","requests","rate_limited","push_count","push_buckets"]),
        ("email_submissions",&["id","public_id","account_id","identity_id","email_id","thread_id","envelope","send_at",
            "undo_status","delivery_status","content_hash","message_id","created_at"]),
        ("identities",&["id","public_id","account_id","source","provider_key","email","name","reply_to","bcc","text_signature",
            "html_signature","created_at","updated_at"]),
        ("object_changes",&["seq","account_id","type","object_id","kind","created_at"]),
        ("object_change_floors",&["account_id","type","min_seq"]),
        ("oauth_apps",&["provider","client_id","client_secret_sealed","tenant","secret_expires_at","updated_at"])
    ])
}
pub fn inspect_index(db:&Connection)->Result<(),SchemaError>{
    inspect(db,&[
        ("index_meta",&["id","generation","seq","mailbox_seq","email_seq","thread_seq","min_seq","ready","last_full_sync","updated_at"]),
        ("mailboxes",&["id","name","delimiter","parent_id","role","attrs","no_select","subscribed","sort_order","upstream_id",
            "hidden","virtual","label","uid_validity","uid_next","highest_mod_seq","messages","unseen","synced_at","changed_at"]),
        ("emails",&["id","thread_id","upstream_id","upstream_thread_id","message_id","in_reply_to","refs","subject",
            "from_addr","sender","reply_to","to_addr","cc","bcc","sent_at","received_at","size","preview","has_attachment",
            "keywords","seen","flagged","draft","answered","body_structure","orphaned_from","trash_labels","created_at"]),
        ("memberships",&["mailbox_id","uid","email_id","mod_seq"]),
        ("email_refs",&["message_id","email_id"]),
        ("changelog",&["seq","type","object_id","kind","created_at"]),
        ("deleted_drafts",&["email_id","body_structure","deleted_at"]),
    ])
}
