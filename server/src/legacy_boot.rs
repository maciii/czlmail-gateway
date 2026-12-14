//! Assemble the native Rust application from the legacy public startup
//! configuration and a detached, already closed Go database. Rehearsal only:
//! no listener, credentials, environment lookup, migration or provider startup.
use crate::protocol::{Application, Authenticator, DetachedKeywordMount,
    keyword_update::KeywordWorkerError, keyword_writer::KeywordRecoveryBackend};
use crate::{admin_web::AdminWeb, startup};
use http::{Request, Response};
use std::{collections::BTreeMap, fs, io, path::{Path, PathBuf}};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyCommand {
    Serve,
    RotateKey,
    Version,
}

pub fn legacy_command(first_argument: Option<&str>) -> Result<LegacyCommand, BootError> {
    match first_argument {
        None | Some("") => Ok(LegacyCommand::Serve),
        Some("rotate-key") => Ok(LegacyCommand::RotateKey),
        Some("version") => Ok(LegacyCommand::Version),
        Some(_) => Err(BootError::UnknownCommand),
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BootError {
    #[error("unknown command (commands: rotate-key, version)")]
    UnknownCommand,
    #[error("legacy public configuration rejected")]
    PublicConfig,
    #[error("detached snapshot is not a clean existing legacy layout")]
    Snapshot,
    #[error("legacy-compatible application could not be opened")]
    Application,
    #[error("production serve/migration/keyring/provider lifecycle is not installed")]
    ProductionUnavailable,
}

/// The caller obtained exclusive ownership of this disposable snapshot after
/// the original writer exited. We inspect the concrete on-disk layout; these
/// checks are not an interprocess lease and do not grant live profile access.
pub struct DetachedSnapshot {
    path: PathBuf,
}

fn ordinary(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    true
}

fn no_sidecar(dir: &Path, base: &str) -> bool {
    ["-wal", "-shm", "-journal"].iter().all(|suffix| {
        matches!(fs::symlink_metadata(dir.join(format!("{base}{suffix}"))),
            Err(e) if e.kind() == io::ErrorKind::NotFound)
    })
}

impl DetachedSnapshot {
    /// This disposal-only command is intentionally not wired to the default
    /// CLI. Closure/key parsing/network adapters remain outside this method.
    pub fn rotate_detached_envelopes(
        &mut self,codec:&mut impl crate::legacy_rotation::DetachedEnvelopeCodec,
        now:chrono::DateTime<chrono::Utc>,
    )->Result<usize,crate::legacy_rotation::RotateError>{
        use crate::legacy_rotation::RotateError;
        use rusqlite::{Connection,OpenFlags};
        if !no_sidecar(&self.path,"gateway.sqlite"){return Err(RotateError::Store);}
        let mut db=Connection::open_with_flags(self.path.join("gateway.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NOFOLLOW)
            .map_err(|_|RotateError::Store)?;
        db.pragma_update(None,"trusted_schema",false).map_err(|_|RotateError::Store)?;
        db.busy_timeout(std::time::Duration::from_secs(5)).map_err(|_|RotateError::Store)?;
        crate::legacy_rotation::rotate(&mut db,codec,now)
    }

    pub fn claim_closed_copy(root: &Path) -> Result<Self, BootError> {
        if !root.is_absolute() || root.parent().is_none() {
            return Err(BootError::Snapshot);
        }
        for p in root.ancestors() {
            let meta = fs::symlink_metadata(p).map_err(|_| BootError::Snapshot)?;
            if !ordinary(&meta) || !meta.is_dir() {
                return Err(BootError::Snapshot);
            }
        }
        let canonical = root.canonicalize().map_err(|_| BootError::Snapshot)?;
        let leaf = canonical.join("gateway.sqlite");
        let main = fs::symlink_metadata(leaf).map_err(|_| BootError::Snapshot)?;
        if !ordinary(&main) || !main.is_file() || !no_sidecar(&canonical, "gateway.sqlite") {
            return Err(BootError::Snapshot);
        }
        let data = canonical.join("upstreams");
        let upstreams = fs::symlink_metadata(&data).map_err(|_| BootError::Snapshot)?;
        if !ordinary(&upstreams) || !upstreams.is_dir() {
            return Err(BootError::Snapshot);
        }
        // Treat all entries as part of a bounded detached fixture. No URI,
        // alternate secret/profile filename, symlink or live WAL accepted.
        for result in fs::read_dir(&data).map_err(|_| BootError::Snapshot)? {
            let entry = result.map_err(|_| BootError::Snapshot)?;
            let filename = entry.file_name();
            let name = filename.to_str().ok_or(BootError::Snapshot)?;
            let id = name.strip_suffix(".sqlite").ok_or(BootError::Snapshot)?;
            let meta = fs::symlink_metadata(entry.path()).map_err(|_| BootError::Snapshot)?;
            if !crate::mailindex::Index::valid_id(id) || !ordinary(&meta)
                || !meta.is_file() || !no_sidecar(&data, name)
            {
                return Err(BootError::Snapshot);
            }
        }
        Ok(Self { path: canonical })
    }
}

/// Actual native read application acquired from the legacy startup shape.
/// Closing consumes the graph, drops the connections, and returns custody of
/// the original detached directory to its previous owner; never alter its schema.
pub struct ExistingGateway<A> {
    snapshot: DetachedSnapshot,
    application: Application<A>,
    admin_web: Option<AdminWeb>,
    public:serde_json::Value,
    started:chrono::DateTime<chrono::Utc>,
    base:String,
    version:String,
}

impl<A: Authenticator> ExistingGateway<A> {
    /// Nonsecret settings only. The path is the owned copy, irrespective of
    /// what the live configuration would have used for GATEWAY_DATA_DIR.
    pub fn open_copy(
        snapshot: DetachedSnapshot, public: &BTreeMap<String, String>, version: &str, auth: A,
    ) -> Result<Self, BootError> {
        let projected = startup::project(public, true);
        if projected.get("error").is_some() {
            return Err(BootError::PublicConfig);
        }
        let base = public.get("GATEWAY_BASE_URL").ok_or(BootError::PublicConfig)?;
        let application = Application::open(&snapshot.path, base.trim(), version, auth)
            .map_err(|_| BootError::Application)?;
        let base=startup::origin(base.trim()).map_err(|_|BootError::PublicConfig)?;
        let started:chrono::DateTime<chrono::Utc>=std::time::SystemTime::now().into();
        Ok(Self{snapshot,application,admin_web:None,public:projected["public"].clone(),
            started,base,version:version.into()})
    }


    #[cfg(feature="socket-host")]
    pub(crate) fn configured_listener(&self)->&str{
        self.public.as_array().into_iter().flatten().find(|row|row["name"]=="GATEWAY_LISTEN")
            .and_then(|row|row["value"].as_str()).unwrap_or(":8080")
    }

    pub(crate) fn detached_system_status(&self,req:&Request<Vec<u8>>,online:usize)->Option<Response<Vec<u8>>>{
        let view=crate::protocol::system_read::SystemSnapshot{root:&self.snapshot.path,env:&self.public,
            version:&self.version,base:&self.base,since:&self.started,online,
            web:self.admin_web.as_ref().is_some_and(AdminWeb::installed)};
        self.application.route_in_detached_system_rehearsal(req,view)
    }

    pub(crate) fn application_ref(&self) -> &Application<A> {&self.application}


    pub(crate) fn own_folder_sync_db(&self,account:&str,lease:&crate::protocol::RunnerLease)
        ->Result<rusqlite::Connection,crate::mailindex::folder_sync::SyncError>{
        use crate::mailindex::{Index,folder_sync::SyncError};
        if !self.application.account_runner(account,lease){return Err(SyncError::Stale);}
        Index::open_detached_writer(&self.snapshot.path,account).map_err(|_|SyncError::Storage)
    }

    pub(crate) fn own_detached_retention(&self) -> Result<std::sync::Arc<crate::maintenance::DetachedMaintenance>,BootError>{
        use rusqlite::{Connection,OpenFlags};
        let db=Connection::open_with_flags(self.snapshot.path.join("gateway.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(|_|BootError::Application)?;
        db.pragma_update(None,"trusted_schema",false).map_err(|_|BootError::Application)?;
        db.busy_timeout(std::time::Duration::from_secs(5)).map_err(|_|BootError::Application)?;
        Ok(std::sync::Arc::new(crate::maintenance::DetachedMaintenance::from_owned_catalogue(db)))
    }

    pub fn application(&mut self) -> &mut Application<A> {
        &mut self.application
    }

    /// Attach a trusted audited export or an explicit missing-export responder.
    /// No executable JavaScript is generated or altered by the Rust gateway.
    pub fn mount_legacy_admin_assets(&mut self, admin_web: AdminWeb) {
        self.admin_web = Some(admin_web);
    }

    pub fn route(&self, req: Request<Vec<u8>>) -> Option<Response<Vec<u8>>> {
        if let Some(response) = self.admin_web.as_ref().and_then(|web| web.route(&req)) {
            return Some(response);
        }
        self.application.route(req)
    }

    pub fn route_detached<B: KeywordRecoveryBackend>(
        &self, req: Request<Vec<u8>>, mount: &DetachedKeywordMount<B>,
    ) -> Option<Response<Vec<u8>>> {
        self.application.route_in_detached_keyword_rehearsal(req, mount)
    }

    pub fn repair_detached<B: KeywordRecoveryBackend>(
        &self, mount: &DetachedKeywordMount<B>,
    ) -> Result<bool, KeywordWorkerError> {
        self.application.repair_detached_keywords(mount)
    }

    pub fn route_detached_mailboxes<B: crate::protocol::mailbox_set::OwnedMailboxPort>(
        &self, req: Request<Vec<u8>>, mount: &crate::protocol::DetachedMailboxMount<B>,
    ) -> Option<Response<Vec<u8>>> {
        self.application.route_in_detached_mailbox_rehearsal(req, mount)
    }

    pub fn route_detached_blobs<S: crate::protocol::blob_routes::UploadIdentitySource>(
        &self, req: Request<Vec<u8>>, blobs: &crate::protocol::blob_routes::DetachedBlobs<S>,
    ) -> Option<Response<Vec<u8>>> {
        self.application.route_in_detached_blob_rehearsal(req, blobs)
    }

    pub fn route_detached_submission<D: crate::protocol::submission_set::AccountDelivery>(
        &self, req: Request<Vec<u8>>, mount: &crate::protocol::DetachedSubmissionMount<D>,
    ) -> Option<Response<Vec<u8>>> {
        self.application.route_in_detached_submission_rehearsal(req,mount)
    }

    pub fn route_detached_identity<B: crate::protocol::identity_set::IdentityCommands>(
        &self, req: Request<Vec<u8>>, mount: &crate::protocol::DetachedIdentityMount<B>,
    ) -> Option<Response<Vec<u8>>> {
        self.application.route_in_detached_identity_rehearsal(req, mount)
    }

    pub fn route_detached_batch_email<B: crate::protocol::batch_email::OwnedEmailChanges>(
        &self, req: Request<Vec<u8>>, mount: &crate::protocol::DetachedBatchEmailMount<B>,
    ) -> Option<Response<Vec<u8>>> {
        self.application.route_in_detached_batch_email_rehearsal(req, mount)
    }


    pub fn route_detached_mail_writes<A:crate::protocol::email_import::AccountAppender,
        B:crate::protocol::batch_email::OwnedEmailChanges>(
        &self,req:Request<Vec<u8>>,mount:&crate::protocol::DetachedMailWriteMount<A,B>,
    )->Option<Response<Vec<u8>>>{
        self.application.route_in_detached_mail_writes(req,mount)
    }

    pub fn route_detached_import<P: crate::protocol::email_import::AccountAppender>(
        &self,req:Request<Vec<u8>>,mount:&crate::protocol::DetachedImportMount<P>,
    )->Option<Response<Vec<u8>>>{
        self.application.route_in_detached_import_rehearsal(req,mount)
    }


    /// Explicit mail download from the same already claimed detached snapshot.
    /// The ordinary route stays unchanged; no real provider is opened.

    /// Bind optional retained m/p sources to the same independently observed
    /// catalogue user and worker lease, never a client-supplied path.
    pub fn mount_detached_import_cache<P:crate::protocol::email_import::AccountAppender>(
        &self,import:&mut crate::protocol::email_import::ImportService<P>,
        lease:&crate::protocol::RunnerLease,
    )->Result<(),BootError>{
        let account=import.account();
        if !self.application.runner_matches_user(account,import.user(),lease){
            return Err(BootError::Application);
        }
        let source=crate::protocol::cached_mail::OwnedRead::bound(
            self.snapshot.path.clone(),account.to_owned(),lease.clone());
        import.bind_cache(source).map_err(|_|BootError::Application)
    }

    #[cfg(feature="provider-source")]
    pub(crate) fn install_native_cached_values(&mut self,account:&str,lease:&crate::protocol::RunnerLease,
        source:crate::native_provider::NativePorts)->Result<(),BootError>{
        if !self.application.account_runner(account,lease){return Err(BootError::Application);}
        let path=self.snapshot.path.clone();
        let reader=crate::protocol::cached_mail::OwnedRead::bound(path,account.into(),lease.clone())
            .with_fallback(std::sync::Arc::new(source));
        self.application.mount_detached_cached_values(account.into(),reader);
        Ok(())
    }
    #[cfg(feature="provider-source")]
    pub(crate) fn route_detached_native_mail(&self,req:Request<Vec<u8>>,lease:&crate::protocol::RunnerLease,
        now:chrono::DateTime<chrono::Utc>,source:&crate::native_provider::NativePorts)->Option<Response<Vec<u8>>>{
        self.application.route_account_cache(req,&self.snapshot.path,lease,now,Some(source))
    }
    pub(crate) fn install_detached_cached_values(&mut self,account:&str,lease:&crate::protocol::RunnerLease)
        ->Result<(),BootError>{
        if !self.application.account_runner(account,lease){return Err(BootError::Application);}
        let path=self.snapshot.path.clone();
        self.application.mount_detached_cached_values(account.into(),
            crate::protocol::cached_mail::OwnedRead::bound(path,account.into(),lease.clone()));
        Ok(())
    }
    
    pub fn route_detached_cached_mail(
        &self,req:Request<Vec<u8>>,lease:&crate::protocol::RunnerLease,now:chrono::DateTime<chrono::Utc>,
    )->Option<Response<Vec<u8>>>{
        self.application.route_in_detached_cache_rehearsal(req,&self.snapshot.path,lease,now)
    }

    pub fn route_detached_bundle(
        &self,req:Request<Vec<u8>>,routes:&crate::protocol::DetachedRoutes<'_>,
    )->Option<Response<Vec<u8>>>{
        self.application.route_in_detached_bundle_rehearsal(req,routes)
    }

    /// Before calling, drop all runner/mount backends and requests still owned
    /// by the caller. Until a production scheduler exists this type has none.
    pub fn close(self) -> DetachedSnapshot {
        let Self { snapshot, application,.. } = self;
        drop(application);
        snapshot
    }
}

pub type DetachedLegacyGateway = ExistingGateway<
    crate::protocol::BasicAuthenticator<crate::protocol::BasicLimiter<crate::protocol::ProcessClock>>>;

impl DetachedLegacyGateway {
    /// Use the real legacy app-password verifier and stored admin cookie
    /// hashes on an already detached snapshot. Basic admission requires the
    /// host to install a trusted peer; no forwarding header is trusted here.
    /// No new credentials, last-seen or session-renewal writes occur.
    pub fn open_authenticated_copy(
        snapshot: DetachedSnapshot,
        public: &BTreeMap<String, String>,
        version: &str,
    ) -> Result<Self, BootError> {
        use crate::protocol::{BasicAuthenticator, BasicLimiter, ProcessClock,
            session_auth::{LegacyAdminSessions,SystemSessionClock}};
        let path = snapshot.path.join("gateway.sqlite");
        let conn = rusqlite::Connection::open_with_flags(path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW)
            .map_err(|_| BootError::Application)?;
        let sessions = LegacyAdminSessions::from_owned_catalogue(conn, SystemSessionClock)
            .map_err(|_| BootError::Application)?;
        let auth = BasicAuthenticator::new(BasicLimiter::new(ProcessClock::default()));
        let mut gateway = Self::open_copy(snapshot, public, version, auth)?;
        gateway.application.install_detached_admin_reads(sessions);
        Ok(gateway)
    }
}
