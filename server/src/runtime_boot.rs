//! Compose the opted-in Rust Gateway from the exact existing Go layout and
//! real legacy key envelopes. Merely preparing this graph opens no listener,
//! starts no provider, and touches nothing outside the explicit data root.
use crate::{
    gateway_host::{DetachedHost,PendingClose},
    go_keyring::{KeyError,LegacyKeyring,MasterKey,Rotation},
    legacy_boot::{BootError,DetachedLegacyGateway,DetachedSnapshot},
    legacy_rotation::RotateError,
    legacy_schema::{CatalogueLease,SchemaError},
    protocol::{BasicAuthenticator,BasicLimiter,ProcessClock},
};
use chrono::{DateTime,Utc};
use std::{collections::BTreeMap,path::Path};
use crate::admin_web::AdminWeb;

pub type RustHost=DetachedHost<BasicAuthenticator<BasicLimiter<ProcessClock>>>;

#[derive(Clone,Copy)]
pub enum DataMode{ClosedGoCopy,NewCandidate}
#[derive(Debug,thiserror::Error)]
pub enum RuntimeError{
    #[error("explicit Rust launch permission is required")]
    Disabled,
    #[error("the selected Go source data is unavailable")]
    Boot(#[from] BootError),
    #[error("schema or exclusive Rust ownership failed")]
    Storage(#[from] SchemaError),
    #[error("the supplied master key could not open the selected catalogue")]
    Key(#[from] KeyError),
    #[error("the owned Go key-envelope transaction failed")]
    Rotation(#[from] RotateError),
}
pub struct PreparedRuntime{
    host:RustHost,
    ring:std::sync::Arc<LegacyKeyring>,
    lease:CatalogueLease,
    accounts:crate::protocol::admin_accounts::AdminAccounts,
}
impl PreparedRuntime{
    pub fn open(
        explicit_rollout:bool,root:&Path,mode:DataMode,public:&BTreeMap<String,String>,
        version:&str,key:MasterKey,assets:Option<AdminWeb>,now:DateTime<Utc>,
    )->Result<Self,RuntimeError>{
        if !explicit_rollout{return Err(RuntimeError::Disabled);}
        let checked=crate::startup::project(public,true);
        if checked.get("error").is_some(){return Err(BootError::PublicConfig.into());}
        let lease=match mode{
            DataMode::ClosedGoCopy=>CatalogueLease::open_closed_copy(root)?,
            DataMode::NewCandidate=>CatalogueLease::create_empty(root)?,
        };
        let mut connection=lease.open_main()?;
        let ring=match mode{
            DataMode::ClosedGoCopy=>LegacyKeyring::load_existing(&connection,key)?,
            DataMode::NewCandidate=>LegacyKeyring::initialize_empty(&mut connection,key,now)?,
        };
        drop(connection);
        let owned=DetachedSnapshot::claim_closed_copy(lease.root())?;
        let graph:DetachedLegacyGateway=DetachedLegacyGateway::open_authenticated_copy(owned,public,version)?;
        let mut host=DetachedHost::from_gateway(graph,assets);
        host.configure_public_peers(public)?;
        let secure=public.get("GATEWAY_BASE_URL").and_then(|b|crate::startup::origin(b.trim()).ok()).is_some_and(|b|b.starts_with("https://"));
        let ring=std::sync::Arc::new(ring);
        let base=public.get("GATEWAY_BASE_URL").map(String::as_str).ok_or(BootError::PublicConfig)?;
        let accounts=crate::protocol::admin_accounts::AdminAccounts::from_owner(lease.open_main()?,secure)
            .with_oauth_settings(ring.clone(),base).map_err(|_|BootError::PublicConfig)?;
        host.bind_runtime_admin_accounts(accounts.clone()).map_err(|_|BootError::Application)?;
        Ok(Self{host,ring,lease,accounts})
    }
    pub fn issue_setup(&self,now:DateTime<Utc>)->Result<Option<zeroize::Zeroizing<String>>,RuntimeError>{
        self.accounts.issue_setup(now).map_err(|_|BootError::Application.into())
    }
    /// Construct an explicitly approved normal IMAP/SMTP provider from the
    /// old catalogue, without starting any network operation on construction.
    #[cfg(feature="provider-source")]
    pub fn create_native_index(&mut self,explicit:bool,user:&str,account:&str,lease:&crate::protocol::RunnerLease,
        when:DateTime<Utc>,
    )->Result<(),RuntimeError>{
        if !explicit{return Err(RuntimeError::Disabled);}
        if !self.host.may_provision_provider_index(user,account,lease){return Err(BootError::Application.into());}
        self.lease.create_account_index(account,when)?;
        Ok(())
    }
    #[cfg(feature="provider-source")]
    pub fn prepare_native_ports(&self,explicit:bool,user:&str,account:&str,lease:&crate::protocol::RunnerLease)
        ->Result<crate::native_provider::NativePorts,crate::native_provider::ProviderError>{
        use crate::native_provider::{NativeAccount,NativePorts,ProviderError};
        if !explicit{return Err(ProviderError::Disabled);}
        let (index,events)=self.host.owned_provider_context(user,account,lease)?;
        let catalogue=self.lease.open_main().map_err(|_|ProviderError::Account)?;
        let provider=NativeAccount::own(catalogue,self.ring.clone(),user,account,lease,explicit)?;
        let journal=crate::native_provider::Journal::open(self.lease.root(),account)?;
        Ok(NativePorts::new(account.into(),index,provider,events,journal))
    }


    /// Build one optional account-bound Email/set + Email/import family over
    /// the exact same native writer. No incoming HTTP request can mount it.
    #[cfg(feature="provider-source")]
    pub fn own_native_email_routes(&self,explicit:bool,user:&str,account:&str,lease:&crate::protocol::RunnerLease)
        ->Result<crate::native_provider::NativeEmailRoutes,crate::native_provider::ProviderError>{
        use crate::native_provider::{NativeEmailRoutes,ProviderError};
        use crate::protocol::{
            DetachedImportMount,DetachedMailWriteMount,DetachedMailboxMount,batch_index::SqliteEmailChanges,email_import::ImportService,
            mailbox_index::SqliteMailboxPort,
        };
        let ports=self.prepare_native_ports(explicit,user,account,lease)?;
        let source=| |self.host.owned_provider_context(user,account,lease).map(|(db,_)|db);
        let uploads=crate::uploads::OwnedUploads::claim_existing(&self.lease.root().join("blobs"))
            .map_err(|_|ProviderError::Protocol)?;
        let drafts=ImportService::from_owned_parts(user.into(),account.into(),source()?,uploads.clone(),ports.clone());
        let import=ImportService::from_owned_parts(user.into(),account.into(),source()?,uploads,ports.clone());
        let changes=SqliteEmailChanges::new(source()?,ports.clone());
        let mailbox=DetachedMailboxMount::new(user.into(),account.into(),lease.clone(),
            SqliteMailboxPort::new(source()?,ports.clone()));
        Ok(NativeEmailRoutes{ports,mail:DetachedMailWriteMount::new(lease.clone(),drafts,changes),
            import:DetachedImportMount::new(lease.clone(),import),mailbox})
    }
    pub fn claim_uploads<S:crate::protocol::blob_routes::UploadIdentitySource>(
        &self,source:S,
    )->Result<crate::protocol::blob_routes::DetachedBlobs<S>,RuntimeError>{
        let dir=self.lease.root().join("blobs");
        let store=crate::uploads::OwnedUploads::claim_existing(&dir).map_err(|_|BootError::Application)?;
        Ok(crate::protocol::blob_routes::DetachedBlobs::new(store,source))
    }
    pub fn host(&mut self)->&mut RustHost{&mut self.host}
    pub(crate) fn ring(&self)->&LegacyKeyring{&self.ring}
    pub(crate) fn owner(&self)->&CatalogueLease{&self.lease}
    pub fn close(self)->Result<DetachedSnapshot,Self>{
        let Self{host,ring,lease,accounts}=self;
        match host.close(){
            Ok(snapshot)=>{drop(accounts);drop(ring);drop(lease);Ok(snapshot)}
            Err(PendingClose{host})=>Err(Self{host,ring,lease,accounts}),
        }
    }
}
/// Rotate only an inactive copy selected explicitly by its owner. No
/// environment lookup, provider decrypt/read or runtime authorization.
pub fn rotate_closed(
    explicit_rollout:bool,root:&Path,older:MasterKey,newer:MasterKey,now:DateTime<Utc>,
)->Result<usize,RuntimeError>{
    if !explicit_rollout{return Err(RuntimeError::Disabled);}
    let lease=CatalogueLease::open_closed_copy(root)?;
    let mut snapshot=DetachedSnapshot::claim_closed_copy(lease.root())?;
    let mut codec=Rotation::new(older,newer);
    let changed=snapshot.rotate_detached_envelopes(&mut codec,now)?;
    drop(codec);
    drop(snapshot);
    drop(lease);
    Ok(changed)
}
