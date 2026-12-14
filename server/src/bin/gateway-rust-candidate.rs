//! Explicit Rust candidate launcher. Default application is still the original
//! Go command. No production-ready state is implied by this binary.
use czlmail_gateway::{
    admin_web::AdminWeb,
    go_keyring::MasterKey,
    legacy_boot::{LegacyCommand,legacy_command},
    protocol::blob_routes::UploadIdentitySource,
    runtime_boot::{self,DataMode,PreparedRuntime},
    server_transport::Shutdown,
    uploads::UploadError,
};
#[cfg(not(feature="provider-source"))]
use czlmail_gateway::{gateway_host::{OwnedRequestRoutes,SocketKernel},protocol::DetachedRoutes};
use chrono::{DateTime,Utc};
use ring::rand::{SecureRandom,SystemRandom};
use std::{collections::BTreeMap,env,io::{self,Write},path::{Path,PathBuf},process::ExitCode};
use zeroize::Zeroizing;

const VERSION:&str=match option_env!("GATEWAY_VERSION"){Some(v)=>v,None=>"dev"};

struct UploadIds;
impl UploadIdentitySource for UploadIds{
    fn next(&mut self)->Result<(u64,[u8;10]),UploadError>{
        let millis=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map_err(|_|UploadError::Storage)?.as_millis();
        let ix=u64::try_from(millis).map_err(|_|UploadError::Storage)?;
        let mut random=[0;10];
        SystemRandom::new().fill(&mut random).map_err(|_|UploadError::Storage)?;
        Ok((ix,random))
    }
}

fn public_settings()->BTreeMap<String,String>{
    ["GATEWAY_BASE_URL","GATEWAY_LISTEN","GATEWAY_DATA_DIR","GATEWAY_WEB_DIR","GATEWAY_TRUSTED_PROXIES"]
        .into_iter().filter_map(|name|env::var(name).ok().map(|v|(name.to_owned(),v))).collect()
}
fn env_key(setting:&str)->Result<MasterKey,&'static str>{
    let raw=Zeroizing::new(env::var(setting).map_err(|_|"missing configured legacy key")?);
    MasterKey::parse(&raw).map_err(|_|"invalid configured legacy key")
}
fn own_path()->Result<PathBuf,&'static str>{
    let root:PathBuf=env::var_os("GATEWAY_RUST_DATA_COPY").ok_or("explicit detached data copy is required")?.into();
    if !root.is_absolute(){return Err("candidate data copy must be an absolute directory");}
    Ok(root)
}
fn utc()->DateTime<Utc>{std::time::SystemTime::now().into()}
fn mode()->Result<DataMode,&'static str>{
    match env::var("GATEWAY_RUST_ROLLOUT").as_deref(){
        Ok("closed-copy")=>Ok(DataMode::ClosedGoCopy),
        Ok("new-loopback")=>Ok(DataMode::NewCandidate),
        _=>Err("Rust candidate rollout is disabled"),
    }
}
fn serve()->Result<(),&'static str>{
    let mode=mode()?;
    let root=own_path()?;
    let public=public_settings();
    let key=env_key("GATEWAY_MASTER_KEY")?;
    let web=public.get("GATEWAY_WEB_DIR").map(String::as_str).filter(|s|!s.trim().is_empty()).unwrap_or("web/out");
    let export=AdminWeb::from_owned_static_tree(Path::new(web)).unwrap_or_else(|_|AdminWeb::not_installed());
    let mut prepared=PreparedRuntime::open(true,&root,mode,&public,VERSION,key,Some(export),utc())
        .map_err(|_|"could not prepare the owned Rust Gateway")?;
    if let Some(setup)=prepared.issue_setup(utc()).map_err(|_|"could not prepare first owner setup")?{
        // Same first-run local handoff as Go; do not put the token in normal
        // request, status, retry or logging messages.
        let base=public.get("GATEWAY_BASE_URL").ok_or("missing public base URL")?.trim().trim_end_matches('/');
        let mut console=io::stdout().lock();
        writeln!(console,"First owner setup (expires after 30 minutes): {base}/admin/setup/?token={}",setup.as_str())
            .map_err(|_|"could not print the owner setup link")?;
        console.flush().map_err(|_|"could not finish the owner setup handoff")?;
    }
    let upload=prepared.claim_uploads(UploadIds).map_err(|_|"could not own the candidate upload directory")?;
    prepared.host().mount_catalogue_retention().map_err(|_|"could not own candidate scheduled tasks")?;
    #[cfg(feature="provider-source")]
    let ownership={
        use czlmail_gateway::native_fleet::{NativeSelection,RosterPolicy};
        let setting=|name|->Result<String,&'static str>{
            env::var_os(name).map(|s|s.into_string().map_err(|_|"invalid native provider selection")).transpose()
                .map(Option::unwrap_or_default)
        };
        let imap=setting("GATEWAY_RUST_NATIVE_IMAP_IDS")?;
        let smtp=setting("GATEWAY_RUST_NATIVE_SMTP_IDS")?;
        let gmail_send=setting("GATEWAY_RUST_NATIVE_GMAIL_SEND_IDS")?;
        let selection=NativeSelection::parse(&imap,&smtp,&gmail_send).map_err(|_|"invalid native provider selection")?;
        let policy=setting("GATEWAY_RUST_ACCOUNT_OWNERSHIP")?;
        let delivery=setting("GATEWAY_RUST_CATALOGUE_SEND")?;
        if (!selection.is_empty()||!policy.is_empty()||!delivery.is_empty())&&!matches!(mode,DataMode::ClosedGoCopy){
            return Err("native providers require an explicit closed-copy launch");
        }
        match policy.as_str(){
            "" if delivery.is_empty()=>RosterPolicy::Selected(selection),
            "catalogue" if selection.is_empty()&&matches!(delivery.as_str(),""|"true")=>
                RosterPolicy::Catalogue{send_existing:delivery=="true"},
            _=>return Err("invalid or conflicting owned provider policy"),
        }
    };
    #[cfg(not(feature="provider-source"))]
    if env::var_os("GATEWAY_RUST_NATIVE_IMAP_IDS").is_some()||env::var_os("GATEWAY_RUST_NATIVE_SMTP_IDS").is_some()||env::var_os("GATEWAY_RUST_NATIVE_GMAIL_SEND_IDS").is_some()
        ||env::var_os("GATEWAY_RUST_ACCOUNT_OWNERSHIP").is_some()||env::var_os("GATEWAY_RUST_CATALOGUE_SEND").is_some(){
        return Err("native providers require the explicit provider-source build feature");
    }
    let cancelled=Shutdown::default();
    let trigger=cancelled.clone();
    ctrlc::set_handler(move||trigger.begin()).map_err(|_|"could not install candidate shutdown hook")?;
    let listener=prepared.host().bind_rust_candidate(true).map_err(|_|"could not bind the opted-in loopback candidate")?;
    #[cfg(feature="provider-source")]
    let outcome={
        use czlmail_gateway::native_fleet::NativeKernel;
        let mut kernel=NativeKernel::bind_after_listener(&mut prepared,&upload,ownership,&listener,utc())
            .map_err(|_|"could not prepare the selected owned native routes")?;
        listener.serve(&mut kernel,cancelled)
    };
    #[cfg(not(feature="provider-source"))]
    let outcome={
        let account_writes=DetachedRoutes::new();
        let routes=OwnedRequestRoutes{jmap:&account_writes,blobs:Some(&upload),retained_mail:true,
            event_streams:true,maintenance_run_now:true,system_status:true};
        let mut kernel=SocketKernel::from_owned_host(prepared.host(),&routes,true);
        listener.serve(&mut kernel,cancelled)
    };
    drop(upload);
    if prepared.close().is_err(){return Err("candidate graph did not drain");}
    outcome.map_err(|_|"candidate HTTP transport stopped unsuccessfully")
}
fn rotate()->Result<(),&'static str>{
    if !matches!(env::var("GATEWAY_RUST_ROLLOUT").as_deref(),Ok("rotate-closed-copy")){
        return Err("Rust key rotation requires the explicit closed-copy rollout");
    }
    let root=own_path()?;
    let old=env_key("GATEWAY_OLD_MASTER_KEY")?;
    let new=env_key("GATEWAY_MASTER_KEY")?;
    runtime_boot::rotate_closed(true,&root,old,new,utc()).map_err(|_|"could not rotate the stopped Rust candidate")?;
    Ok(())
}
fn main()->ExitCode{
    let arg=env::args_os().nth(1);
    let locale=arg.as_ref().and_then(|a|a.to_str());
    if arg.is_some()&&locale.is_none(){
        eprintln!("unknown gateway command (commands: rotate-key, version)");
        return ExitCode::from(2);
    }
    let result=match legacy_command(locale){
        Ok(LegacyCommand::Version)=>{println!("{VERSION}");return ExitCode::SUCCESS;}
        Ok(LegacyCommand::RotateKey)=>rotate(),
        Ok(LegacyCommand::Serve)=>serve(),
        Err(_)=>{
            eprintln!("unknown gateway command (commands: rotate-key, version)");
            return ExitCode::from(2);
        }
    };
    match result{
        Ok(())=>ExitCode::SUCCESS,
        Err(e)=>{eprintln!("gateway stopped: {e}");ExitCode::from(1)}
    }
}

