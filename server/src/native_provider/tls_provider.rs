//! TLS transport for the owned IMAP/SMTP provider. Every connection pins the
//! socket to a previously validated resolved IP and verifies the original
//! server identity before any secrets are sent.
use super::provider_policy::{Endpoint,ProviderError,Security,TIMEOUT,safe_addr};
use rustls::{ClientConfig,ClientConnection,RootCertStore,StreamOwned,pki_types::ServerName};
use std::{io::{self,Read,Write},net::{SocketAddr,TcpStream,ToSocketAddrs},sync::Arc,time::{Duration,Instant}};

pub(crate) enum Pipe{
    Clear(TcpStream),
    Secure(Box<StreamOwned<ClientConnection,TcpStream>>),
}
impl Read for Pipe{
    fn read(&mut self,out:&mut [u8])->io::Result<usize>{
        match self{Self::Clear(s)=>s.read(out),Self::Secure(s)=>s.read(out)}
    }
}
impl Write for Pipe{
    fn write(&mut self,bytes:&[u8])->io::Result<usize>{
        match self{Self::Clear(s)=>s.write(bytes),Self::Secure(s)=>s.write(bytes)}
    }
    fn flush(&mut self)->io::Result<()>{
        match self{Self::Clear(s)=>s.flush(),Self::Secure(s)=>s.flush()}
    }
}

fn resolved(host:&str,port:u16,allow_private:bool)->Result<Vec<SocketAddr>,ProviderError>{
    let unique=(host,port).to_socket_addrs().map_err(|_|ProviderError::Address)?.take(17).collect::<Vec<_>>();
    if unique.is_empty()||unique.len()>16||unique.iter().any(|a|!safe_addr(a.ip(),allow_private)){
        return Err(ProviderError::Address);
    }
    Ok(unique)
}
fn guarded_socket(addr:SocketAddr,deadline:Instant)->Option<TcpStream>{
    let left=deadline.saturating_duration_since(Instant::now());
    if left.is_zero(){return None;}
    TcpStream::connect_timeout(&addr,left.min(Duration::from_secs(5))).ok()
}

impl Pipe{
    pub(crate) fn connect(endpoint:&Endpoint)->Result<Self,ProviderError>{
        let targets=resolved(&endpoint.host,endpoint.port,endpoint.private_addresses)?;
        let deadline=Instant::now()+TIMEOUT;
        let stream=match endpoint.proxy.as_ref(){
            Some(proxy)=>{
                let peers=resolved(&proxy.host,proxy.port,proxy.allow_private)?;
                let mut connected=None;
                'target: for target in targets{
                    for peer in &peers{
                        let Some(mut stream)=guarded_socket(*peer,deadline)else{continue;};
                        match super::legacy_proxy::tunnel(&mut stream,proxy,target,deadline){
                            Ok(())=>{connected=Some(stream);break 'target;}
                            Err(ProviderError::Authentication|ProviderError::Protocol)=>return Err(ProviderError::Transport),
                            Err(_)=>continue,
                        }
                    }
                }
                connected.ok_or(ProviderError::Transport)?
            }
            None=>targets.into_iter().find_map(|addr|guarded_socket(addr,deadline)).ok_or(ProviderError::Transport)?,
        };
        stream.set_read_timeout(Some(TIMEOUT)).map_err(|_|ProviderError::Transport)?;
        stream.set_write_timeout(Some(TIMEOUT)).map_err(|_|ProviderError::Transport)?;
        let clear=Self::Clear(stream);
        match endpoint.security{Security::ImplicitTls=>clear.upgrade(endpoint),Security::StartTls=>Ok(clear)}
    }
    pub(crate) fn secure(&self)->bool{matches!(self,Self::Secure(_))}
    pub(crate) fn upgrade(self,endpoint:&Endpoint)->Result<Self,ProviderError>{
        let Self::Clear(mut socket)=self else{return Err(ProviderError::Protocol);};
        let mut roots=RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config=ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions().map_err(|_|ProviderError::Protocol)?
            .with_root_certificates(roots).with_no_client_auth();
        let name=ServerName::try_from(endpoint.host.clone()).map_err(|_|ProviderError::Address)?;
        let mut conn=ClientConnection::new(Arc::new(config),name).map_err(|_|ProviderError::Protocol)?;
        let deadline=Instant::now()+TIMEOUT;
        while conn.is_handshaking(){
            let left=deadline.saturating_duration_since(Instant::now());
            if left.is_zero(){return Err(ProviderError::Transport);}
            socket.set_read_timeout(Some(left)).map_err(|_|ProviderError::Transport)?;
            socket.set_write_timeout(Some(left)).map_err(|_|ProviderError::Transport)?;
            conn.complete_io(&mut socket).map_err(|_|ProviderError::Transport)?;
        }
        socket.set_read_timeout(Some(TIMEOUT)).map_err(|_|ProviderError::Transport)?;
        socket.set_write_timeout(Some(TIMEOUT)).map_err(|_|ProviderError::Transport)?;
        Ok(Self::Secure(Box::new(StreamOwned::new(conn,socket))))
    }
}
