//! TLS transport for the owned IMAP/SMTP provider. Every connection pins the
//! socket to a previously validated resolved IP and verifies the original
//! server identity before any secrets are sent.
use super::provider_policy::{Endpoint,ProviderError,Security,TIMEOUT,safe_addr};
use rustls::{ClientConfig,ClientConnection,RootCertStore,StreamOwned,pki_types::ServerName};
use std::{io::{self,Read,Write},net::{TcpStream,ToSocketAddrs},sync::Arc,time::{Duration,Instant}};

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
impl Pipe{
    pub(crate) fn connect(endpoint:&Endpoint)->Result<Self,ProviderError>{
        let unique=(endpoint.host.as_str(),endpoint.port).to_socket_addrs()
            .map_err(|_|ProviderError::Address)?.take(17).collect::<Vec<_>>();
        if unique.is_empty()||unique.len()>16||unique.iter().any(|a|!safe_addr(a.ip(),endpoint.private_addresses)){
            return Err(ProviderError::Address);
        }
        // No re-resolution on the selected socket. A second DNS response
        // cannot replace the address after the candidate policy check.
        let mut found=None;
        let deadline=Instant::now()+TIMEOUT;
        for addr in unique{
            let left=deadline.saturating_duration_since(Instant::now());
            if left.is_zero(){break;}
            if let Ok(stream)=TcpStream::connect_timeout(&addr,left.min(Duration::from_secs(5))){
                found=Some(stream);break;
            }
        }
        let stream=found.ok_or(ProviderError::Transport)?;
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
