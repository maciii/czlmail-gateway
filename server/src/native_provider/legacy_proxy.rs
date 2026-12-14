//! Legacy saved SOCKS5 routing for account-owned TLS traffic only.
//! HTTP callers never supply a proxy URL or target. Both hosts are pre-checked
//! by the existing address policy, and the tunnel receives a numeric target.
use super::provider_policy::{ProviderError as Error,hostname};
use crate::{go_keyring::{LegacyKeyring,Purpose},legacy_rotation::AssociatedData};
use rusqlite::{Connection,OptionalExtension,params};
use std::{io::{Read,Write},net::{IpAddr,SocketAddr,TcpStream},sync::Arc,time::Instant};
use zeroize::Zeroizing;

pub(super) struct Proxy{
    pub host:String,pub port:u16,pub allow_private:bool,
    username:Zeroizing<Vec<u8>>,password:Zeroizing<Vec<u8>>,
}
fn query(_:rusqlite::Error)->Error{Error::Protocol}
fn user(raw:&str)->Result<Zeroizing<Vec<u8>>,Error>{
    let mut out=Zeroizing::new(Vec::new());
    let mut value=raw.as_bytes();
    while let Some(first)=value.first().copied(){
        value=&value[1..];
        let byte=if first==b'%'{
            if value.len()<2{return Err(Error::Address);}
            let hi=(value[0] as char).to_digit(16).ok_or(Error::Address)?;
            let lo=(value[1] as char).to_digit(16).ok_or(Error::Address)?;
            value=&value[2..];
            ((hi<<4)|lo) as u8
        }else{first};
        if byte.is_ascii_control()||byte==b':'{return Err(Error::Address);}
        out.push(byte);
        if out.len()>255{return Err(Error::Address);}
    }
    if std::str::from_utf8(&out).is_err(){return Err(Error::Address);}
    Ok(out)
}
pub(super) fn valid_url(raw:&str)->bool{parse(raw,Zeroizing::new(Vec::new()),false).is_ok()}
fn parse(raw:&str,password:Zeroizing<Vec<u8>>,allow_private:bool)->Result<Proxy,Error>{
    let source=raw.strip_prefix("socks5://").filter(|_|raw.len()<=300).ok_or(Error::Address)?;
    let simple=source.strip_suffix('/').unwrap_or(source);
    if simple.is_empty()||simple.bytes().any(|b|b.is_ascii_whitespace()||matches!(b,b'/'|b'?'|b'#')){
        return Err(Error::Address);
    }
    let (encoded,host)=simple.split_once('@').unwrap_or(("",simple));
    if host.contains('@')||password.len()>255||password.iter().any(|b|*b==0){return Err(Error::Address);}
    let username=user(encoded)?;
    if username.is_empty()&&!password.is_empty(){return Err(Error::Address);}
    let (host,port)=if let Some(v)=host.strip_prefix('['){v.split_once("]:").ok_or(Error::Address)?}
        else{host.rsplit_once(':').filter(|(address,_)|!address.contains(':')).ok_or(Error::Address)?};
    let host=host.trim_end_matches('.').to_ascii_lowercase();
    if !hostname(&host){return Err(Error::Address);}
    let port=port.parse::<u16>().ok().filter(|n|*n>0).ok_or(Error::Address)?;
    Ok(Proxy{host,port,allow_private,username,password})
}
pub(super) fn resolve(db:&Connection,ring:&LegacyKeyring,account:&str,actor:&str,mode:&str)
    ->Result<Option<Arc<Proxy>>,Error>{
    let (raw,secret,table,row,column)=match mode{
        "none"=>return Ok(None),
        "custom"=>{
            let pair:(String,String)=db.query_row("SELECT coalesce(a.proxy_url,''),coalesce(a.proxy_password_sealed,'')
                FROM upstreams a JOIN users u ON a.user_id=u.id
                WHERE a.public_id=? AND a.paused=0 AND u.public_id=? AND u.disabled=0",
                params![account,actor],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(query)?.ok_or(Error::Account)?;
            (pair.0,pair.1,"upstreams",account,"proxy_password_sealed")
        }
        ""|"follow"=>{
            let value=|key:&str|->Result<String,Error>{
                Ok(db.query_row("SELECT value FROM settings WHERE key=?",[key],|r|r.get(0)).optional()
                    .map_err(query)?.unwrap_or_default())
            };
            let configured=value("proxy.default")?;
            if configured.is_empty()||configured=="null"{return Ok(None);}
            let raw=serde_json::from_str::<String>(&configured).map_err(|_|Error::Protocol)?;
            if raw.is_empty(){return Ok(None);}
            (raw,value("proxy.default_password")?,"settings","proxy.default_password","value")
        }
        _=>return Err(Error::Unsupported),
    };
    let password=if secret.is_empty(){Zeroizing::new(Vec::new())}else{
        ring.open(Purpose::ProxySecret,&AssociatedData{table,row,column},&secret).map_err(|_|Error::Key)?
    };
    let setting:Option<String>=db.query_row("SELECT value FROM settings WHERE key='security.allow_private_networks'",
        [],|r|r.get(0)).optional().map_err(query)?;
    Ok(Some(Arc::new(parse(&raw,password,setting.as_deref()==Some("true"))?)))
}
fn ioerr(_:std::io::Error)->Error{Error::Transport}
fn write(s:&mut TcpStream,deadline:Instant,mut bytes:&[u8])->Result<(),Error>{
    while !bytes.is_empty(){
        let left=deadline.saturating_duration_since(Instant::now());
        if left.is_zero(){return Err(Error::Transport);}
        s.set_write_timeout(Some(left)).map_err(ioerr)?;
        let n=s.write(bytes).map_err(ioerr)?;
        if n==0{return Err(Error::Transport);}
        bytes=&bytes[n..];
    }
    Ok(())
}
fn read(s:&mut TcpStream,deadline:Instant,mut out:&mut [u8])->Result<(),Error>{
    while !out.is_empty(){
        let left=deadline.saturating_duration_since(Instant::now());
        if left.is_zero(){return Err(Error::Transport);}
        s.set_read_timeout(Some(left)).map_err(ioerr)?;
        let n=s.read(out).map_err(ioerr)?;
        if n==0{return Err(Error::Transport);}
        out=&mut out[n..];
    }
    Ok(())
}
pub(super) fn tunnel(s:&mut TcpStream,profile:&Proxy,target:SocketAddr,deadline:Instant)->Result<(),Error>{
    let auth=!profile.username.is_empty();
    let method=if auth{2}else{0};
    write(s,deadline,&[5,1,method])?;
    let mut reply=[0;2];
    read(s,deadline,&mut reply)?;
    if reply!=[5,method]{return Err(Error::Authentication);}
    if auth{
        let mut secret=Zeroizing::new(Vec::with_capacity(3+profile.username.len()+profile.password.len()));
        secret.extend_from_slice(&[1,profile.username.len() as u8]);
        secret.extend_from_slice(&profile.username);
        secret.push(profile.password.len() as u8);
        secret.extend_from_slice(&profile.password);
        write(s,deadline,&secret)?;
        read(s,deadline,&mut reply)?;
        if reply!=[1,0]{return Err(Error::Authentication);}
    }
    let mut setup=Vec::with_capacity(22);
    setup.extend_from_slice(&[5,1,0]);
    match target.ip().to_canonical(){
        IpAddr::V4(v)=>{setup.push(1);setup.extend_from_slice(&v.octets());}
        IpAddr::V6(v)=>{setup.push(4);setup.extend_from_slice(&v.octets());}
    }
    setup.extend_from_slice(&target.port().to_be_bytes());
    write(s,deadline,&setup)?;
    let mut fixed=[0;4];
    read(s,deadline,&mut fixed)?;
    if fixed[0]!=5||fixed[2]!=0{return Err(Error::Protocol);}
    if fixed[1]!=0{return Err(Error::Rejected);}
    let bound=match fixed[3]{
        1=>4,4=>16,3=>{let mut n=[0];read(s,deadline,&mut n)?;usize::from(n[0])}
        _=>return Err(Error::Protocol),
    };
    if bound==0{return Err(Error::Protocol);}
    let mut rest=[0;257];
    read(s,deadline,&mut rest[..bound+2])?;
    Ok(())
}
