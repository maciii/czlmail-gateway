//! Minimal bounded form POST to the fixed Microsoft/Google OAuth authority.
//! There are no redirects, cookies, ambient credentials, alternate targets or
//! response-body logging. Account/dialer policy is checked before entry.
use super::{ProviderError as Error,provider_policy::{Endpoint,Security},tls_provider::Pipe};
use std::io::{BufRead,BufReader,Read,Write};
use zeroize::Zeroizing;

const MAX_BODY:usize=256*1024;
const HEX:&[u8;16]=b"0123456789ABCDEF";
pub(crate) fn form(items:&[(&str,&[u8])])->Zeroizing<Vec<u8>>{
    let mut out=Zeroizing::new(Vec::new());
    for (i,(name,value)) in items.iter().enumerate(){
        if i!=0{out.push(b'&');}
        out.extend_from_slice(name.as_bytes());out.push(b'=');
        for b in *value{
            match *b{
                b if b.is_ascii_alphanumeric()||b"-._~".contains(&b)=>out.push(b),
                b' '=>out.push(b'+'),
                b=>out.extend_from_slice(&[b'%',HEX[(b>>4) as usize],HEX[(b&15) as usize]]),
            }
        }
    }
    out
}
fn row<R:BufRead>(r:&mut R)->Result<Vec<u8>,Error>{
    let mut line=Vec::new();
    loop{
        let incoming=r.fill_buf().map_err(|_|Error::Transport)?;
        if incoming.is_empty(){return Err(Error::Transport);}
        let n=incoming.iter().position(|b|*b==b'\n').map_or(incoming.len(),|i|i+1);
        if line.len()+n>8192{return Err(Error::Protocol);}
        line.extend_from_slice(&incoming[..n]);
        r.consume(n);
        if line.ends_with(b"\n"){
            if !line.ends_with(b"\r\n"){return Err(Error::Protocol);}
            line.truncate(line.len()-2);
            return Ok(line);
        }
    }
}
fn extend<R:Read>(r:&mut R,out:&mut Vec<u8>,bytes:usize)->Result<(),Error>{
    let target=out.len().checked_add(bytes).filter(|n|*n<=MAX_BODY).ok_or(Error::Protocol)?;
    let begin=out.len();
    out.resize(target,0);
    r.read_exact(&mut out[begin..]).map_err(|_|Error::Transport)
}
fn response<R:BufRead>(r:&mut R)->Result<(u16,Zeroizing<Vec<u8>>),Error>{
    let status=row(r)?;
    let mut words=status.split(|b|*b==b' ');
    let version=words.next().ok_or(Error::Protocol)?;
    if version!=b"HTTP/1.1"&&version!=b"HTTP/1.0"{return Err(Error::Protocol);}
    let code=words.next().filter(|x|x.len()==3).and_then(|x|std::str::from_utf8(x).ok())
        .and_then(|x|x.parse::<u16>().ok()).filter(|n|(200..600).contains(n)).ok_or(Error::Protocol)?;
    if (300..400).contains(&code){return Err(Error::Protocol);}
    let mut length=None;
    let mut chunked=false;
    let mut ended=false;
    for _ in 0..64{
        let h=row(r)?;
        if h.is_empty(){ended=true;break;}
        let h=std::str::from_utf8(&h).map_err(|_|Error::Protocol)?;
        let (k,v)=h.split_once(':').ok_or(Error::Protocol)?;
        if k.eq_ignore_ascii_case("content-length"){
            let n=v.trim().parse::<usize>().ok().filter(|n|*n<=MAX_BODY).ok_or(Error::Protocol)?;
            if length.replace(n).is_some(){return Err(Error::Protocol);}
        }else if k.eq_ignore_ascii_case("transfer-encoding"){
            if chunked||!v.trim().eq_ignore_ascii_case("chunked"){return Err(Error::Protocol);}
            chunked=true;
        }else if k.eq_ignore_ascii_case("content-encoding")&&!v.trim().eq_ignore_ascii_case("identity"){
            return Err(Error::Protocol);
        }
    }
    if !ended||chunked&&length.is_some(){return Err(Error::Protocol);}
    let mut bytes=Zeroizing::new(Vec::new());
    if chunked{
        for _ in 0..4096{
            let line=row(r)?;
            let raw=std::str::from_utf8(&line).map_err(|_|Error::Protocol)?;
            let n=usize::from_str_radix(raw.split(';').next().ok_or(Error::Protocol)?,16).map_err(|_|Error::Protocol)?;
            if n==0{
                for _ in 0..32{if row(r)?.is_empty(){return Ok((code,bytes));}}
                return Err(Error::Protocol);
            }
            extend(r,&mut bytes,n)?;
            if !row(r)?.is_empty(){return Err(Error::Protocol);}
        }
        return Err(Error::Protocol);
    }
    if let Some(n)=length{extend(r,&mut bytes,n)?;}
    else{
        r.take(MAX_BODY as u64+1).read_to_end(&mut bytes).map_err(|_|Error::Transport)?;
        if bytes.len()>MAX_BODY{return Err(Error::Protocol);}
    }
    Ok((code,bytes))
}
use std::sync::Arc;
use super::legacy_proxy::Proxy;

pub(super) fn post(host:&'static str,path:&str,body:&[u8])->Result<(u16,Zeroizing<Vec<u8>>),Error>{
    post_with_owned_proxy(host,path,body,None)
}
pub(super) fn post_with_owned_proxy(host:&'static str,path:&str,body:&[u8],proxy:Option<Arc<Proxy>>)->Result<(u16,Zeroizing<Vec<u8>>),Error>{
    if !matches!(host,"login.microsoftonline.com"|"oauth2.googleapis.com")
        ||!path.starts_with('/')||path.len()>512||!path.bytes().all(|c|c.is_ascii_alphanumeric()||b"/._-".contains(&c))
        ||body.len()>128*1024{return Err(Error::Address);}
    let ep=Endpoint{host:host.into(),port:443,security:Security::ImplicitTls,username:String::new(),
        password:Zeroizing::new(Vec::new()),private_addresses:false,proxy};
    let mut conn=Pipe::connect(&ep)?;
    let headers=format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept: application/json\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n",body.len());
    conn.write_all(headers.as_bytes()).and_then(|_|conn.write_all(body)).and_then(|_|conn.flush())
        .map_err(|_|Error::Transport)?;
    response(&mut BufReader::new(conn))
}

pub(super) struct GmailReceipt{pub key:String,pub thread:String}
pub(super) fn gmail_send(token:&str,raw:&[u8],thread:Option<&str>,proxy:Option<Arc<Proxy>>)->Result<GmailReceipt,Error>{
    use base64::{Engine,engine::general_purpose::URL_SAFE};
    if raw.len()>35_000_000||token.is_empty()||token.len()>16_384||!token.bytes().all(|b|(0x21..=0x7e).contains(&b)){
        return Err(Error::Protocol);
    }
    let encoded=Zeroizing::new(URL_SAFE_NO_PAD.encode(raw));
    #[derive(serde::Serialize)]
    struct Send<'a>{
        raw:&'a str,
        #[serde(rename="threadId",skip_serializing_if="Option::is_none")]
        thread:Option<&'a str>,
    }
    if thread.is_some_and(|s|s.is_empty()||s.len()>16||!s.bytes().all(|b|b.is_ascii_hexdigit())){
        return Err(Error::Protocol);
    }
    let (route,kind,encoded)=if thread.is_some()&&raw.len()<=4*1024*1024{
        let encoded=Zeroizing::new(URL_SAFE.encode(raw));
        let payload=Zeroizing::new(serde_json::to_vec(&Send{raw:encoded.as_str(),thread}).map_err(|_|Error::Protocol)?);
        ("/gmail/v1/users/me/messages/send","application/json",Some(payload))
    }else{
        ("/upload/gmail/v1/users/me/messages/send?uploadType=media","message/rfc822",None)
    };
    let payload=encoded.as_ref().map_or(raw,|x|x.as_slice());
    let ep=Endpoint{host:"gmail.googleapis.com".into(),port:443,security:Security::ImplicitTls,
        username:String::new(),password:Zeroizing::new(Vec::new()),private_addresses:false,proxy};
    let mut conn=Pipe::connect(&ep)?;
    let head=Zeroizing::new(format!(
        "POST {route} HTTP/1.1\r\nHost: gmail.googleapis.com\r\nConnection: close\r\nAccept: application/json\r\nContent-Type: {kind}\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n",
        payload.len()));
    conn.write_all(head.as_bytes()).and_then(|_|conn.write_all(payload)).and_then(|_|conn.flush())
        .map_err(|_|Error::Uncertain)?;
    let (status,raw)=response(&mut BufReader::new(conn)).map_err(|_|Error::Uncertain)?;
    if status==401{return Err(Error::Authentication);}
    if (400..500).contains(&status){return Err(Error::Rejected);}
    if !(200..300).contains(&status){return Err(Error::Uncertain);}
    #[derive(serde::Deserialize)]
    struct Receipt{id:String,#[serde(rename="threadId")] thread:String}
    let receipt:Receipt=serde_json::from_slice(&raw).map_err(|_|Error::Uncertain)?;
    if [&receipt.id,&receipt.thread].iter().any(|s|s.is_empty()||s.len()>16||!s.bytes().all(|b|b.is_ascii_hexdigit())){
        return Err(Error::Uncertain);
    }
    let stable=|v:&str|u64::from_str_radix(v,16).ok().filter(|v|*v!=0).map(|v|format!("gm:{v}")).ok_or(Error::Uncertain);
    Ok(GmailReceipt{key:stable(&receipt.id)?,thread:stable(&receipt.thread)?})
}

pub(crate) fn gmail_profile_email(token:&str)->Result<String,Error>{
    if token.is_empty()||token.len()>16_384||!token.bytes().all(|b|(0x21..=0x7e).contains(&b)){
        return Err(Error::Protocol);
    }
    let endpoint=Endpoint{host:"gmail.googleapis.com".into(),port:443,security:Security::ImplicitTls,
        username:String::new(),password:Zeroizing::new(Vec::new()),private_addresses:false,proxy:None};
    let mut pipe=Pipe::connect(&endpoint)?;
    let head=Zeroizing::new(format!(
        "GET /gmail/v1/users/me/profile HTTP/1.1\r\nHost: gmail.googleapis.com\r\nConnection: close\r\nAccept: application/json\r\nAuthorization: Bearer {token}\r\n\r\n"));
    pipe.write_all(head.as_bytes()).and_then(|_|pipe.flush()).map_err(|_|Error::Transport)?;
    let (code,body)=response(&mut BufReader::new(pipe))?;
    if code!=200{return Err(Error::Authentication);}
    #[derive(serde::Deserialize)]
    #[serde(rename_all="camelCase")]
    struct Profile{email_address:String}
    let email:Profile=serde_json::from_slice(&body).map_err(|_|Error::Protocol)?;
    Ok(email.email_address.to_ascii_lowercase())
}


#[derive(serde::Deserialize)]
#[serde(rename_all="camelCase")]
pub(super) struct SendAs{
    pub send_as_email:String,
    #[serde(default)] pub display_name:String,
    #[serde(default)] pub reply_to_address:String,
    #[serde(default)] pub signature:String,
    #[serde(default)] pub is_primary:bool,
    #[serde(default)] pub verification_status:String,
}
pub(super) fn gmail_send_as(token:&str,proxy:Option<Arc<Proxy>>)->Result<Vec<SendAs>,Error>{
    if token.len()>16_384||token.is_empty()||!token.bytes().all(|b|(0x21..=0x7e).contains(&b)){return Err(Error::Protocol);}
    let endpoint=Endpoint{host:"gmail.googleapis.com".into(),port:443,security:Security::ImplicitTls,
        username:String::new(),password:Zeroizing::new(Vec::new()),private_addresses:false,proxy};
    let mut pipe=Pipe::connect(&endpoint)?;
    let req=Zeroizing::new(format!("GET /gmail/v1/users/me/settings/sendAs HTTP/1.1\r\nHost: gmail.googleapis.com\r\nConnection: close\r\nAccept: application/json\r\nAuthorization: Bearer {token}\r\n\r\n"));
    pipe.write_all(req.as_bytes()).and_then(|_|pipe.flush()).map_err(|_|Error::Transport)?;
    let (status,body)=response(&mut BufReader::new(pipe))?;
    if status==401{return Err(Error::Authentication);}
    if status!=200{return Err(Error::Rejected);}
    #[derive(serde::Deserialize)]
    struct ResultList{#[serde(rename="sendAs")] list:Vec<SendAs>}
    let list:ResultList=serde_json::from_slice(&body).map_err(|_|Error::Protocol)?;
    if list.list.is_empty()||list.list.len()>1024{return Err(Error::Unsupported);}
    Ok(list.list)
}

