//! Bounded HTTP/1 wire handling for the Rust gateway transport. No routing,
//! authentication, logging, provider, or socket creation in this module.
use http::{HeaderMap,HeaderValue,Method,Request,Response,StatusCode,Uri,Version,header};
use std::{io::{self,BufRead,Read,Write},net::TcpStream,time::{Duration,Instant}};

const MAX_LINE:usize=8*1024;
const MAX_HEADERS:usize=32*1024;
const MAX_HEADER_COUNT:usize=128;
const MAX_TRAILERS:usize=8*1024;
const MAX_CHUNKS:usize=65_536;
const BODY_IDLE:Duration=Duration::from_secs(120);

pub(super) enum ReadError{
    Idle,
    Io(io::Error),
    Reject(StatusCode),
}
impl From<io::Error> for ReadError{fn from(e:io::Error)->Self{Self::Io(e)}}
type Result<T>=std::result::Result<T,ReadError>;
fn bad()->ReadError{ReadError::Reject(StatusCode::BAD_REQUEST)}
fn timeout(e:&io::Error)->bool{matches!(e.kind(),io::ErrorKind::TimedOut|io::ErrorKind::WouldBlock)}
fn line(
    mut rd:impl BufRead,cap:usize,set:impl Fn()->io::Result<()>,
)->Result<Option<Vec<u8>>>{
    let mut out=Vec::new();
    loop{
        set()?;
        let bytes=match rd.fill_buf(){
            Ok(bytes)=>bytes,
            Err(e) if timeout(&e)&&out.is_empty()=>return Err(ReadError::Idle),
            Err(e)=>return Err(e.into()),
        };
        if bytes.is_empty(){
            return if out.is_empty(){Ok(None)}else{Err(bad())};
        }
        let n=bytes.iter().position(|b|*b==b'\n').map(|n|n+1).unwrap_or(bytes.len());
        if n+out.len()>cap{return Err(ReadError::Reject(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE));}
        out.extend_from_slice(&bytes[..n]);
        rd.consume(n);
        if out.ends_with(b"\n"){
            if !out.ends_with(b"\r\n"){return Err(bad());}
            out.truncate(out.len()-2);
            return Ok(Some(out));
        }
    }
}
fn required_line(rd:impl BufRead,cap:usize,set:impl Fn()->io::Result<()>)->Result<Vec<u8>>{
    line(rd,cap,set)?.ok_or_else(bad)
}
fn one<'a>(h:&'a HeaderMap,name:&'static http::header::HeaderName)->Result<Option<&'a HeaderValue>>{
    let values=h.get_all(name);
    let mut it=values.iter();
    let first=it.next();
    if it.next().is_some(){return Err(bad());}
    Ok(first)
}
fn value(h:&HeaderValue)->Result<&str>{h.to_str().map_err(|_|bad())}
fn exact_usize(s:&str)->Result<usize>{
    if s.is_empty()||!s.bytes().all(|b|b.is_ascii_digit()){return Err(bad());}
    s.parse().map_err(|_|bad())
}
fn trim(s:&[u8])->&[u8]{
    let start=s.iter().position(|b|!matches!(b,b' '|b'\t')).unwrap_or(s.len());
    let used=s[start..].iter().rposition(|b|!matches!(b,b' '|b'\t')).map_or(0,|n|n+1);
    &s[start..start+used]
}
fn body_bytes(r:&mut impl Read,count:usize,out:&mut Vec<u8>)->Result<()>{
    let old=out.len();
    out.try_reserve(count).map_err(|_|ReadError::Reject(StatusCode::PAYLOAD_TOO_LARGE))?;
    out.resize(old+count,0);
    if let Err(e)=r.read_exact(&mut out[old..]){
        out.truncate(old);
        return Err(e.into());
    }
    Ok(())
}
fn chunks(rd:&mut std::io::BufReader<&TcpStream>,limit:usize)->Result<Vec<u8>>{
    let mut out=Vec::new();
    for _ in 0..MAX_CHUNKS{
        let spec=required_line(&mut *rd,MAX_LINE,||Ok(()))?;
        let bytes=spec.split(|b|*b==b';').next().ok_or_else(bad)?;
        if bytes.is_empty()||bytes.len()>16||!bytes.iter().all(u8::is_ascii_hexdigit){return Err(bad());}
        let n=usize::from_str_radix(std::str::from_utf8(bytes).map_err(|_|bad())?,16).map_err(|_|bad())?;
        if n==0{
            let mut used=0;
            loop{
                let trailer=required_line(&mut *rd,MAX_LINE,||Ok(()))?;
                if trailer.is_empty(){return Ok(out);}
                used+=trailer.len()+2;
                let name=trailer.split(|b|*b==b':').next().ok_or_else(bad)?;
                if used>MAX_TRAILERS||trailer.starts_with(b" ")||trailer.starts_with(b"\t")||
                    !trailer.contains(&b':')||name.eq_ignore_ascii_case(b"content-length")||
                    name.eq_ignore_ascii_case(b"transfer-encoding")||name.eq_ignore_ascii_case(b"host")||
                    name.eq_ignore_ascii_case(b"authorization")||name.eq_ignore_ascii_case(b"cookie"){
                    return Err(bad());
                }
            }
        }
        if out.len().checked_add(n).is_none_or(|sum|sum>limit){
            return Err(ReadError::Reject(StatusCode::PAYLOAD_TOO_LARGE));
        }
        body_bytes(rd,n,&mut out)?;
        let mut eol=[0;2];
        rd.read_exact(&mut eol)?;
        if &eol!=b"\r\n"{return Err(bad());}
    }
    Err(ReadError::Reject(StatusCode::PAYLOAD_TOO_LARGE))
}
pub(super) struct Frame{
    pub req:Request<Vec<u8>>,
    pub keep_alive:bool,
    pub reservation:super::server_transport::BodyReservation,
}
pub(super) fn request(
    rd:&mut std::io::BufReader<&TcpStream>,stream:&TcpStream,first:bool,
    header_timeout:Duration,idle_timeout:Duration,limit:impl Fn(&Method,&Uri)->usize,
    budget:&super::server_transport::BodyBudget,active:&std::sync::atomic::AtomicBool,
)->Result<Option<Frame>>{
    // Idle timeout applies before a keep-alive request's first byte, header
    // timeout applies to the total parse after that byte (not per fragment).
    let first_byte_deadline=if first{header_timeout}else{idle_timeout};
    stream.set_read_timeout(Some(first_byte_deadline))?;
    let begin=match rd.fill_buf(){
        Ok(b)=>!b.is_empty(),
        Err(e) if timeout(&e)=>return Err(ReadError::Idle),
        Err(e)=>return Err(e.into()),
    };
    if !begin{return Ok(None);}
    active.store(true,std::sync::atomic::Ordering::Release);
    let expires=Instant::now()+header_timeout;
    let arm=||{
        let now=Instant::now();
        if expires<=now{return Err(io::Error::new(io::ErrorKind::TimedOut,"read header timeout"));}
        stream.set_read_timeout(Some(expires.saturating_duration_since(now).max(Duration::from_millis(1))))
    };
    let start=required_line(&mut *rd,MAX_LINE,&arm)?;
    let st=std::str::from_utf8(&start).map_err(|_|bad())?;
    let mut parts=st.split(' ');
    let m=Method::from_bytes(parts.next().ok_or_else(bad)?.as_bytes()).map_err(|_|bad())?;
    let target=parts.next().ok_or_else(bad)?;
    if !target.starts_with('/')||target.starts_with("//")||target.contains('#'){return Err(bad());}
    let uri:Uri=target.parse().map_err(|_|bad())?;
    let version=match parts.next(){Some("HTTP/1.0")=>Version::HTTP_10,Some("HTTP/1.1")=>Version::HTTP_11,
        _=>return Err(ReadError::Reject(StatusCode::HTTP_VERSION_NOT_SUPPORTED))};
    if parts.next().is_some(){return Err(bad());}
    let mut headers=HeaderMap::new();
    let mut total=start.len()+2;
    loop{
        let ln=required_line(&mut *rd,MAX_LINE,&arm)?;
        if ln.is_empty(){break;}
        total+=ln.len()+2;
        if total>MAX_HEADERS||headers.len()>=MAX_HEADER_COUNT{
            return Err(ReadError::Reject(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE));
        }
        let colon=ln.iter().position(|b|*b==b':').ok_or_else(bad)?;
        let name=header::HeaderName::from_bytes(&ln[..colon]).map_err(|_|bad())?;
        let value=HeaderValue::from_bytes(trim(&ln[colon+1..])).map_err(|_|bad())?;
        headers.append(name,value);
    }
    let host=one(&headers,&header::HOST)?.map(value).transpose()?;
    if version==Version::HTTP_11&&host.is_none(){return Err(bad());}
    if let Some(host)=host{
        let parsed: http::uri::Authority=host.parse().map_err(|_|bad())?;
        if parsed.host().is_empty()||host.contains('@'){return Err(bad());}
    }
    // Reject ambiguous framing and multiple security-sensitive fields instead
    // of guessing which a front proxy validated.
    let length=one(&headers,&header::CONTENT_LENGTH)?.map(value).transpose()?.map(exact_usize).transpose()?;
    let transfer=one(&headers,&header::TRANSFER_ENCODING)?.map(value).transpose()?;
    if transfer.is_some()&&(length.is_some()||version!=Version::HTTP_11){return Err(bad());}
    let chunked=match transfer{
        None=>false,Some(v) if v.eq_ignore_ascii_case("chunked")=>true,
        Some(_)=>return Err(ReadError::Reject(StatusCode::NOT_IMPLEMENTED)),
    };
    let _=one(&headers,&header::AUTHORIZATION)?;
    let accept=limit(&m,&uri);
    if length.is_some_and(|n|n>accept){return Err(ReadError::Reject(StatusCode::PAYLOAD_TOO_LARGE));}
    let reservation=budget.reserve(if chunked{accept}else{length.unwrap_or(0)})
        .ok_or(ReadError::Reject(StatusCode::SERVICE_UNAVAILABLE))?;
    if let Some(expect)=one(&headers,&header::EXPECT)?.map(value).transpose()?{
        if version!=Version::HTTP_11||!expect.eq_ignore_ascii_case("100-continue"){
            return Err(ReadError::Reject(StatusCode::EXPECTATION_FAILED));
        }
        if chunked||length.unwrap_or(0)>0{
            let mut output=stream;
            output.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        }
    }
    let connection=headers.get_all(header::CONNECTION).iter().map(value).collect::<Result<Vec<_>>>()?;
    let close=connection.iter().flat_map(|s|s.split(',')).any(|s|s.trim().eq_ignore_ascii_case("close"));
    let keep=version==Version::HTTP_11||connection.iter().flat_map(|s|s.split(','))
        .any(|s|s.trim().eq_ignore_ascii_case("keep-alive"));
    if headers.contains_key(header::UPGRADE){return Err(ReadError::Reject(StatusCode::NOT_IMPLEMENTED));}
    // A generic hop-by-hop option is not part of this application's contract.
    // Refuse rather than admitting a nominated auth or proxy metadata field.
    if connection.iter().flat_map(|s|s.split(',')).any(|s|!matches!(s.trim().to_ascii_lowercase().as_str(),"close"|"keep-alive")){
        return Err(bad());
    }
    stream.set_read_timeout(Some(BODY_IDLE))?;
    let body=if chunked{chunks(rd,accept)?}else{
        let mut raw=Vec::new();
        body_bytes(rd,length.unwrap_or(0),&mut raw)?;
        raw
    };
    headers.remove(header::CONNECTION);
    headers.remove(header::TRANSFER_ENCODING);
    headers.remove(header::TRAILER);
    headers.remove(header::EXPECT);
    headers.remove(header::HeaderName::from_static("proxy-authorization"));
    if chunked{headers.remove(header::CONTENT_LENGTH);}
    let mut req=Request::new(body);
    *req.method_mut()=m;*req.uri_mut()=uri;*req.version_mut()=version;*req.headers_mut()=headers;
    Ok(Some(Frame{req,keep_alive:keep&&!close,reservation}))
}
pub(super) fn response(
    w:&mut impl Write,response:Response<Vec<u8>>,version:Version,head:bool,keep:bool,streaming:bool,
)->io::Result<()>{
    let (parts,body)=response.into_parts();
    let no_body=head||parts.status.is_informational()||matches!(parts.status,StatusCode::NO_CONTENT|StatusCode::NOT_MODIFIED);
    let version=if version==Version::HTTP_10{"HTTP/1.0"}else{"HTTP/1.1"};
    write!(w,"{version} {} {}\r\n",parts.status.as_u16(),parts.status.canonical_reason().unwrap_or(""))?;
    for (name,value) in &parts.headers{
        if matches!(name.as_str(),"transfer-encoding"|"content-length"|"connection"|"upgrade"|"trailer"|"proxy-authenticate"){continue;}
        write!(w,"{}: ",name.as_str())?;
        w.write_all(value.as_bytes())?;
        w.write_all(b"\r\n")?;
    }
    if !parts.headers.contains_key(header::DATE){
        let at=chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now());
        write!(w,"Date: {}\r\n",at.format("%a, %d %b %Y %H:%M:%S GMT"))?;
    }
    if streaming&&!head&&version=="HTTP/1.1"{w.write_all(b"Transfer-Encoding: chunked\r\n")?;}
    else if !streaming&&!parts.status.is_informational()&&parts.status!=StatusCode::NO_CONTENT{
        let len=if head{
            parts.headers.get(header::CONTENT_LENGTH).and_then(|s|s.to_str().ok()).and_then(|s|s.parse::<usize>().ok())
                .unwrap_or(body.len())
        }else if no_body{0}else{body.len()};
        write!(w,"Content-Length: {len}\r\n")?;
    }
    if !keep{w.write_all(b"Connection: close\r\n")?;}
    else if version=="HTTP/1.0"{w.write_all(b"Connection: keep-alive\r\n")?;}
    w.write_all(b"\r\n")?;
    if !no_body&&!streaming{w.write_all(&body)?;}
    w.flush()
}
pub(super) fn chunk(w:&mut impl Write,s:&[u8],version:Version)->io::Result<()>{
    if version==Version::HTTP_11{
        write!(w,"{:x}\r\n",s.len())?;
        w.write_all(s)?;
        w.write_all(b"\r\n")?;
    }else{w.write_all(s)?;}
    w.flush()
}
