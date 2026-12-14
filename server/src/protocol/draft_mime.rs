//! Detached JMAP draft composer. Emits MIME bytes only, never sends them.
use chrono::{DateTime,Utc};
use serde_json::{Value,json};
use std::fmt::Write as _;
use crate::uploads::MAX_UPLOAD;

const FIELDS:&[&str]=&["mailboxIds","keywords","receivedAt","messageId","inReplyTo","references",
    "sender","from","to","cc","bcc","replyTo","subject","sentAt","textBody","htmlBody","attachments","bodyValues"];
const MAX_HEADERS:usize=32*1024;
const MAX_TEXT:usize=1024*1024;
fn bad(prop:&str,why:&str)->Value{json!({"type":"invalidProperties","properties":[prop],"description":why})}
fn list<'a>(v:&'a Value,prop:&str)->Result<&'a [Value],Value>{
    let value=&v[prop];
    if value.is_null(){Ok(&[])}else{value.as_array().map(Vec::as_slice).ok_or_else(||bad(prop,"Expected an array."))}
}
fn text<'a>(v:&'a Value,prop:&str)->Result<Option<&'a str>,Value>{
    let value=&v[prop];
    if value.is_null(){Ok(None)}else{value.as_str().map(Some).ok_or_else(||bad(prop,"Expected text."))}
}
fn safe_header(s:&str)->bool{
    !s.chars().any(|c|c.is_control())&&s.len()<=4096
}
fn valid_email(s:&str)->bool{
    s.len()<=254&&s.split_once('@').is_some_and(|(a,b)|!a.is_empty()&&!b.is_empty()
        &&a.bytes().all(|c|c.is_ascii_alphanumeric()||b"!#$%&'*+-/=?^_{|}~.".contains(&c))
        &&b.split('.').all(|part|!part.is_empty()&&part.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'-')))
}
const B64:&[u8;64]=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
fn b64(raw:&[u8])->String{
    let mut out=String::with_capacity(raw.len().div_ceil(3)*4);
    for t in raw.chunks(3){
        let (a,b,c)=(t[0],*t.get(1).unwrap_or(&0),*t.get(2).unwrap_or(&0));
        out.push(B64[(a>>2) as usize] as char);
        out.push(B64[(((a&3)<<4)|(b>>4)) as usize] as char);
        out.push(if t.len()>1{B64[(((b&15)<<2)|(c>>6)) as usize] as char}else{'='});
        out.push(if t.len()>2{B64[(c&63) as usize] as char}else{'='});
    }
    out
}
fn encoded_words(s:&str)->String{
    if s.is_ascii()&&s.len()<72{return s.into();}
    let mut words=Vec::new();
    let mut part=String::new();
    for c in s.chars(){
        if part.len()+c.len_utf8()>42{
            words.push(format!("=?UTF-8?B?{}?=",b64(part.as_bytes())));
            part.clear();
        }
        part.push(c);
    }
    if !part.is_empty(){words.push(format!("=?UTF-8?B?{}?=",b64(part.as_bytes())));}
    words.join("\r\n ")
}
fn addresses(values:&[Value],prop:&str)->Result<String,Value>{
    if values.len()>500{return Err(bad(prop,"Too many addresses."));}
    let mut out=Vec::new();
    for a in values{
        let email=text(a,"email")?.filter(|e|valid_email(e)).ok_or_else(||bad(prop,"Invalid address."))?;
        let name=text(a,"name")?.unwrap_or_default();
        if !safe_header(name){return Err(bad(prop,"Invalid display name."));}
        let rendered=if name.is_empty(){email.into()}else if name.is_ascii()&&name.len()<72{
            format!("\"{}\" <{email}>",name.replace('\\',"\\\\").replace('"',"\\\""))
        }else{format!("{} <{email}>",encoded_words(name))};
        out.push(rendered);
    }
    Ok(out.join(",\r\n "))
}
fn msg_id(s:&str)->Option<&str>{
    let id=s.trim_matches(['<','>']);
    (!id.is_empty()&&id.len()<=250&&id.bytes().all(|b|b.is_ascii_graphic()
        &&!matches!(b,b'<'|b'>'|b'('|b')'|b','|b';'|b'\\'|b'"'))).then_some(id)
}
fn reference(v:&Value,prop:&str)->Result<String,Value>{
    let src=list(v,prop)?;
    if src.len()>100{return Err(bad(prop,"Too many message ids."));}
    src.iter().map(|id|id.as_str().and_then(msg_id).map(|d|format!("<{d}>"))
        .ok_or_else(||bad(prop,"Invalid message id."))).collect::<Result<Vec<_>,_>>()
        .map(|ids|ids.join("\r\n "))
}
fn quoted(s:&str)->Vec<u8>{
    let clean=s.replace("\r\n","\n");
    let mut out=Vec::new();
    for (li,line) in clean.split('\n').enumerate(){
        if li>0{out.extend_from_slice(b"\r\n");}
        let mut width=0;
        for (i,c) in line.bytes().enumerate(){
            let encode=!(b'!'..=b'~').contains(&c)||c==b'=';
            let white=c==b' '||c==b'\t';
            let escape=if white{i+1==line.len()}else{encode};
            let len=if escape{3}else{1};
            if width+len>72{out.extend_from_slice(b"=\r\n");width=0;}
            if escape{
                const HEX:&[u8;16]=b"0123456789ABCDEF";
                out.extend_from_slice(&[b'=',HEX[(c>>4)as usize],HEX[(c&15)as usize]]);
            }else{out.push(c);}
            width+=len;
        }
    }
    out
}
enum Node{
    Part(String,Vec<u8>),
    Multi(&'static str,Vec<Node>),
}
fn bytes_hex(bytes:&[u8])->String{bytes.iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join("")}
impl Node{
    fn write(self,out:&mut Vec<u8>,nonce:&str,next:&mut usize){
        match self{
            Self::Part(h,b)=>{out.extend_from_slice(h.as_bytes());out.extend_from_slice(b"\r\n");
                out.extend_from_slice(&b);out.extend_from_slice(b"\r\n");}
            Self::Multi(kind,children)=>{
                *next+=1;
                let fence=format!("_czl_{nonce}_{next}");
                out.extend_from_slice(format!("Content-Type: multipart/{kind}; boundary=\"{fence}\"\r\n\r\n").as_bytes());
                for child in children{
                    out.extend_from_slice(format!("--{fence}\r\n").as_bytes());
                    child.write(out,nonce,next);
                }
                out.extend_from_slice(format!("--{fence}--\r\n").as_bytes());
            }
        }
    }
}
fn body(v:&Value,prop:&str,mime:&str)->Result<Option<Node>,Value>{
    let parts=list(v,prop)?;
    if parts.is_empty(){return Ok(None);}
    if parts.len()!=1{return Err(bad(prop,"Only one part is supported."));}
    let p=&parts[0];
    let id=text(p,"partId")?.filter(|id|!id.is_empty()).ok_or_else(||bad(prop,"The part needs a partId."))?;
    if !p["blobId"].is_null(){return Err(bad(prop,"The part needs a body value, not a blob."));}
    if text(p,"type")?.is_some_and(|s|!s.is_empty()&&!s.eq_ignore_ascii_case(mime)){
        return Err(bad(prop,"The part has a different media type."));
    }
    let value=&v["bodyValues"][id];
    let usable=|p:&str| value[p].is_null()||value[p]==false;
    if !usable("isTruncated")||!usable("isEncodingProblem"){return Err(bad("bodyValues","No usable value for the part."));}
    let raw=text(value,"value")?.filter(|s|s.len()<=MAX_TEXT)
        .ok_or_else(||bad("bodyValues","No usable value for the part."))?;
    Ok(Some(Node::Part(
        format!("Content-Type: {mime}; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n"),
        quoted(raw))))
}
fn token(s:&str)->bool{!s.is_empty()&&s.len()<=100&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"!#$&^_.+-".contains(&b))}
fn filename(s:&str)->String{
    let mut out=String::new();
    for b in s.bytes(){
        if b.is_ascii_alphanumeric()||b"._-".contains(&b){out.push(b as char);}
        else{let _=write!(out,"%{b:02X}");}
    }
    out
}

fn custom_header(key:&str,value:&Value)->Result<Option<(String,String)>,Value>{
    let Some(raw)=key.strip_prefix("header:")else{return Ok(None);};
    let (name,form)=raw.split_once(':').unwrap_or((raw,"asRaw"));
    if name.is_empty()||name.len()>78||name.to_ascii_lowercase().starts_with("content-")||
        !name.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'){return Err(bad(key,"Unsupported header property."));}
    let s=value.as_str().filter(|v|v.len()<=4096).ok_or_else(||bad(key,"Invalid header value."))?;
    let body=match form{
        "asText" if safe_header(s)=>format!(" {}",encoded_words(s)),
        "asRaw"=>{
            let folded=s.trim_end_matches(['\r','\n']);
            let mut lines=folded.split("\r\n");
            let first=lines.next().unwrap_or_default();
            let acceptable=|t:&str|t.bytes().all(|b|b==b'\t'||b>=b' '&&b!=127);
            if !acceptable(first)||!lines.all(|line|line.starts_with([' ','\t'])&&acceptable(line)){
                return Err(bad(key,"Invalid folded header."));
            }
            folded.to_owned()
        }
        _=>return Err(bad(key,"Unsupported header property.")),
    };
    Ok(Some((name.into(),body)))
}

fn attachment(part:&Value,data:&[u8],uploaded:&str)->Result<(Node,bool),Value>{
    let supplied=uploaded.split(';').next().unwrap_or_default().trim();
    let media=|t:&str| t.split_once('/').is_some_and(|(a,b)|token(a)&&token(b));
    let fallback=if media(supplied){supplied}else{"application/octet-stream"};
    let mime=text(part,"type")?.filter(|s|!s.is_empty()).unwrap_or(fallback);
    if !mime.split_once('/').is_some_and(|(a,b)|token(a)&&token(b)){return Err(bad("attachments","Invalid media type."));}
    let file=text(part,"name")?.unwrap_or_default();
    if !safe_header(file)||file.len()>250{return Err(bad("attachments","Invalid filename."));}
    let disp=text(part,"disposition")?.filter(|s|!s.is_empty()).unwrap_or("attachment");
    if !token(disp){return Err(bad("attachments","Invalid disposition."));}
    let cid=text(part,"cid")?.filter(|s|!s.is_empty()).map(|s|msg_id(s).ok_or_else(||bad("attachments","Invalid CID."))).transpose()?;
    let mut head=format!("Content-Type: {mime}");
    if !file.is_empty(){let _=write!(head,"; name*=UTF-8''{}",filename(file));}
    let _=write!(head,"\r\nContent-Disposition: {disp}");
    if !file.is_empty(){let _=write!(head,"; filename*=UTF-8''{}",filename(file));}
    if let Some(cid)=cid {let _=write!(head,"\r\nContent-ID: <{cid}>");}
    head.push_str("\r\nContent-Transfer-Encoding: base64\r\n");
    let encoded=b64(data);
    let mut lines=Vec::new();
    for (i,slice) in encoded.as_bytes().chunks(76).enumerate(){
        if i>0{lines.extend_from_slice(b"\r\n");}
        lines.extend_from_slice(slice);
    }
    Ok((Node::Part(head,lines),cid.is_some()&&(disp=="inline"||part["disposition"].is_null())))
}
pub(super) fn compose(
    v:&Value,now:DateTime<Utc>,nonce:[u8;16],mut blob:impl FnMut(&str)->Result<(Vec<u8>,String),Value>,
)->Result<Vec<u8>,Value>{
    let obj=v.as_object().ok_or_else(||bad("create","Invalid Email object."))?;
    let mut headers=Vec::new();
    for (k,v) in obj{
        if !FIELDS.contains(&k.as_str()){
            if let Some(h)=custom_header(k,v)?{headers.push(h);}
            else{return Err(bad(k,"Unsupported or server-set property."));}
        }
    }
    let nonce=bytes_hex(&nonce);
    let mut head=String::new();
    let when=match text(v,"sentAt")?{
        Some(s)=>DateTime::parse_from_rfc3339(s).map_err(|_|bad("sentAt","Invalid timestamp."))?,
        None=>now.fixed_offset(),
    };
    let _=write!(head,"Date: {}\r\n",when.format("%a, %d %b %Y %H:%M:%S %z"));
    for (prop,hdr) in [("from","From"),("sender","Sender"),("replyTo","Reply-To"),("to","To"),("cc","Cc"),("bcc","Bcc")]{
        let value=addresses(list(v,prop)?,prop)?;
        if !value.is_empty(){let _=write!(head,"{hdr}: {value}\r\n");}
    }
    if let Some(s)=text(v,"subject")?{
        if !safe_header(s){return Err(bad("subject","Unsafe subject."));}
        let _=write!(head,"Subject: {}\r\n",encoded_words(s));
    }
    let ids=reference(v,"messageId")?;
    let generated=if ids.is_empty(){
        let domain=v["from"].as_array().and_then(|a|a.first()).and_then(|from|from["email"].as_str())
            .and_then(|e|e.split_once('@')).map(|(_,d)|d).unwrap_or("czlmail.gateway");
        format!("<{nonce}@{domain}>")
    }else{ids.split("\r\n ").next().unwrap_or_default().into()};
    let _=write!(head,"Message-ID: {generated}\r\n");
    for (prop,hdr) in [("inReplyTo","In-Reply-To"),("references","References")]{
        let value=reference(v,prop)?;
        if !value.is_empty(){let _=write!(head,"{hdr}: {value}\r\n");}
    }
    for (name,value) in headers{let _=write!(head,"{name}:{value}\r\n");}
    head.push_str("MIME-Version: 1.0\r\n");
    if head.len()>MAX_HEADERS{return Err(bad("headers","Draft headers are too large."));}
    let mut node=match (body(v,"textBody","text/plain")?,body(v,"htmlBody","text/html")?){
        (Some(a),Some(b))=>Node::Multi("alternative",vec![a,b]),
        (Some(a),_)|(_,Some(a))=>a,
        _=>Node::Part("Content-Type: text/plain; charset=utf-8\r\n".into(),Vec::new()),
    };
    let (mut inline,mut other)=(Vec::new(),Vec::new());
    let mut used=0usize;
    let attach=list(v,"attachments")?;
    if attach.len()>32{return Err(bad("attachments","Too many attachments."));}
    for part in attach{
        let key=text(part,"blobId")?.filter(|id|!id.is_empty()).ok_or_else(||bad("attachments","An attachment needs a blobId."))?;
        let (data,media)=blob(key)?;
        used=used.saturating_add(data.len());
        if used>MAX_UPLOAD/2{return Err(json!({"type":"tooLarge","description":"The detached draft attachments exceed the byte budget."}));}
        let (n,is_inline)=attachment(part,&data,&media)?;
        if is_inline{inline.push(n);}else{other.push(n);}
    }
    if !inline.is_empty(){inline.insert(0,node);node=Node::Multi("related",inline);}
    if !other.is_empty(){other.insert(0,node);node=Node::Multi("mixed",other);}
    let mut out=head.into_bytes();
    let mut next=0;
    node.write(&mut out,&nonce,&mut next);
    if out.len()>MAX_UPLOAD{return Err(json!({"type":"tooLarge"}));}
    Ok(out)
}
