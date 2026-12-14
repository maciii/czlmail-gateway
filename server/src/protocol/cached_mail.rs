//! Read a retained Go cache entry only from an explicitly owned closed
//! snapshot. No provider fetch, writes, lease creation, or MIME re-rendering.
use super::{blob_routes,problem};
use crate::{mailindex::Index,uploads::MAX_UPLOAD};
use chrono::{DateTime,Duration,Utc};
use http::{Request,Response,StatusCode,header};
use serde::Deserialize;
use sha2::{Digest,Sha256};
use std::{fs,io::{self,Read},path::{Path,PathBuf}};


pub(crate) struct OwnedRead{
    root:PathBuf,
    account:String,
    lease:super::RunnerLease,
    fallback:Option<std::sync::Arc<dyn CacheFallback>>,
}
impl OwnedRead{
    pub(crate) fn bound(root:PathBuf,account:String,lease:super::RunnerLease)->Self{
        Self{root,account,lease,fallback:None}
    }
    pub(super) fn open_body_value(&self,id:&str,now:DateTime<Utc>)->Result<Vec<u8>,crate::uploads::UploadError>{
        if !self.lease.live(){return Err(crate::uploads::UploadError::Storage);}
        active_body(&self.root,&self.account,id,now,Some(256*1024),self.fallback.as_deref()).map_err(|_|crate::uploads::UploadError::Storage)
    }
    pub(super) fn open(&self,id:&str,now:DateTime<Utc>)->Result<Vec<u8>,crate::uploads::UploadError>{
        if !self.lease.live(){return Err(crate::uploads::UploadError::Storage);}
        match active_body(&self.root,&self.account,id,now,None,self.fallback.as_deref()){
            Ok(bytes)=>Ok(bytes),
            Err(Failure::Missing)=>Err(crate::uploads::UploadError::NotFound),
            Err(_)=>Err(crate::uploads::UploadError::Storage),
        }
    }
}


pub(crate) trait CacheFallback:Send+Sync{
    fn fetch_section(&self,email:&str,section:&str,limit:usize)->Result<Vec<u8>,crate::uploads::UploadError>;
}
impl OwnedRead{
    pub(crate) fn with_fallback(mut self,source:std::sync::Arc<dyn CacheFallback>)->Self{
        self.fallback=Some(source);self
    }
}
fn active_body(
    root:&Path,account:&str,blob:&str,now:DateTime<Utc>,budget:Option<usize>,fallback:Option<&dyn CacheFallback>,
)->Result<Vec<u8>,Failure>{
    match body(root,account,blob,now,budget){
        Err(Failure::Missing)=>(),
        found=>return found,
    }
    let source=fallback.ok_or(Failure::Missing)?;
    let cap=budget.unwrap_or(MAX_UPLOAD);
    let key=Key::parse(blob).ok_or(Failure::Missing)?;
    let idx=Index::open(root,account).map_err(|_|Failure::Unavailable)?;
    if !idx.ready().map_err(|_|Failure::Storage)?{return Err(Failure::Unavailable);}
    let (layout,deleted)=idx.detached_cache_layout(key.id).map_err(|_|Failure::Storage)?.ok_or(Failure::Missing)?;
    // Go's retained draft grace is strictly local. A deleted draft or expired
    // message must not find another live UID at the provider.
    if deleted.is_some(){return Err(Failure::Missing);}
    let failed=|e|match e{
        crate::uploads::UploadError::NotFound=>Failure::Missing,
        crate::uploads::UploadError::TooLarge|crate::uploads::UploadError::Occupied=>Failure::Storage,
        crate::uploads::UploadError::Storage=>Failure::Unavailable,
    };
    if key.section.is_empty(){
        let bytes=source.fetch_section(key.id,"",cap).map_err(failed)?;
        return if bytes.len()<=cap{Ok(bytes)}else{Err(Failure::Storage)};
    }
    if let Ok(transfer)=encoding(&layout,key.section){
        let bytes=source.fetch_section(key.id,key.section,cap).map_err(failed)?;
        if bytes.len()>cap{return Err(Failure::Storage);}
        return decode_section(&transfer,&bytes);
    }
    // Older rows may not have a usable BODYSTRUCTURE. Decode the checked
    // numeric child of the same raw message instead of guessing a codec.
    let raw=source.fetch_section(key.id,"",budget.map_or(MAX_UPLOAD,|_|2*1024*1024)).map_err(failed)?;
    let known=super::raw_mime::section(&raw,key.section).ok_or(Failure::Missing)?;
    if known.bytes.len()>cap{return Err(Failure::Storage);}
    decode_section(&known.encoding,known.bytes)
}
const MAX_FILES:usize=8192;
const MAX_LAYOUT:usize=256*1024;
const MAX_SECTION:usize=72;
#[derive(Debug,PartialEq,Eq)]
enum Failure{Missing,Unavailable,Storage}
#[derive(Clone,Copy)]
struct Key<'a>{id:&'a str,section:&'a str}
impl<'a> Key<'a>{
    fn parse(s:&'a str)->Option<Self>{
        let (id,section)=if let Some(id)=s.strip_prefix('m'){
            (id,"")
        }else if let Some(part)=s.strip_prefix('p'){
            let (id,section)=part.split_once('.')?;
            if section.is_empty()||section.len()>MAX_SECTION||
                !section.split('.').all(|i|!i.is_empty()&&i.bytes().all(|b|b.is_ascii_digit())){
                return None;
            }
            (id,section)
        }else{return None;};
        Index::valid_id(id).then_some(Self{id,section})
    }
    fn digest(self)->String{
        let mut h=Sha256::new();
        h.update(self.id.as_bytes());
        h.update([0]);
        h.update(self.section.as_bytes());
        h.finalize()[..16].iter().map(|b|format!("{b:02x}")).collect()
    }
}
fn ordinary(m:&fs::Metadata)->bool{
    if m.file_type().is_symlink(){return false;}
    #[cfg(windows)] {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes()&0x400!=0{return false;}
    }
    true
}
fn missing(e:io::Error)->Failure{
    if e.kind()==io::ErrorKind::NotFound{Failure::Missing}else{Failure::Storage}
}
fn directory(path:&Path)->Result<(),Failure>{
    let m=fs::symlink_metadata(path).map_err(missing)?;
    if !ordinary(&m)||!m.is_dir(){return Err(Failure::Storage);}
    Ok(())
}
fn latest(root:&Path,account:&str,key:&str)->Result<PathBuf,Failure>{
    if !Index::valid_id(account){return Err(Failure::Missing);}
    let cache=root.join("cache");
    let mail=cache.join("mail");
    let own=mail.join(account);
    for p in [&cache,&mail,&own]{directory(p)?;}
    let prefix=format!("{key}~");
    let mut best=None;
    for (i,result) in fs::read_dir(&own).map_err(missing)?.enumerate(){
        if i>=MAX_FILES{return Err(Failure::Storage);}
        let entry=result.map_err(missing)?;
        let leaf=entry.file_name();
        let Some(suffix)=leaf.to_str().and_then(|n|n.strip_prefix(&prefix)) else {continue;};
        if suffix.len()!=8||!suffix.bytes().all(|b|b.is_ascii_hexdigit()){continue;}
        let p=entry.path();
        let m=fs::symlink_metadata(&p).map_err(missing)?;
        if !ordinary(&m)||!m.is_file(){return Err(Failure::Storage);}
        let modified=m.modified().map_err(missing)?;
        if best.as_ref().is_none_or(|(newest,path)|modified>*newest||(modified==*newest && &p>path)){
            best=Some((modified,p));
        }
    }
    best.map(|(_,p)|p).ok_or(Failure::Missing)
}
fn bounded_file(path:&Path,limit:usize)->Result<Vec<u8>,Failure>{
    // A detached root must remain solely owned by the host for this temporary
    // graph. Metadata checks are not a defence against concurrent path swaps.
    let m=fs::symlink_metadata(path).map_err(missing)?;
    if !ordinary(&m)||!m.is_file()||m.len()>limit as u64{return Err(Failure::Storage);}
    let f=fs::File::open(path).map_err(missing)?;
    let mut bytes=Vec::new();
    f.take(limit as u64+1).read_to_end(&mut bytes).map_err(missing)?;
    if bytes.len()>limit{return Err(Failure::Storage);}
    Ok(bytes)
}
#[derive(Deserialize)]
struct Node{
    #[serde(default)] path:String,
    #[serde(default)] encoding:String,
    #[serde(default)] parts:Vec<Node>,
}
fn encoding(layout:&str,section:&str)->Result<String,Failure>{
    if layout.is_empty()||layout.len()>MAX_LAYOUT{return Err(Failure::Missing);}
    let body:Node=serde_json::from_str(layout).map_err(|_|Failure::Missing)?;
    let mut q=vec![&body];
    let mut code=None;
    while let Some(n)=q.pop(){
        // Canonical index metadata maps the requested section to a node;
        // a malformed duplicate section must not return arbitrary data.
        if n.path==section&&code.replace(n.encoding.to_ascii_lowercase()).is_some(){
            return Err(Failure::Missing);
        }
        q.extend(&n.parts);
    }
    code.ok_or(Failure::Missing)
}
fn base64(bytes:&[u8])->Option<Vec<u8>>{
    let mut out=Vec::with_capacity(bytes.len()/4*3);
    let mut i=0;
    let mut q=[0;4];
    let mut end=false;
    for v in bytes.iter().copied().filter(|b|!matches!(b,b'\r'|b'\n')){
        if end{return None;}
        q[i]=match v{b'A'..=b'Z'=>v-b'A',b'a'..=b'z'=>v-b'a'+26,b'0'..=b'9'=>v-b'0'+52,
            b'+'=>62,b'/'=>63,b'='=>64,_=>return None};
        i+=1;
        if i==4{
            let [a,b,c,d]=q;
            if a==64||b==64||(c==64&&d!=64){return None;}
            out.push(a<<2|b>>4);
            if c!=64{out.push(b<<4|c>>2);}
            if d!=64{out.push(c<<6|d);}
            end=c==64||d==64;
            i=0;
        }
    }
    (i==0).then_some(out)
}
fn quoted(bytes:&[u8])->Option<Vec<u8>>{
    let mut out=Vec::with_capacity(bytes.len());
    let hex=|b:u8|(b as char).to_digit(16).map(|v|v as u8);
    let mut i=0;
    while i<bytes.len(){
        if bytes[i]!=b'=' {out.push(bytes[i]);i+=1;continue;}
        if bytes.get(i+1..i+3)==Some(&b"\r\n"[..]){i+=3;continue;}
        if bytes.get(i+1)==Some(&b'\n'){i+=2;continue;}
        let (a,b)=(hex(*bytes.get(i+1)?)?,hex(*bytes.get(i+2)?)?);
        out.push(a*16+b);i+=3;
    }
    Some(out)
}
fn body(root:&Path,account:&str,blob:&str,now:DateTime<Utc>,budget:Option<usize>)->Result<Vec<u8>,Failure>{
    let cap=budget.unwrap_or(MAX_UPLOAD);
    let key=Key::parse(blob).ok_or(Failure::Missing)?;
    let idx=Index::open(root,account).map_err(|_|Failure::Unavailable)?;
    if !idx.ready().map_err(|_|Failure::Storage)?{return Err(Failure::Unavailable);}
    let (stored,deleted)=idx.detached_cache_layout(key.id).map_err(|_|Failure::Storage)?.ok_or(Failure::Missing)?;
    if let Some(deleted)=deleted{
        let cutoff=now.checked_sub_signed(Duration::hours(24)).ok_or(Failure::Storage)?;
        let parsed=super::registry::canonical(Some(&deleted))
            .and_then(|s|DateTime::parse_from_rfc3339(&s).ok()).ok_or(Failure::Missing)?;
        if parsed.with_timezone(&Utc)<=cutoff{return Err(Failure::Missing);}
    }
    if key.section.is_empty(){
        return bounded_file(&latest(root,account,&key.digest())?,cap);
    }
    if let Ok(transfer)=encoding(&stored,key.section){
        match latest(root,account,&key.digest()){
            Ok(path)=>{
                let bytes=bounded_file(&path,cap)?;
                return decode_section(&transfer,&bytes);
            }
            Err(Failure::Missing)=>(),
            Err(e)=>return Err(e),
        }
    }
    // No provider lookup: recover only from a complete existing raw-cache
    // entry of the authenticated account and only inside the draft grace.
    let complete=Key{id:key.id,section:""};
    let raw=bounded_file(&latest(root,account,&complete.digest())?,budget.map_or(MAX_UPLOAD,|_|2*1024*1024))?;
    let section=super::raw_mime::section(&raw,key.section).ok_or(Failure::Missing)?;
    if section.bytes.len()>cap{return Err(Failure::Storage);}
    decode_section(&section.encoding,section.bytes)
}
fn decode_section(transfer:&str,bytes:&[u8])->Result<Vec<u8>,Failure>{
    match transfer{
        ""|"7bit"|"8bit"|"binary"=>Ok(bytes.to_vec()),
        "base64"=>base64(bytes).ok_or(Failure::Storage),
        "quoted-printable"=>quoted(bytes).ok_or(Failure::Storage),
        _=>Err(Failure::Missing),
    }
}
pub(crate) fn serve(req:&Request<Vec<u8>>,root:&Path,account:&str,blob:&str,name:&str,
    now:DateTime<Utc>)->Response<Vec<u8>>{
    serve_source(req,root,account,blob,name,now,None)
}
pub(crate) fn serve_source(req:&Request<Vec<u8>>,root:&Path,account:&str,blob:&str,name:&str,
    now:DateTime<Utc>,source:Option<&dyn CacheFallback>)->Response<Vec<u8>>{
    let value=match active_body(root,account,blob,now,None,source){
        Ok(bytes)=>return blob_routes::attachment(req,bytes,name,&blob_routes::download_media(req)),
        Err(Failure::Missing)=>problem(StatusCode::NOT_FOUND,"about:blank",40421,
            "blob_not_found","The blob does not exist."),
        Err(Failure::Unavailable)=>problem(StatusCode::SERVICE_UNAVAILABLE,"about:blank",50310,
            "upstream_unavailable","The mailbox is unavailable."),
        Err(Failure::Storage)=>super::catalog::internal(),
    };
    let mut response=blob_routes::to_wire(value);
    if req.method()==http::Method::HEAD{
        response.headers_mut().remove(header::CONTENT_LENGTH);
        response.body_mut().clear();
    }
    response
}

#[cfg(test)]
mod cases{
    use super::*;
    #[test]
    fn selects_legacy_numeric_part_paths_and_decodes_transfer(){
        assert_eq!(Key::parse("pe1.1.2").unwrap().section,"1.2");
        assert_eq!(Key::parse("me1").unwrap().section,"");
        assert!(Key::parse("pe1.1..2").is_none());
        assert!(Key::parse("me1.2").is_none());
        assert!(Key::parse("p../1").is_none());
        assert_eq!(base64(b"YQ==\r\n").unwrap(),b"a");
        assert_eq!(quoted(b"meeting=20notes=\r\n").unwrap(),b"meeting notes");
        assert!(base64(b"a===").is_none());
        assert!(quoted(b"=XY").is_none());
        assert_ne!(Key::parse("pe1.1").unwrap().digest(),Key::parse("me1").unwrap().digest());
    }
}
