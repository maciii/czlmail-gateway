//! Native, TLS-only legacy IMAP session. No ambient account discovery, token
//! logging, or automatic retry after an ambiguous mutation.
use base64::{Engine,engine::general_purpose::STANDARD_NO_PAD};
use super::{provider_policy::{Endpoint,ProviderError as Error},tls_provider::Pipe};
use std::{collections::{BTreeMap,BTreeSet},io::{BufRead,BufReader,Read,Write}};
use zeroize::Zeroizing;

const MAX_LINE:usize=32*1024;
const MAX_RESPONSES:usize=50_000;
const MAX_WORDS:usize=256;
const MAX_LITERAL:usize=50_000_000;

pub(crate) struct Wire<T:Read+Write>{stream:BufReader<T>,next:u64}
enum Reply{Line(Vec<u8>),Literal(Vec<u8>,Vec<u8>)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct SelectPoint{
    pub uid_validity:u32,pub uid_next:u32,pub highest_modseq:u64,pub exists:u32,
}
#[derive(PartialEq,Eq)]
pub struct Observed{
    pub uid:u32,pub flags:BTreeSet<String>,pub modseq:u64,
}
pub enum AppendAck{IndexedUid{uid_validity:u32,uid:u32},NoUid}
#[derive(Clone,Copy,Eq,PartialEq)]
pub struct MoveAck{pub dest_epoch:u32,pub dest_uid:u32}
fn move_receipt(raw:&[u8],requested:u32)->Result<Option<MoveAck>,Error>{
    let line=String::from_utf8_lossy(raw).to_ascii_uppercase();
    let response=line.strip_prefix("* ").unwrap_or(&line);
    let Some(rest)=response.strip_prefix("OK [COPYUID ") else{return Ok(None);};
    let code=rest.split_once(']').ok_or(Error::Uncertain)?.0;
    let mut n=code.split_ascii_whitespace();
    fn one(value:Option<&str>)->Result<u32,Error>{
        value.and_then(|s|s.parse::<u32>().ok()).filter(|n|*n!=0).ok_or(Error::Uncertain)
    }
    let dest_epoch=one(n.next())?;
    let source=one(n.next())?;
    let dest_uid=one(n.next())?;
    if source!=requested||n.next().is_some(){return Err(Error::Uncertain);}
    Ok(Some(MoveAck{dest_epoch,dest_uid}))
}
#[derive(Clone,Copy)]
enum Effect{ReadOnly,Changes}
impl Effect{fn transport(self)->Error{match self{Self::ReadOnly=>Error::Transport,Self::Changes=>Error::Uncertain}}}
impl<T:Read+Write> Wire<T>{
    pub(crate) fn new(transport:T)->Self{Self{stream:BufReader::new(transport),next:1}}
    fn write(&mut self,bytes:&[u8],effect:Effect)->Result<(),Error>{
        let s=self.stream.get_mut();
        s.write_all(bytes).and_then(|_|s.flush()).map_err(|_|effect.transport())
    }
    fn row(&mut self,effect:Effect)->Result<Vec<u8>,Error>{
        let mut out=Vec::new();
        loop{
            let bytes=self.stream.fill_buf().map_err(|_|effect.transport())?;
            if bytes.is_empty(){return Err(effect.transport());}
            let take=bytes.iter().position(|b|*b==b'\n').map(|i|i+1).unwrap_or(bytes.len());
            if out.len()+take>MAX_LINE{return Err(Error::Protocol);}
            out.extend_from_slice(&bytes[..take]);
            self.stream.consume(take);
            if out.ends_with(b"\n"){
                if !out.ends_with(b"\r\n"){return Err(Error::Protocol);}
                out.truncate(out.len()-2);
                return Ok(out);
            }
        }
    }
    fn body(&mut self,bytes:usize,effect:Effect)->Result<Vec<u8>,Error>{
        if bytes>MAX_LITERAL{return Err(Error::Protocol);}
        let mut out=Vec::new();
        out.try_reserve_exact(bytes).map_err(|_|Error::Protocol)?;
        out.resize(bytes,0);
        self.stream.read_exact(&mut out).map_err(|_|effect.transport())?;
        Ok(out)
    }
    fn tag(&mut self)->Result<String,Error>{
        let tag=format!("G{:08}",self.next);
        self.next=self.next.checked_add(1).ok_or(Error::Protocol)?;
        Ok(tag)
    }
    fn start(&mut self,tag:&str,args:&[u8],effect:Effect)->Result<(),Error>{
        if args.is_empty()||args.len()>MAX_LINE-32||args.iter().any(|b|matches!(b,&0|&b'\r'|&b'\n')){
            return Err(Error::Protocol);
        }
        let mut line=Zeroizing::new(Vec::new());
        line.extend_from_slice(tag.as_bytes());
        line.push(b' ');
        line.extend_from_slice(args);
        line.extend_from_slice(b"\r\n");
        self.write(&line,effect)
    }
    fn finish(&mut self,tag:&str,effect:Effect,literals:bool,limit:usize)->Result<(Vec<Reply>,Vec<u8>),Error>{
        let mut output=Vec::new();
        let mut received=0usize;
        for _ in 0..MAX_RESPONSES{
            let row=self.row(effect)?;
            received+=row.len();
            if received>16*1024*1024{return Err(Error::Protocol);}
            if let Some(tail)=row.strip_prefix(tag.as_bytes()).and_then(|rest|rest.strip_prefix(b" ")){
                let status=tail.split(|b|*b==b' ').next().unwrap_or_default();
                if status.eq_ignore_ascii_case(b"OK"){return Ok((output,tail.to_vec()));}
                if status.eq_ignore_ascii_case(b"NO")||status.eq_ignore_ascii_case(b"BAD"){
                      let detail=String::from_utf8_lossy(tail).to_ascii_lowercase();
                      if detail.contains("user is authenticated but not connected"){return Err(Error::NotConnected);}
                      return Err(Error::Rejected);
                  }
                return Err(Error::Protocol);
            }
            if !row.starts_with(b"* "){return Err(Error::Protocol);}
            if row.get(2..5).is_some_and(|k|k.eq_ignore_ascii_case(b"BYE")){
                return Err(effect.transport());
            }
            if let Some(n)=literal_len(&row){
                if !literals||n>limit||output.iter().any(|item|matches!(item,Reply::Literal(..))){return Err(Error::Protocol);}
                let data=self.body(n,effect)?;
                let end=self.row(effect)?;
                if !end.ends_with(b")")||literal_len(&end).is_some(){return Err(Error::Protocol);}
                let mut descriptor=row;
                descriptor.extend_from_slice(&end);
                output.push(Reply::Literal(descriptor,data));
            }else{output.push(Reply::Line(row));}
        }
        Err(effect.transport())
    }
    fn run(&mut self,arg:&[u8],effect:Effect,lits:bool)->Result<(Vec<Reply>,Vec<u8>),Error>{
        let tag=self.tag()?;
        self.start(&tag,arg,effect)?;
        self.finish(&tag,effect,lits,MAX_LITERAL)
    }
    fn run_bounded(&mut self,arg:&[u8],limit:usize)->Result<(Vec<Reply>,Vec<u8>),Error>{
        let tag=self.tag()?;
        self.start(&tag,arg,Effect::ReadOnly)?;
        self.finish(&tag,Effect::ReadOnly,true,limit)
    }
    fn lines(&mut self,command:&str)->Result<Vec<Vec<u8>>,Error>{
        self.run(command.as_bytes(),Effect::ReadOnly,false).map(|(rows,_)|
            rows.into_iter().filter_map(|r|match r{Reply::Line(s)=>Some(s),_=>None}).collect())
    }
    fn mutation(&mut self,command:&str)->Result<Vec<u8>,Error>{
        self.run(command.as_bytes(),Effect::Changes,false).map(|(_,tail)|tail)
            .map_err(|err|match err{Error::Protocol|Error::Transport=>Error::Uncertain,other=>other})
    }
}
fn literal_len(row:&[u8])->Option<usize>{
    let prefix=row.strip_suffix(b"}")?;
    let begin=prefix.iter().rposition(|b|*b==b'{')?;
    let digits=&prefix[begin+1..];
    if digits.is_empty()||!digits.iter().all(u8::is_ascii_digit){return None;}
    std::str::from_utf8(digits).ok()?.parse().ok()
}
fn quoted(raw:&[u8])->Result<Zeroizing<Vec<u8>>,Error>{
    if raw.iter().any(|b|matches!(b,b'\r'|b'\n'|0)){return Err(Error::Protocol);}
    let mut out=Zeroizing::new(Vec::new());
    out.push(b'"');
    for c in raw{
        if matches!(c,b'"'|b'\\'){out.push(b'\\');}
        out.push(*c);
    }
    out.push(b'"');
    Ok(out)
}
fn folder(name:&str)->Result<String,Error>{
    if name.is_empty()||name.len()>1024||name.chars().any(char::is_control){return Err(Error::Protocol);}
    let mut encoded=String::new();
    let mut nonascii=Vec::<u8>::new();
    let flush=|out:&mut String,data:&mut Vec<u8>|{
        if !data.is_empty(){
            out.push('&');
            out.push_str(&STANDARD_NO_PAD.encode(&data[..]).replace('/',","));
            out.push('-');
            data.clear();
        }
    };
    for c in name.chars(){
        if c.is_ascii(){
            flush(&mut encoded,&mut nonascii);
            if c=='&'{encoded.push_str("&-");}else{encoded.push(c);}
        }else{
            for unit in c.encode_utf16(&mut [0;2]){
                nonascii.extend_from_slice(&unit.to_be_bytes());
            }
        }
    }
    flush(&mut encoded,&mut nonascii);
    let safe=quoted(encoded.as_bytes())?;
    String::from_utf8(safe.to_vec()).map_err(|_|Error::Protocol)
}
fn flags_wire(flags:&BTreeSet<String>)->Result<String,Error>{
    if flags.len()>MAX_WORDS{return Err(Error::Protocol);}
    let mut out=Vec::new();
    for f in flags{
        let name=match f.as_str(){
            "$seen"=>"\\Seen","$flagged"=>"\\Flagged","$draft"=>"\\Draft","$answered"=>"\\Answered",
            "$deleted"=>"\\Deleted",s if !s.is_empty()&&s.len()<=200&&s.bytes().all(|c|
                c.is_ascii_graphic()&&!b"(){}%*\"\\]".contains(&c))=>s,
            _=>return Err(Error::Protocol),
        };
        out.push(name);
    }
    Ok(format!("({})",out.join(" ")))
}
fn flags_in(raw:&str)->BTreeSet<String>{
    raw.split_ascii_whitespace().filter_map(|word|{
        let word=word.to_ascii_lowercase();
        Some(match word.as_str(){
            "\\seen"=>"$seen".into(),"\\flagged"=>"$flagged".into(),"\\draft"=>"$draft".into(),
            "\\answered"=>"$answered".into(),"\\recent"|"\\deleted"=>return None,
            x if !x.starts_with('\\')&&x.len()<=200=>x.into(),
            _=>return None,
        })
    }).collect()
}
fn code_number<T:std::str::FromStr>(line:&str,name:&str)->Option<T>{
    let start=line.to_ascii_uppercase();
    let rest=start.split_once(name)?.1.trim_start();
    rest.split(|c:char|!c.is_ascii_digit()).next()?.parse().ok()
}
fn capabilities<T:Read+Write>(wire:&mut Wire<T>)->Result<BTreeSet<String>,Error>{
    let mut out=BTreeSet::new();
    for raw in wire.lines("CAPABILITY")?{
        let text=std::str::from_utf8(&raw).map_err(|_|Error::Protocol)?;
        if text.get(..13).is_some_and(|lead|lead.eq_ignore_ascii_case("* CAPABILITY ")){
            out.extend(text[13..].split_ascii_whitespace().map(str::to_ascii_uppercase));
        }
    }
    if !(out.contains("IMAP4REV1")||out.contains("IMAP4REV2")){return Err(Error::Protocol);}
    Ok(out)
}

#[derive(Debug)]
pub(crate) struct RemoteFolder{
    pub name:String,pub delimiter:Option<char>,pub attributes:Vec<String>,pub no_select:bool,
}
pub(crate) struct RemoteMessage{
    pub raw:Vec<u8>,pub received:chrono::DateTime<chrono::Utc>,pub upstream_id:String,pub upstream_thread:String,
    pub layout:String,pub attachment:Option<bool>,
}
fn list_token(text:&str)->Result<(String,&str),Error>{
    let input=text.trim_start();
    if let Some(rest)=input.strip_prefix('"'){
        let mut value=String::new();
        let mut escape=false;
        for (i,ch) in rest.char_indices(){
            if escape{value.push(ch);escape=false;continue;}
            if ch=='\\'{escape=true;continue;}
            if ch=='"'{return Ok((value,&rest[i+1..]));}
            if ch.is_control(){return Err(Error::Protocol);}
            value.push(ch);
        }
        return Err(Error::Protocol);
    }
    let split=input.find(char::is_whitespace).unwrap_or(input.len());
    if split==0{return Err(Error::Protocol);}
    Ok((input[..split].into(),&input[split..]))
}
fn from_utf7(encoded:&str)->Result<String,Error>{
    let mut text=encoded;
    let mut decoded=String::new();
    while let Some((first,tail))=text.split_once('&'){
        if !first.is_ascii(){return Err(Error::Protocol);}
        decoded.push_str(first);
        let (token,next)=tail.split_once('-').ok_or(Error::Protocol)?;
        if token.is_empty(){decoded.push('&');}
        else{
            let bytes=STANDARD_NO_PAD.decode(token.replace(',',"/")).map_err(|_|Error::Protocol)?;
            if bytes.len()%2!=0{return Err(Error::Protocol);}
            let pairs=bytes.chunks_exact(2).map(|b|u16::from_be_bytes([b[0],b[1]])).collect::<Vec<_>>();
            decoded.push_str(&String::from_utf16(&pairs).map_err(|_|Error::Protocol)?);
        }
        text=next;
    }
    if !text.is_ascii(){return Err(Error::Protocol);}
    decoded.push_str(text);
    if decoded.is_empty()||decoded.len()>1024||decoded.chars().any(char::is_control){return Err(Error::Protocol);}
    Ok(decoded)
}
fn metadata_id(text:&str,item:&str,prefix:&str)->String{
    let upper=text.to_ascii_uppercase();
    let Some(pos)=upper.find(item)else{return String::new();};
    let rest=&text[pos+item.len()..];
    let Some((id,_))=rest.split_once(')')else{return String::new();};
    if id.is_empty()||id.len()>280||id.chars().any(|c|c.is_whitespace()||c.is_control()){
        return String::new();
    }
    format!("{prefix}{id}")
}

pub struct ImapSession{wire:Wire<Pipe>,caps:BTreeSet<String>,selected:Option<SelectPoint>}
fn literal_matches(data:&std::collections::BTreeMap<String,super::mime_shape::Value>,key:&str,size:usize)->bool{
    data.get(key).and_then(|v|v.string().strip_prefix('{')).and_then(|t|t.strip_suffix('}'))
        .and_then(|t|t.parse::<usize>().ok())==Some(size)
}
fn stable_value(value:Option<&super::mime_shape::Value>,prefix:&str)->String{
    let raw=value.map(super::mime_shape::Value::identifier).unwrap_or_default();
    if raw.is_empty()||raw.len()>128||raw.chars().any(|c|c.is_control()||c.is_whitespace()){String::new()}
    else{format!("{prefix}{raw}")}
}
fn authenticate_oauth<T:Read+Write>(wire:&mut Wire<T>,cap:&BTreeSet<String>,user:&str,bearer:&str)->Result<(),Error>{
    use base64::engine::general_purpose::STANDARD;
    if !cap.contains("AUTH=XOAUTH2"){return Err(Error::Unsupported);}
    let frame=super::oauth_access::xoauth(user,bearer)?;
    let encoded=Zeroizing::new(STANDARD.encode(&frame[..]));
    let mut command=Zeroizing::new(b"AUTHENTICATE XOAUTH2".to_vec());
    if cap.contains("SASL-IR"){
        command.push(b' ');
        command.extend_from_slice(encoded.as_bytes());
    }
    let tag=wire.tag()?;
    let mut sent=cap.contains("SASL-IR");
    let mut rejected_challenge=false;
    wire.start(&tag,&command,Effect::ReadOnly)?;
    for _ in 0..64{
        let reply=wire.row(Effect::ReadOnly)?;
        if let Some(tail)=reply.strip_prefix(tag.as_bytes()).and_then(|line|line.strip_prefix(b" ")){
            let mut pieces=tail.splitn(2,|b|*b==b' ');
            let status=pieces.next().ok_or(Error::Protocol)?;
            if status.eq_ignore_ascii_case(b"OK")&&sent&&!rejected_challenge{return Ok(());}
            let detail=String::from_utf8_lossy(pieces.next().unwrap_or_default()).to_ascii_lowercase();
            if detail.contains("user is authenticated but not connected"){return Err(Error::NotConnected);}
            return Err(Error::Authentication);
        }
        if reply.first()==Some(&b'+'){
            if !sent{
                let mut line=Zeroizing::new(encoded.as_bytes().to_vec());
                line.extend_from_slice(b"\r\n");
                wire.write(&line,Effect::ReadOnly)?;
                sent=true;
            }else if !rejected_challenge{
                wire.write(b"\r\n",Effect::ReadOnly)?;
                rejected_challenge=true;
            }else{return Err(Error::Authentication);}
        }else if !reply.starts_with(b"* ")||reply.get(2..5).is_some_and(|s|s.eq_ignore_ascii_case(b"BYE")){
            return Err(Error::Transport);
        }
    }
    Err(Error::Protocol)
}
impl ImapSession{
    pub(crate) fn connect(endpoint:&Endpoint,bearer:Option<&str>)->Result<Self,Error>{
        let mut wire=Wire::new(Pipe::connect(endpoint)?);
        if !wire.row(Effect::ReadOnly)?.get(..5).is_some_and(|raw|raw.eq_ignore_ascii_case(b"* OK ")){
            return Err(Error::Rejected);
        }
        let initial=capabilities(&mut wire)?;
        if !wire.stream.get_ref().secure(){
            if !initial.contains("STARTTLS"){return Err(Error::Unsupported);}
            wire.lines("STARTTLS")?;
            if !wire.stream.buffer().is_empty(){return Err(Error::Protocol);}
            wire=Wire::new(wire.stream.into_inner().upgrade(endpoint)?);
            capabilities(&mut wire)?;
        }
        if !wire.stream.get_ref().secure(){return Err(Error::Unsupported);}
        let secure_capabilities=capabilities(&mut wire)?;
        if let Some(token)=bearer{
            authenticate_oauth(&mut wire,&secure_capabilities,&endpoint.username,token)?;
        }else{
            let mut login=Zeroizing::new(b"LOGIN ".to_vec());
            login.extend_from_slice(&quoted(endpoint.username.as_bytes())?);
            login.push(b' ');
            login.extend_from_slice(&quoted(&endpoint.password)?);
            wire.run(&login,Effect::ReadOnly,false).map_err(|e|if e==Error::Rejected{Error::Authentication}else{e})?;
        }

        let caps=capabilities(&mut wire)?;
        Ok(Self{wire,caps,selected:None})
    }

    pub(crate) fn create_folder(&mut self,name:&str)->Result<(),Error>{
        self.wire.mutation(&format!("CREATE {}",folder(name)?))?;
        // Deliberate: after CREATE any subsequent uncertain subscribe must
        // leave the global write intent in place. A tagged NO is harmless.
        match self.wire.mutation(&format!("SUBSCRIBE {}",folder(name)?)){
            Ok(_)|Err(Error::Rejected)=>Ok(()),Err(_)=>Err(Error::Uncertain),
        }
    }
    pub(crate) fn rename_folder(&mut self,from:&str,to:&str)->Result<(),Error>{
        self.wire.mutation(&format!("RENAME {} {}",folder(from)?,folder(to)?))?;
        match self.wire.mutation(&format!("SUBSCRIBE {}",folder(to)?)){
            Ok(_)|Err(Error::Rejected)=>Ok(()),Err(_)=>Err(Error::Uncertain),
        }
    }
    pub(crate) fn delete_folder(&mut self,name:&str)->Result<(),Error>{
        // Only a clean non-selected connection may delete. Never CLOSE an
        // unrelated selected folder, which could expunge other messages.
        if self.selected.is_some(){return Err(Error::Protocol);}
        self.wire.mutation(&format!("DELETE {}",folder(name)?)).map(|_|())
    }

    pub(crate) fn list_folders(&mut self)->Result<Vec<RemoteFolder>,Error>{
        self.list_response("LIST \"\" \"*\"","* LIST (")
    }
    pub(crate) fn subscribed_folders(&mut self)->Result<BTreeSet<String>,Error>{
        Ok(self.list_response("LSUB \"\" \"*\"","* LSUB (")?.into_iter().map(|f|f.name).collect())
    }
    fn list_response(&mut self,command:&str,marker:&str)->Result<Vec<RemoteFolder>,Error>{
        let mut output=Vec::new();
        for line in self.wire.lines(command)?{
            let text=std::str::from_utf8(&line).map_err(|_|Error::Protocol)?;
            if !text.get(..marker.len()).is_some_and(|s|s.eq_ignore_ascii_case(marker)){continue;}
            let (attrs,tail)=text[marker.len()..].split_once(')').ok_or(Error::Protocol)?;
            let attributes=attrs.split_ascii_whitespace().map(str::to_owned).collect::<Vec<_>>();
            if attributes.len()>64{return Err(Error::Protocol);}
            let (delim,tail)=list_token(tail)?;
            let delimiter=if delim.eq_ignore_ascii_case("NIL"){None}else{
                let mut parts=delim.chars();
                let first=parts.next().ok_or(Error::Protocol)?;
                if parts.next().is_some(){return Err(Error::Protocol);}
                Some(first)
            };
            let (wire_name,rest)=list_token(tail)?;
            if !rest.trim().is_empty(){return Err(Error::Protocol);}
            let name=from_utf7(&wire_name)?;
            let no_select=attributes.iter().any(|a|a.eq_ignore_ascii_case("\\Noselect")||a.eq_ignore_ascii_case("\\NonExistent"));
            output.push(RemoteFolder{name,delimiter,attributes,no_select});
            if output.len()>4096{return Err(Error::Unsupported);}
        }
        output.sort_by(|a,b|a.name.cmp(&b.name));
        Ok(output)
    }
    pub(crate) fn fetch_record(&mut self,uid:u32)->Result<RemoteMessage,Error>{
        if self.selected.is_none()||uid==0{return Err(Error::Protocol);}
        match self.fetch_record_kind(uid,true){
            Ok(record)=>Ok(record),
            Err(Error::Rejected)=>self.fetch_record_kind(uid,false),
            Err(e)=>Err(e),
        }
    }
    fn fetch_record_kind(&mut self,uid:u32,body_layout:bool)->Result<RemoteMessage,Error>{
        use super::mime_shape::{fields,stored_layout,Value};
        let id_fields=if self.caps.contains("X-GM-EXT-1"){" X-GM-MSGID X-GM-THRID"}else if self.caps.contains("OBJECTID"){" EMAILID THREADID"}else if self.caps.contains("X-GUID"){" X-GUID"}else{""};
        let want_layout=if body_layout{" BODYSTRUCTURE"}else{""};
        let cmd=format!("UID FETCH {uid} (UID INTERNALDATE RFC822.SIZE{id_fields}{want_layout} BODY.PEEK[])");
        let (records,_)=self.wire.run(cmd.as_bytes(),Effect::ReadOnly,true)?;
        for row in records{
            let Reply::Literal(head,raw)=row else{continue;};
            let data=fields(&head).ok_or(Error::Protocol)?;
            if data.get("UID").and_then(Value::num::<u32>)!=Some(uid)||!literal_matches(&data,"BODY[]",raw.len()){
                continue;
            }
            let when=data.get("INTERNALDATE").map(Value::string).ok_or(Error::Protocol)?.trim();
            let time=chrono::DateTime::parse_from_str(when,"%d-%b-%Y %H:%M:%S %z")
                .or_else(|_|chrono::DateTime::parse_from_str(when,"%e-%b-%Y %H:%M:%S %z"))
                .map_err(|_|Error::Protocol)?.to_utc();
            let gmail_key=|field|data.get(field).and_then(Value::num::<u64>).filter(|n|*n!=0).map(|n|format!("gm:{n}"));
            let mut key=gmail_key("X-GM-MSGID").unwrap_or_else(||stable_value(data.get("EMAILID"),"oid:"));
            if key.is_empty(){key=stable_value(data.get("X-GUID"),"guid:");}
            let thread=gmail_key("X-GM-THRID").unwrap_or_else(||stable_value(data.get("THREADID"),"oid:"));
            if data.get("RFC822.SIZE").and_then(Value::num::<usize>).is_some_and(|declared|declared!=raw.len()){
                return Err(Error::Protocol);
            }
            let (layout,attachment)=match data.get("BODYSTRUCTURE").and_then(stored_layout){
                Some((layout,has))=>(layout,Some(has)),None=>(String::new(),None),
            };
            return Ok(RemoteMessage{raw,received:time,upstream_id:key,upstream_thread:thread,layout,attachment});
        }
        Err(Error::Rejected)
    }


    fn parse_gmail_flags(row:&[u8])->Result<Option<(u32,super::gmail_index::Seen)>,Error>{
        use super::mime_shape::{fields,Value};
        let Some(items)=fields(row) else{return Ok(None);};
        let uid=items.get("UID").and_then(Value::num::<u32>).filter(|u|*u>0).ok_or(Error::Protocol)?;
        let msg=items.get("X-GM-MSGID").and_then(Value::num::<u64>).filter(|id|*id>0).ok_or(Error::Protocol)?;
        let flags=items.get("FLAGS").and_then(Value::list).ok_or(Error::Protocol)?;
        let mut words=flags_in(&flags.iter().map(Value::string).collect::<Vec<_>>().join(" "));
        let raw=items.get("X-GM-LABELS").and_then(Value::list).ok_or(Error::Protocol)?;
        if raw.len()>MAX_WORDS||words.len()>MAX_WORDS{return Err(Error::Protocol);}
        let mut labels=BTreeSet::new();
        for v in raw{
            let label=v.string();
            if label.is_empty(){return Err(Error::Protocol);}
            if label.starts_with('\\'){labels.insert(super::gmail_index::canonical_label(label));}
            else{labels.insert(from_utf7(label)?);}
        }
        if words.contains("$draft"){labels.insert("\\Draft".into());}
        if labels.contains("\\Draft"){words.insert("$draft".into());}
        let modseq=items.get("MODSEQ").and_then(Value::list).and_then(|l|l.first()).and_then(Value::num::<u64>).unwrap_or(0);
        Ok(Some((uid,super::gmail_index::Seen{key:format!("gm:{msg}"),labels,words,modseq})))
    }
    fn gmail_flags_for(&mut self,set:&str)->Result<BTreeMap<u32,super::gmail_index::Seen>,Error>{
        if self.selected.is_none()||!self.caps.contains("X-GM-EXT-1"){return Err(Error::Unsupported);}
        let fields=if self.caps.contains("CONDSTORE"){"UID FLAGS MODSEQ X-GM-MSGID X-GM-LABELS"}
            else{"UID FLAGS X-GM-MSGID X-GM-LABELS"};
        let mut found=BTreeMap::new();
        for row in self.wire.lines(&format!("UID FETCH {set} ({fields})"))?{
            if let Some((uid,d))=Self::parse_gmail_flags(&row)?{
                if found.insert(uid,d).is_some()||found.len()>20_000{return Err(Error::Unsupported);}
            }
        }
        Ok(found)
    }
    pub(super) fn gmail_labels(&mut self)->Result<BTreeMap<u32,super::gmail_index::Seen>,Error>{
        self.gmail_flags_for("1:*")
    }
    pub(super) fn gmail_label_one(&mut self,uid:u32)->Result<super::gmail_index::Seen,Error>{
        if uid==0{return Err(Error::Protocol);}
        self.gmail_flags_for(&uid.to_string())?.remove(&uid).ok_or(Error::Rejected)
    }
    pub(super) fn gmail_search_key(&mut self,stable:&str)->Result<Option<u32>,Error>{
        if !self.caps.contains("X-GM-EXT-1")||self.selected.is_none(){return Err(Error::Unsupported);}
        let chosen=stable.strip_prefix("gm:").and_then(|s|s.parse::<u64>().ok()).filter(|n|*n!=0)
            .ok_or(Error::Protocol)?;
        let mut response=None;
        for line in self.wire.lines(&format!("UID SEARCH X-GM-MSGID {chosen}"))?{
            let text=std::str::from_utf8(&line).map_err(|_|Error::Protocol)?;
            let mut parts=text.split_ascii_whitespace();
            if parts.next()!=Some("*")||!parts.next().is_some_and(|w|w.eq_ignore_ascii_case("SEARCH")){continue;}
            let hit=parts.next().map(|v|v.parse::<u32>().ok().filter(|n|*n!=0).ok_or(Error::Protocol)).transpose()?;
            if parts.next().is_some()||response.replace(hit).is_some(){return Err(Error::Protocol);}
        }
        response.ok_or(Error::Protocol)
    }
    pub(super) fn gmail_find_appended(&mut self,header_id:&str,minimum_uid:u32)->Result<u32,Error>{
        if !self.caps.contains("X-GM-EXT-1"){return Err(Error::Protocol);}
        self.unique_header_uid(header_id,minimum_uid,None)?.ok_or(Error::Uncertain)
    }
    pub(super) fn unique_header_uid(&mut self,header_id:&str,minimum_uid:u32,exclude:Option<u32>)->Result<Option<u32>,Error>{
        if self.selected.is_none()||minimum_uid==0||header_id.is_empty()
            ||header_id.len()>254||header_id.chars().any(|c|c.is_control()||c.is_whitespace()||matches!(c,'<'|'>')){
            return Err(Error::Protocol);
        }
        let value=quoted(format!("<{header_id}>").as_bytes())?;
        let plain=std::str::from_utf8(&value).map_err(|_|Error::Protocol)?;
        let mut answer=None;
        let mut found=false;
        for row in self.wire.lines(&format!("UID SEARCH HEADER Message-ID {plain}"))?{
            let text=std::str::from_utf8(&row).map_err(|_|Error::Protocol)?;
            let mut parts=text.split_ascii_whitespace();
            if parts.next()!=Some("*")||!parts.next().is_some_and(|p|p.eq_ignore_ascii_case("SEARCH")){continue;}
            if found{return Err(Error::Protocol);}
            found=true;
            for token in parts{
                let uid=token.parse::<u32>().ok().filter(|v|*v!=0).ok_or(Error::Protocol)?;
                if uid<minimum_uid||exclude==Some(uid){continue;}
                if answer.replace(uid).is_some(){return Err(Error::Uncertain);}
            }
        }
        if !found{return Err(Error::Protocol);}
        Ok(answer)
    }
    pub(super) fn gmail_move_known(&mut self,epoch:u32,uid:u32,stable:&str,dest:&str)->Result<(),Error>{
        self.match_uid(epoch,uid)?;
        if !self.caps.contains("MOVE")||!self.caps.contains("X-GM-EXT-1"){return Err(Error::Unsupported);}
        if self.gmail_label_one(uid)?.key!=stable{return Err(Error::Rejected);}
        // A tagged MOVE success is enough to begin read-only re-discovery by
        // the stable Gmail key. Missing COPYUID is never permission to retry.
        self.wire.mutation(&format!("UID MOVE {uid} {}",folder(dest)?)).map(|_|())
    }
    pub(super) fn gmail_apply_labels(&mut self,epoch:u32,uid:u32,stable_id:&str,add:&BTreeSet<String>,remove:&BTreeSet<String>)
        ->Result<super::gmail_index::Seen,Error>{
        self.match_uid(epoch,uid)?;
        let old=self.gmail_label_one(uid)?;
        if old.key!=stable_id{return Err(Error::Rejected);}
        let mut commands=Vec::new();
        for (kind,labels) in [("+X-GM-LABELS.SILENT",add),("-X-GM-LABELS.SILENT",remove)]{
            if labels.is_empty(){continue;}
            let values=labels.iter().map(|name|if matches!(name.as_str(),"\\Inbox"|"\\Sent"|"\\Draft"){
                    Ok(name.clone())
                }else if name.starts_with('\\'){Err(Error::Unsupported)}
                else{folder(name)})
                .collect::<Result<Vec<_>,_>>()?;
            commands.push(format!("UID STORE {uid} {kind} ({})",values.join(" ")));
        }
        let mut affected=false;
        for operation in commands{
            if let Err(e)=self.wire.mutation(&operation){return Err(if affected{Error::Uncertain}else{e});}
            affected=true;
        }
        match self.gmail_label_one(uid){
            Ok(seen) if seen.key==stable_id&&add.is_subset(&seen.labels)&&remove.is_disjoint(&seen.labels)=>Ok(seen),
            _ if affected=>Err(Error::Uncertain),
            _=>Err(Error::Protocol),
        }
    }

    pub(crate) fn stable_uid_key(&mut self,uid:u32)->Result<String,Error>{
        use super::mime_shape::{fields,Value};
        if uid==0||self.selected.is_none(){return Err(Error::Protocol);}
        let (attribute,prefix)=if self.caps.contains("OBJECTID"){("EMAILID","oid:")}
            else if self.caps.contains("X-GUID"){("X-GUID","guid:")}else{return Err(Error::Unsupported);};
        let mut key=None;
        for row in self.wire.lines(&format!("UID FETCH {uid} (UID {attribute})"))?{
            let Some(value)=fields(&row) else{continue;};
            if value.get("UID").and_then(Value::num::<u32>)!=Some(uid){continue;}
            let id=stable_value(value.get(attribute),prefix);
            if id.is_empty()||key.replace(id).is_some(){return Err(Error::Unsupported);}
        }
        key.ok_or(Error::Unsupported)
    }
    pub fn examine(&mut self,name:&str)->Result<SelectPoint,Error>{self.select(name,true)}
    pub fn select(&mut self,name:&str,read_only:bool)->Result<SelectPoint,Error>{
        self.selected=None;
        let atom=if read_only{"EXAMINE"}else{"SELECT"};
        let command=format!("{atom} {}",folder(name)?);
        let (lines,done)=self.wire.run(command.as_bytes(),Effect::ReadOnly,false)?;
        let mut p=SelectPoint{uid_validity:0,uid_next:0,highest_modseq:0,exists:0};
        let mut saw_exists=false;
        for raw in lines.into_iter().filter_map(|x|match x{Reply::Line(s)=>Some(s),_=>None}).chain(std::iter::once(done)){
            let text=std::str::from_utf8(&raw).map_err(|_|Error::Protocol)?;
            if let Some(v)=code_number(text,"[UIDVALIDITY "){p.uid_validity=v;}
            if let Some(v)=code_number(text,"[UIDNEXT "){p.uid_next=v;}
            if let Some(v)=code_number(text,"[HIGHESTMODSEQ "){p.highest_modseq=v;}
            let mut t=text.split_ascii_whitespace();
            if t.next()==Some("*"){
                let n=t.next().and_then(|n|n.parse::<u32>().ok());
                if t.next().is_some_and(|s|s.eq_ignore_ascii_case("EXISTS")){
                    p.exists=n.ok_or(Error::Protocol)?;
                    saw_exists=true;
                }
            }
        }
        if p.uid_validity==0||p.uid_next==0||!saw_exists{return Err(Error::Protocol);}
        self.selected=Some(p);
        Ok(p)
    }
    pub fn uids(&mut self)->Result<BTreeSet<u32>,Error>{
        let p=self.selected.ok_or(Error::Protocol)?;
        let mut found=BTreeSet::new();
        for raw in self.wire.lines("UID SEARCH ALL")?{
            let s=std::str::from_utf8(&raw).map_err(|_|Error::Protocol)?;
            let mut t=s.split_ascii_whitespace();
            if t.next()!=Some("*")||!t.next().is_some_and(|k|k.eq_ignore_ascii_case("SEARCH")){continue;}
            for n in t{
                let uid=n.parse::<u32>().ok().filter(|n|*n!=0&&*n<p.uid_next).ok_or(Error::Protocol)?;
                found.insert(uid);
                if found.len()>20_000{return Err(Error::Protocol);}
            }
        }
        Ok(found)
    }
    pub fn observe_flags(&mut self)->Result<Vec<Observed>,Error>{
        self.selected.ok_or(Error::Protocol)?;
        let cond=self.caps.contains("CONDSTORE");
        let command=if cond{"UID FETCH 1:* (UID FLAGS MODSEQ)"}else{"UID FETCH 1:* (UID FLAGS)"};
        self.flags(command)
    }
    pub(crate) fn observe_uid(&mut self,uid:u32)->Result<Observed,Error>{
        if uid==0||self.selected.is_none(){return Err(Error::Protocol);}
        let args=if self.caps.contains("CONDSTORE"){"UID FLAGS MODSEQ"}else{"UID FLAGS"};
        let mut observed=self.flags(&format!("UID FETCH {uid} ({args})"))?.into_iter().filter(|f|f.uid==uid);
        let exact=observed.next().ok_or(Error::Rejected)?;
        if observed.next().is_some(){return Err(Error::Protocol);}
        Ok(exact)
    }
    fn flags(&mut self,command:&str)->Result<Vec<Observed>,Error>{
        let mut found=Vec::new();
        for row in self.wire.lines(command)?{
            let text=std::str::from_utf8(&row).map_err(|_|Error::Protocol)?;
            let upper=text.to_ascii_uppercase();
            if !upper.contains(" FETCH ("){continue;}
            let uid=code_number(&upper,"UID ").ok_or(Error::Protocol)?;
            let a=upper.find("FLAGS (").ok_or(Error::Protocol)?+7;
            let b=text[a..].find(')').ok_or(Error::Protocol)?+a;
            let flags=flags_in(&text[a..b]);
            if flags.len()>MAX_WORDS{return Err(Error::Protocol);}
            found.push(Observed{uid,flags,modseq:code_number(&upper,"MODSEQ (").unwrap_or(0)});
        }
        if found.len()>20_000{return Err(Error::Protocol);}
        Ok(found)
    }
    pub fn fetch_raw(&mut self,uid:u32)->Result<Vec<u8>,Error>{
        self.fetch_section(uid,"",MAX_LITERAL)
    }
    pub(crate) fn fetch_section(&mut self,uid:u32,section:&str,limit:usize)->Result<Vec<u8>,Error>{
        use super::mime_shape::{fields,Value};
        if self.selected.is_none()||uid==0||section.len()>72||limit>MAX_LITERAL||
            !section.is_empty()&&section.split('.').any(|n|n.is_empty()||!n.bytes().all(|b|b.is_ascii_digit())||
                n.parse::<u32>().ok().is_none_or(|n|n==0)){
            return Err(Error::Protocol);
        }
        let request=format!("UID FETCH {uid} (UID BODY.PEEK[{section}])");
        let (rows,_)=self.wire.run_bounded(request.as_bytes(),limit)?;
        let expected=format!("BODY[{section}]");
        for row in rows{
            let Reply::Literal(head,bytes)=row else{continue;};
            let data=fields(&head).ok_or(Error::Protocol)?;
            if data.get("UID").and_then(Value::num::<u32>)==Some(uid)&&literal_matches(&data,&expected,bytes.len()){
                return Ok(bytes);
            }
        }
        Err(Error::Rejected)
    }

    pub fn append(&mut self,name:&str,bytes:&[u8],flags:&BTreeSet<String>,date:&str)->Result<AppendAck,Error>{
        if bytes.len()>MAX_LITERAL||date.len()>32||!date.bytes().all(|b|
            b.is_ascii_alphanumeric()||b" -:+".contains(&b)){return Err(Error::Protocol);}
        let tag=self.wire.tag()?;
        let mailbox=folder(name)?;
        let words=flags_wire(flags)?;
        let command=format!("APPEND {mailbox} {words} \"{date}\" {{{}}}",bytes.len());
        self.wire.start(&tag,command.as_bytes(),Effect::ReadOnly)?;
        // Wait for a synchronizing literal acknowledgement before the content.
        let mut go=false;
        for _ in 0..128{
            let continuation=self.wire.row(Effect::ReadOnly)?;
            if continuation.starts_with(b"+"){go=true;break;}
            if !continuation.starts_with(b"* "){return Err(Error::Rejected);}
            if continuation.get(2..5).is_some_and(|s|s.eq_ignore_ascii_case(b"BYE")){
                return Err(Error::Transport);
            }
        }
        if !go{return Err(Error::Protocol);}
        self.wire.write(bytes,Effect::Changes)?;
        self.wire.write(b"\r\n",Effect::Changes)?;
        let (_,done)=self.wire.finish(&tag,Effect::Changes,false,0).map_err(|e|match e{
            Error::Protocol|Error::Transport=>Error::Uncertain,other=>other})?;
        let upper=std::str::from_utf8(&done).map_err(|_|Error::Uncertain)?.to_ascii_uppercase();
        if let Some((_,tail))=upper.split_once("[APPENDUID "){
            let mut numbers=tail.trim_end_matches(']').split_ascii_whitespace();
            let epoch=numbers.next().and_then(|n|n.parse::<u32>().ok()).filter(|n|*n!=0);
            let uid=numbers.next().and_then(|n|n.trim_end_matches(']').parse::<u32>().ok()).filter(|n|*n!=0);
            if let (Some(uid_validity),Some(uid))=(epoch,uid){return Ok(AppendAck::IndexedUid{uid_validity,uid});}
        }
        Ok(AppendAck::NoUid)
    }

    pub(crate) fn delta_keywords(&mut self,epoch:u32,uid:u32,add:bool,flags:&BTreeSet<String>)->Result<(),Error>{
        self.match_uid(epoch,uid)?;
        let op=if add{"+FLAGS.SILENT"}else{"-FLAGS.SILENT"};
        self.wire.mutation(&format!("UID STORE {uid} {op} {}",flags_wire(flags)?)).map(|_|())
    }
    pub fn replace_keywords(&mut self,expected_epoch:u32,uid:u32,flags:&BTreeSet<String>)->Result<(),Error>{
        self.match_uid(expected_epoch,uid)?;
        self.wire.mutation(&format!("UID STORE {uid} FLAGS.SILENT {}",flags_wire(flags)?)).map(|_|())
    }
    pub fn move_uid(&mut self,expected_epoch:u32,uid:u32,folder_name:&str)->Result<MoveAck,Error>{
        self.match_uid(expected_epoch,uid)?;
        if !self.caps.contains("MOVE"){return Err(Error::Unsupported);}
        self.observe_uid(uid)?;
        let command=format!("UID MOVE {uid} {}",folder(folder_name)?);
        let (rows,tail)=self.wire.run(command.as_bytes(),Effect::Changes,false).map_err(|e|
            if matches!(e,Error::Protocol|Error::Transport){Error::Uncertain}else{e})?;
        let mut seen=None;
        for raw in rows.iter().filter_map(|r|match r{Reply::Line(s)=>Some(s.as_slice()),_=>None})
            .chain(std::iter::once(tail.as_slice())){
            let Some(receipt)=move_receipt(raw,uid)? else{continue};
            if seen.is_some_and(|other|other!=receipt){return Err(Error::Uncertain);}
            seen=Some(receipt);
        }
        seen.ok_or(Error::Uncertain)
    }
    pub fn remove_uid(&mut self,expected_epoch:u32,uid:u32)->Result<(),Error>{
        self.match_uid(expected_epoch,uid)?;
        if !self.caps.contains("UIDPLUS"){return Err(Error::Unsupported);}
        self.observe_uid(uid)?;
        self.wire.mutation(&format!("UID STORE {uid} +FLAGS.SILENT (\\Deleted)"))?;
        self.wire.mutation(&format!("UID EXPUNGE {uid}")).map_err(|_|Error::Uncertain)?;
        // Require the explicit SEARCH response, not a missing/non-search line.
        let rows=self.wire.lines(&format!("UID SEARCH UID {uid}")).map_err(|_|Error::Uncertain)?;
        let mut result=None;
        for row in rows{
            let s=std::str::from_utf8(&row).map_err(|_|Error::Uncertain)?;
            let mut words=s.split_ascii_whitespace();
            if words.next()!=Some("*")||!words.next().is_some_and(|w|w.eq_ignore_ascii_case("SEARCH")){continue;}
            if result.is_some(){return Err(Error::Uncertain);}
            result=Some(words.next().is_none());
        }
        if result!=Some(true){return Err(Error::Uncertain);}
        Ok(())
    }
    fn match_uid(&self,epoch:u32,uid:u32)->Result<(),Error>{
        if uid==0||!self.selected.is_some_and(|p|p.uid_validity==epoch){return Err(Error::Protocol);}
        Ok(())
    }
}
