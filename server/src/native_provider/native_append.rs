//! Native APPEND readback into the existing Go per-account SQLite index.
//! Provider ACK alone is not a successful JMAP mutation. Confirm the physical
//! UID/epoch and persist the existing Email/Thread/Mailbox states together.
use chrono::{DateTime,Utc};
use ring::rand::{SecureRandom,SystemRandom};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
use serde_json::{Value,json};
use std::collections::{BTreeMap,BTreeSet};

const MAX_HEAD:usize=128*1024;
pub(super) type States=BTreeMap<&'static str,String>;
#[derive(Debug,thiserror::Error)]
#[error("legacy email readback cannot be committed")]
pub(crate) struct StoreError;
fn db(_:rusqlite::Error)->StoreError{StoreError}

pub(crate) struct DraftFacts{
    pub message_id:String,
    pub from:Vec<String>,
    pub sender:Vec<String>,
    pub recipients:Vec<String>,
    subject:String,
    preview:String,
    in_reply_to:Vec<String>,
    refs:Vec<String>,
    from_addr:Vec<Value>,
    sender_addr:Vec<Value>,
    to:Vec<Value>,
    cc:Vec<Value>,
    bcc:Vec<Value>,
    reply_to:Vec<Value>,
    sent:Option<DateTime<Utc>>,
    attachment:bool,
}
impl DraftFacts {
    pub(super) fn reply_id(&self)->Option<&str>{self.in_reply_to.first().map(String::as_str)}
}
fn split(raw:&[u8])->Option<(&[u8],&[u8])>{
    let region=&raw[..raw.len().min(MAX_HEAD)];
    if let Some(i)=region.windows(4).position(|s|s==b"\r\n\r\n"){return Some((&raw[..i],&raw[i+4..]));}
    let i=region.windows(2).position(|s|s==b"\n\n")?;
    Some((&raw[..i],&raw[i+2..]))
}
fn raw_headers(head:&[u8])->Result<BTreeMap<String,String>,StoreError>{
    let mut out=BTreeMap::<String,String>::new();
    let mut prev=None;
    for raw in head.split(|b|*b==b'\n'){
        let s=raw.strip_suffix(b"\r").unwrap_or(raw);
        if s.starts_with(b" ")||s.starts_with(b"\t"){
            if let Some(name)=prev.as_ref()&&let Some(out)=out.get_mut(name){
                let value=String::from_utf8_lossy(s);
                if out.len()+value.len()>16*1024{return Err(StoreError);}
                out.push(' ');
                out.push_str(value.trim());
            }
            continue;
        }
        prev=None;
        let Some(colon)=s.iter().position(|b|*b==b':')else{continue;};
        let key=std::str::from_utf8(&s[..colon]).map_err(|_|StoreError)?.to_ascii_lowercase();
        if !out.contains_key(&key){
            out.insert(key.clone(),String::from_utf8_lossy(&s[colon+1..]).trim().into());
            prev=Some(key);
        }
    }
    Ok(out)
}
fn msgids(s:&str)->Vec<String>{
    let mut ids=Vec::new();
    let mut text=s;
    while let Some((_,start))=text.split_once('<'){
        let Some((id,rest))=start.split_once('>')else{break;};
        if !id.is_empty()&&id.len()<=998&&!id.chars().any(|c|c.is_control()||c.is_whitespace()||c=='<'){
            ids.push(id.into());
            if ids.len()>=100{break;}
        }
        text=rest;
    }
    ids
}

fn decode_word(raw:&str)->String{
    use base64::{Engine,engine::general_purpose::STANDARD};
    let mut out=String::new();
    let mut text=raw;
    while let Some((before,word))=text.split_once("=?"){
        out.push_str(before);
        let Some((charset,tail))=word.split_once('?')else{out.push_str("=?");out.push_str(word);return out;};
        let Some((encoding,d))=tail.split_once('?')else{out.push_str("=?");out.push_str(word);return out;};
        let Some((contents,rest))=d.split_once("?=")else{out.push_str("=?");out.push_str(word);return out;};
        let bytes=if encoding.eq_ignore_ascii_case("B"){STANDARD.decode(contents).ok()}else if encoding.eq_ignore_ascii_case("Q"){
            let mut result=Vec::new();
            let mut source=contents.bytes();
            let nibble=|b:u8|(b as char).to_digit(16).map(|n|n as u8);
            let mut valid=true;
            while let Some(c)=source.next(){
                let one=match c{
                    b'_'=>Some(b' '),
                    b'='=>source.next().and_then(nibble).zip(source.next().and_then(nibble)).map(|(a,b)|a*16+b),
                    value=>Some(value)
                };
                if let Some(b)=one{result.push(b);}else{valid=false;break;}
            }
            valid.then_some(result)
        }else{None};
        if let Some(bytes)=bytes{
            if charset.eq_ignore_ascii_case("iso-8859-1"){out.extend(bytes.into_iter().map(char::from));}
            else{out.push_str(&String::from_utf8_lossy(&bytes));}
        }else{
            out.push_str("=?");out.push_str(charset);out.push('?');out.push_str(encoding);out.push('?');out.push_str(contents);out.push_str("?=");
        }
        text=if rest.trim_start().starts_with("=?"){rest.trim_start()}else{rest};
    }
    out.push_str(text);
    out
}

fn address_view(s:&str)->Vec<Value>{
    let mut slices=Vec::new();
    let mut start=0;
    let mut quoted=false;
    let mut escape=false;
    let mut level=0;
    for (i,c) in s.char_indices(){
        if escape{escape=false;continue;}
        match c {
            '\\' if quoted=>escape=true,
            '"'=>quoted=!quoted,
            '<' if !quoted=>level+=1,
            '>' if !quoted&&level>0=>level-=1,
            ',' if !quoted&&level==0=>{slices.push(&s[start..i]);start=i+1;}
            _=>(),
        }
    }
    slices.push(&s[start..]);
    slices.into_iter().take(500).filter_map(|part|{
        let trimmed=part.trim();
        let (name,address)=if let Some((name,addr))=trimmed.rsplit_once('<'){
            let addr=addr.strip_suffix('>')?.trim();
            let name=name.trim().trim_matches('"');
            ((!name.is_empty()).then_some(name),addr)
        }else{(None,trimmed)};
        if address.len()>254||address.chars().any(|c|c.is_whitespace()||c.is_control()||c=='<'||c=='>'){
            return None;
        }
        let (l,d)=address.split_once('@')?;
        if l.is_empty()||d.is_empty()||d.contains('@'){return None;}
        Some(json!({"name":name.map(decode_word),"email":address}))
    }).collect()
}
fn addresses(v:&[Value])->Vec<String>{v.iter().filter_map(|a|a["email"].as_str().map(str::to_owned)).collect()}
pub(crate) fn facts(raw:&[u8])->Result<DraftFacts,StoreError>{
    let (head,body)=split(raw).ok_or(StoreError)?;
    let h=raw_headers(head)?;
    let get=|k:&str|h.get(k).map(String::as_str).unwrap_or_default();
    let from_addr=address_view(get("from"));
    let sender_addr=address_view(get("sender"));
    let to=address_view(get("to"));
    let cc=address_view(get("cc"));
    let bcc=address_view(get("bcc"));
    let reply_to=address_view(get("reply-to"));
    let mut recipients=addresses(&to);
    recipients.extend(addresses(&cc));
    recipients.extend(addresses(&bcc));
    let media=get("content-type").to_ascii_lowercase();
    let preview=if media.is_empty()||media.starts_with("text/plain"){
        String::from_utf8_lossy(&body[..body.len().min(2048)]).split_whitespace().collect::<Vec<_>>().join(" ")
            .chars().take(256).collect()
    }else{String::new()};
    Ok(DraftFacts{message_id:msgids(get("message-id")).into_iter().next().unwrap_or_default(),
        from:addresses(&from_addr),sender:addresses(&sender_addr),recipients,subject:decode_word(get("subject")),preview,
        in_reply_to:msgids(get("in-reply-to")),refs:msgids(get("references")),
        from_addr,sender_addr,to,cc,bcc,reply_to,
        sent:DateTime::parse_from_rfc2822(get("date")).ok().map(|t|t.to_utc()),
        attachment:media.starts_with("multipart/mixed")})
}
pub(crate) fn id(prefix:char,bytes:usize,limit:usize)->Result<String,StoreError>{
    if bytes>16{return Err(StoreError);}
    let mut entropy=[0u8;16];
    SystemRandom::new().fill(&mut entropy[..bytes]).map_err(|_|StoreError)?;
    let alphabet=b"abcdefghijklmnopqrstuvwxyz234567";
    let(mut acc,mut bits)=(0u32,0usize);
    let mut out=String::from(prefix);
    for b in &entropy[..bytes]{
        acc=(acc<<8)|u32::from(*b);
        bits+=8;
        while bits>=5{
            bits-=5;
            out.push(alphabet[((acc>>bits)&31) as usize] as char);
        }
    }
    if bits>0{out.push(alphabet[((acc<<(5-bits))&31) as usize] as char);}
    out.truncate(limit+1);
    Ok(out)
}
pub(super) fn state_frame(
    tx:&Connection,generation:i64,mut seq:i64,record:Vec<(&'static str,String,&'static str)>,at:&str,
)->Result<States,StoreError>{
    let mut states=States::new();
    let(mut email,mut thread,mut mailbox)=(None,None,None);
    for (kind,id,op) in record{
        seq=seq.checked_add(1).ok_or(StoreError)?;
        tx.execute("INSERT INTO changelog(seq,type,object_id,kind,created_at) VALUES(?,?,?,?,?)",
            params![seq,kind,id,op,at]).map_err(db)?;
        match kind{"Email"=>email=Some(seq),"Thread"=>thread=Some(seq),"Mailbox"=>mailbox=Some(seq),_=>return Err(StoreError)}
        states.insert(kind,format!("{generation}-{seq}"));
    }
    tx.execute("UPDATE index_meta SET seq=?,email_seq=coalesce(?,email_seq),thread_seq=coalesce(?,thread_seq),
        mailbox_seq=coalesce(?,mailbox_seq),updated_at=? WHERE id=1",params![seq,email,thread,mailbox,at]).map_err(db)?;
    Ok(states)
}
pub(crate) struct Appended{
    pub id:String,
    pub states:States,
}

#[derive(Clone,Copy)]
pub(crate) enum StoreMode{Append,Initial,GmailExisting,GmailInitial}
pub(crate) struct Incoming{
    pub upstream:String,pub thread:String,pub modseq:u64,pub mode:StoreMode,
    pub body_structure:String,pub attachment:Option<bool>,
}
pub(crate) fn store(
    index:&mut Connection,box_id:&str,epoch:u32,uid:u32,flags:&BTreeSet<String>,remote:super::imap_wire::RemoteMessage,
    now:DateTime<Utc>,
)->Result<Appended,StoreError>{
    store_in(index,box_id,epoch,uid,flags,&remote.raw,remote.received,now,
        Incoming{upstream:remote.upstream_id,thread:remote.upstream_thread,modseq:0,mode:StoreMode::Append,
            body_structure:remote.layout,attachment:remote.attachment})
}
pub(crate) fn store_in(
    index:&mut Connection,box_id:&str,epoch:u32,uid:u32,flags:&BTreeSet<String>,raw:&[u8],received:DateTime<Utc>,
    now:DateTime<Utc>,incoming:Incoming,
)->Result<Appended,StoreError>{
    let tx=index.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
    let value=store_owned(&tx,box_id,epoch,uid,flags,raw,received,now,incoming)?;
    tx.commit().map_err(db)?;
    Ok(value)
}
pub(super) fn store_owned(
    tx:&rusqlite::Transaction<'_>,box_id:&str,epoch:u32,uid:u32,flags:&BTreeSet<String>,raw:&[u8],
    received:DateTime<Utc>,now:DateTime<Utc>,incoming:Incoming,
)->Result<Appended,StoreError>{
    if epoch==0||uid==0||raw.len()>50_000_000{return Err(StoreError);}
    let message=facts(raw)?;
    let (generation,seq,ready):(i64,i64,bool)=tx.query_row(
        "SELECT generation,seq,ready FROM index_meta WHERE id=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(db)?;
    let category=match incoming.mode{StoreMode::GmailExisting=>1u8,StoreMode::GmailInitial=>2u8,_=>0u8};
    let current:u32=tx.query_row("SELECT uid_validity FROM mailboxes WHERE id=?1 AND virtual=0
        AND ((?2=0 AND hidden=0)
            OR (?2 IN (1,2) AND ((hidden=1 AND role='all') OR (hidden=0 AND role IN ('trash','junk')))))",
        params![box_id,category],|r|r.get(0)).map_err(db)?;
    let expected_ready=matches!(incoming.mode,StoreMode::Append|StoreMode::GmailExisting);
    if ready!=expected_ready||current!=epoch||incoming.modseq>i64::MAX as u64{return Err(StoreError);}
    if tx.query_row("SELECT EXISTS(SELECT 1 FROM memberships WHERE mailbox_id=? AND uid=?)",
        params![box_id,uid],|r|r.get::<_,bool>(0)).map_err(db)?{return Err(StoreError);}
    let mut refs=message.refs.iter().chain(&message.in_reply_to).cloned().collect::<Vec<_>>();
    refs.sort();
    refs.dedup();
    let mut thread=None;
    if !incoming.thread.is_empty(){
        thread=tx.query_row("SELECT thread_id FROM emails WHERE upstream_thread_id=? ORDER BY id LIMIT 1",
            [&incoming.thread],|r|r.get(0)).optional().map_err(db)?;
    }
    for reference in refs.iter().filter(|_|incoming.thread.is_empty()){
        thread=tx.query_row("SELECT thread_id FROM emails WHERE message_id=? ORDER BY id LIMIT 1",
            [reference],|r|r.get::<_,String>(0)).optional().map_err(db)?;
        if thread.is_some(){break;}
    }
    if thread.is_none()&&incoming.thread.is_empty()&&!message.message_id.is_empty(){
        thread=tx.query_row("SELECT e.thread_id FROM email_refs r JOIN emails e ON e.id=r.email_id
            WHERE r.message_id=? ORDER BY e.id LIMIT 1",[&message.message_id],|r|r.get(0)).optional().map_err(db)?;
    }
    let known=thread.is_some();
    let tid=match thread{Some(id)=>id,None=>id('t',10,16)?};
    let eid=id('e',10,16)?;
    let stamp=|v:DateTime<Utc>|v.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
    let at=stamp(now);
    let words=serde_json::to_string(&flags.iter().map(|s|(s,true)).collect::<BTreeMap<_,_>>()).map_err(|_|StoreError)?;
    tx.execute("INSERT INTO emails(id,thread_id,upstream_id,upstream_thread_id,message_id,in_reply_to,refs,subject,from_addr,sender,reply_to,to_addr,
        cc,bcc,sent_at,received_at,size,preview,has_attachment,keywords,seen,flagged,draft,answered,body_structure,
        orphaned_from,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'',?)",
        params![eid,tid,incoming.upstream,incoming.thread,message.message_id,json!(message.in_reply_to).to_string(),json!(message.refs).to_string(),
        message.subject,json!(message.from_addr).to_string(),json!(message.sender_addr).to_string(),
        json!(message.reply_to).to_string(),json!(message.to).to_string(),json!(message.cc).to_string(),
        json!(message.bcc).to_string(),message.sent.map(stamp),stamp(received),raw.len() as i64,
        message.preview,incoming.attachment.unwrap_or(message.attachment),words,flags.contains("$seen"),flags.contains("$flagged"),
        flags.contains("$draft"),flags.contains("$answered"),incoming.body_structure,at]).map_err(db)?;
    tx.execute("INSERT INTO memberships(mailbox_id,uid,email_id,mod_seq) VALUES(?,?,?,?)",params![box_id,uid,eid,incoming.modseq]).map_err(db)?;
    for reference in refs{
        tx.execute("INSERT OR IGNORE INTO email_refs(message_id,email_id) VALUES(?,?)",params![reference,eid]).map_err(db)?;
    }
    let states=if ready{
        state_frame(&tx,generation,seq,vec![("Email",eid.clone(),"created"),
            ("Thread",tid,if known{"updated"}else{"created"}),("Mailbox",box_id.into(),"counts")],&at)?
    }else{States::new()};
    Ok(Appended{id:eid,states})
}

/// The Go ReplaceContent contract for a provider-confirmed sent draft: keep
/// its JMAP id, thread and creation time, replace old MIME/addresses/refs and
/// associate the exact new physical UID. Caller separately proves the old
/// and new provider identities; this function proves the current local ones.
pub(super) fn replace_known(
    tx:&rusqlite::Transaction<'_>,old_id:&str,old_key:&str,old_box:&str,old_uid:u32,old_epoch:u32,
    mail_box:&str,new_uid:u32,new_epoch:u32,gmail:bool,keywords:&BTreeSet<String>,incoming:super::imap_wire::RemoteMessage,
    modseq:u64,now:DateTime<Utc>,
)->Result<(String,States),StoreError>{
    if new_uid==0||new_epoch==0||old_uid==0||old_epoch==0||incoming.raw.len()>50_000_000{return Err(StoreError);}
    let ready:(i64,i64)=tx.query_row("SELECT generation,seq FROM index_meta WHERE id=1 AND ready=1",
        [],|r|Ok((r.get(0)?,r.get(1)?))).map_err(db)?;
    let (before,thread):(u32,String)=tx.query_row("SELECT b.uid_validity,e.thread_id FROM memberships m
        JOIN mailboxes b ON b.id=m.mailbox_id JOIN emails e ON e.id=m.email_id
        WHERE m.email_id=? AND m.mailbox_id=? AND m.uid=? AND b.virtual=0
        AND coalesce(e.upstream_id,'')=? AND e.orphaned_from=''",
        params![old_id,old_box,old_uid,old_key],|r|Ok((r.get(0)?,r.get(1)?))).map_err(db)?;
    let dest:u32=tx.query_row("SELECT uid_validity FROM mailboxes WHERE id=? AND virtual=0 AND hidden=? AND role=?",
        params![mail_box,gmail,if gmail{"all"}else{"sent"}],|r|r.get(0)).map_err(db)?;
    let physical:i64=tx.query_row("SELECT count(*) FROM memberships m JOIN mailboxes b ON m.mailbox_id=b.id
        WHERE m.email_id=? AND b.virtual=0",[old_id],|r|r.get(0)).map_err(db)?;
    let occupied:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM memberships WHERE mailbox_id=? AND uid=? AND email_id<>?)
        OR EXISTS(SELECT 1 FROM emails WHERE upstream_id=? AND upstream_id<>'' AND id<>?)",
        params![mail_box,new_uid,old_id,incoming.upstream_id,old_id],|r|r.get(0)).map_err(db)?;
    if before!=old_epoch||dest!=new_epoch||physical!=1||occupied{return Err(StoreError);}
    let linked={
        let mut q=tx.prepare("SELECT DISTINCT mailbox_id FROM memberships WHERE email_id=? ORDER BY mailbox_id").map_err(db)?;
        q.query_map([old_id],|r|r.get::<_,String>(0)).map_err(db)?
            .collect::<rusqlite::Result<BTreeSet<_>>>().map_err(db)?
    };
    let message=facts(&incoming.raw)?;
    let dates=|v:DateTime<Utc>|v.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
    let at=dates(now);
    let flag=serde_json::to_string(&keywords.iter().map(|s|(s,true)).collect::<BTreeMap<_,_>>()).map_err(|_|StoreError)?;
    tx.execute("DELETE FROM memberships WHERE email_id=?",[old_id]).map_err(db)?;
    tx.execute("DELETE FROM email_refs WHERE email_id=?",[old_id]).map_err(db)?;
    if tx.execute("UPDATE emails SET upstream_id=?,upstream_thread_id=?,message_id=?,in_reply_to=?,refs=?,subject=?,from_addr=?,
        sender=?,reply_to=?,to_addr=?,cc=?,bcc=?,sent_at=?,received_at=?,size=?,preview=?,has_attachment=?,keywords=?,seen=?,
        flagged=?,draft=?,answered=?,body_structure=?,orphaned_from='',trash_labels='' WHERE id=? AND coalesce(upstream_id,'')=?",
        params![incoming.upstream_id,incoming.upstream_thread,message.message_id,json!(message.in_reply_to).to_string(),
            json!(message.refs).to_string(),message.subject,json!(message.from_addr).to_string(),json!(message.sender_addr).to_string(),
            json!(message.reply_to).to_string(),json!(message.to).to_string(),json!(message.cc).to_string(),
            json!(message.bcc).to_string(),message.sent.map(dates),dates(incoming.received),incoming.raw.len() as i64,
            message.preview,incoming.attachment.unwrap_or(message.attachment),flag,keywords.contains("$seen"),
            keywords.contains("$flagged"),keywords.contains("$draft"),keywords.contains("$answered"),incoming.layout,old_id,old_key])
        .map_err(db)?!=1{return Err(StoreError);}
    tx.execute("INSERT INTO memberships(mailbox_id,uid,email_id,mod_seq) VALUES(?,?,?,?)",
        params![mail_box,new_uid,old_id,modseq]).map_err(db)?;
    for reference in message.refs.iter().chain(&message.in_reply_to).collect::<BTreeSet<_>>(){
        tx.execute("INSERT OR IGNORE INTO email_refs(message_id,email_id) VALUES(?,?)",params![reference,old_id]).map_err(db)?;
    }
    let mut changes=linked.into_iter().map(|id|("Mailbox",id,"counts")).collect::<Vec<_>>();
    changes.push(("Email",old_id.into(),"updated"));
    changes.push(("Thread",thread.clone(),"updated"));
    if !changes.iter().any(|(_,id,_)|id==mail_box){changes.push(("Mailbox",mail_box.into(),"counts"));}
    Ok((thread,state_frame(tx,ready.0,ready.1,changes,&at)?))
}

pub(super) struct Outgoing{pub header_id:String,pub body:Option<Vec<u8>>}
pub(super) fn smtp_outgoing(raw:&[u8],now:DateTime<Utc>)->Result<Outgoing,StoreError>{
    smtp_outgoing_at(raw,now,None)
}
pub(super) fn smtp_outgoing_at(raw:&[u8],now:DateTime<Utc>,fixed:Option<&str>)->Result<Outgoing,StoreError>{
    let (head,_)=split(raw).ok_or(StoreError)?;
    let headers=raw_headers(head)?;
    let from=address_view(headers.get("from").map(String::as_str).unwrap_or_default()).first()
        .and_then(|value|value.get("email")).and_then(Value::as_str)
        .map(str::to_owned);
    let original=headers.get("message-id").map(|v|msgids(v)).and_then(|v|v.into_iter().next());
    let header_id=if let Some(value)=original.as_ref(){value.clone()}else if let Some(value)=fixed{value.to_string()}else{
        let mut entropy=[0u8;16];
        SystemRandom::new().fill(&mut entropy).map_err(|_|StoreError)?;
        let domain=from.as_deref().and_then(|s|s.rsplit_once('@')).map(|(_,host)|host)
            .filter(|s|!s.is_empty()&&s.len()<=253&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'.'||b==b'-'))
            .unwrap_or("gateway.invalid").to_ascii_lowercase();
        let token=entropy.iter().map(|b|format!("{b:02x}")).collect::<String>();
        format!("{token}@{domain}")
    };
    let missing_date=!headers.contains_key("date");
    if original.is_some()&&!missing_date{return Ok(Outgoing{header_id,body:None});}
    let mut out=Vec::with_capacity(raw.len()+128);
    if original.is_none(){out.extend_from_slice(format!("Message-ID: <{header_id}>\r\n").as_bytes());}
    if missing_date{out.extend_from_slice(format!("Date: {}\r\n",now.format("%a, %d %b %Y %T %z")).as_bytes());}
    out.extend_from_slice(raw);
    Ok(Outgoing{header_id,body:Some(out)})
}
