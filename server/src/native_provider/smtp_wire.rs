//! Native TLS SMTP command sequence. Account trust and the user's submission
//! plan are validated outside this transport. No automatic retry after DATA.
use base64::{Engine,engine::general_purpose::STANDARD};
use super::{provider_policy::{Endpoint,ProviderError as Error},tls_provider::Pipe};
use std::io::{BufRead,BufReader,Read,Write};
use zeroize::Zeroizing;

const MAX_LINE:usize=16*1024;
const MAX_LINES:usize=128;
const MAX_BODY:usize=50_000_000;

struct Reply{code:u16,lines:Vec<String>}
struct Smtp<T:Read+Write>{pipe:BufReader<T>}
impl<T:Read+Write> Smtp<T>{
    fn new(io:T)->Self{Self{pipe:BufReader::new(io)}}
    fn line(&mut self)->Result<Vec<u8>,Error>{
        let mut out=Vec::new();
        loop{
            let input=self.pipe.fill_buf().map_err(|_|Error::Transport)?;
            if input.is_empty(){return Err(Error::Transport);}
            let n=input.iter().position(|b|*b==b'\n').map(|i|i+1).unwrap_or(input.len());
            if n+out.len()>MAX_LINE{return Err(Error::Protocol);}
            out.extend_from_slice(&input[..n]);
            self.pipe.consume(n);
            if out.ends_with(b"\n"){
                if !out.ends_with(b"\r\n"){return Err(Error::Protocol);}
                out.truncate(out.len()-2);
                return Ok(out);
            }
        }
    }
    fn reply(&mut self)->Result<Reply,Error>{
        let mut expected=None;
        let mut data=Vec::new();
        for _ in 0..MAX_LINES{
            let line=self.line()?;
            if line.len()<4||!line[..3].iter().all(u8::is_ascii_digit){return Err(Error::Protocol);}
            let code=u16::from(line[0]-b'0')*100+u16::from(line[1]-b'0')*10+u16::from(line[2]-b'0');
            if expected.is_some_and(|n|n!=code)||!(100..600).contains(&code){return Err(Error::Protocol);}
            expected=Some(code);
            let label=std::str::from_utf8(&line[4..]).map_err(|_|Error::Protocol)?;
            if label.chars().any(|ch|ch.is_control()&&ch!='\t'){return Err(Error::Protocol);}
            data.push(label.to_owned());
            match line[3]{b'-'=>(),b' '=>return Ok(Reply{code,lines:data}),_=>return Err(Error::Protocol)}
        }
        Err(Error::Protocol)
    }
    fn request(&mut self,command:&[u8])->Result<Reply,Error>{
        if command.is_empty()||command.len()>MAX_LINE-2||command.iter().any(|b|matches!(b,0|b'\r'|b'\n')){
            return Err(Error::Protocol);
        }
        let io=self.pipe.get_mut();
        io.write_all(command).and_then(|_|io.write_all(b"\r\n")).and_then(|_|io.flush())
            .map_err(|_|Error::Transport)?;
        self.reply()
    }
}
fn expect(r:Reply,possible:&[u16])->Result<Reply,Error>{
    if possible.contains(&r.code){Ok(r)}else{Err(Error::Rejected)}
}
fn advert(r:&Reply,feature:&str)->bool{
    r.lines.iter().any(|s|s.split_ascii_whitespace().next().is_some_and(|a|a.eq_ignore_ascii_case(feature)))
}
fn allows_auth(r:&Reply,mechanism:&str)->bool{
    r.lines.iter().any(|s|{
        let mut words=s.split_ascii_whitespace();
        words.next().is_some_and(|a|a.eq_ignore_ascii_case("AUTH"))&&words.any(|a|a.eq_ignore_ascii_case(mechanism))
    })
}
fn addr(s:&str)->bool{
    s.len()<=254&&s.split_once('@').is_some_and(|(local,domain)|
        !local.is_empty()&&!domain.is_empty()&&local.bytes().all(|b|
        b.is_ascii_alphanumeric()||b".!#$%&'*+-/=?^_{|}~".contains(&b))
        &&domain.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'.'||b==b'-'))
}
fn body_without_bcc(raw:&[u8])->Result<Vec<u8>,Error>{
    let header_end=raw.windows(4).position(|w|w==b"\r\n\r\n").map(|n|(n,4))
        .or_else(||raw.windows(2).position(|w|w==b"\n\n").map(|n|(n,2)))
        .ok_or(Error::Protocol)?;
    if header_end.0>128*1024{return Err(Error::Protocol);}
    let mut out=Vec::new();
    let mut omit=false;
    for line in raw[..header_end.0].split(|b|*b==b'\n'){
        let text=line.strip_suffix(b"\r").unwrap_or(line);
        if text.contains(&b'\r')||text.contains(&0){return Err(Error::Protocol);}
        if !text.starts_with(b" ")&&!text.starts_with(b"\t"){
            let delimiter=text.iter().position(|b|*b==b':').ok_or(Error::Protocol)?;
            let key=&text[..delimiter];
            if key.is_empty()||!key.iter().all(|b|b.is_ascii_alphanumeric()||*b==b'-'){
                return Err(Error::Protocol);
            }
            omit=key.eq_ignore_ascii_case(b"bcc")||key.eq_ignore_ascii_case(b"resent-bcc");
        }
        if !omit{out.extend_from_slice(text);out.extend_from_slice(b"\r\n");}
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&raw[header_end.0+header_end.1..]);
    Ok(out)
}
fn data<T:Read+Write>(smtp:&mut Smtp<T>,bytes:&[u8])->Result<(),Error>{
    let writer=smtp.pipe.get_mut();
    let mut remaining=bytes;
    while !remaining.is_empty(){
        let take=remaining.iter().position(|b|*b==b'\n').map(|i|i+1).unwrap_or(remaining.len());
        let line=remaining[..take].strip_suffix(b"\n").unwrap_or(&remaining[..take]);
        let line=line.strip_suffix(b"\r").unwrap_or(line);
        if line.starts_with(b"."){writer.write_all(b".").map_err(|_|Error::Uncertain)?;}
        writer.write_all(line).and_then(|_|writer.write_all(b"\r\n")).map_err(|_|Error::Uncertain)?;
        remaining=&remaining[take..];
    }
    writer.write_all(b".\r\n").and_then(|_|writer.flush()).map_err(|_|Error::Uncertain)
}
pub(crate) fn deliver(endpoint:&Endpoint,from:&str,recipients:&[String],body:&[u8],bearer:Option<&str>)->Result<(),Error>{
    if !addr(from)||recipients.is_empty()||recipients.len()>500||recipients.iter().any(|a|!addr(a))||
        body.len()>MAX_BODY||body.contains(&0){return Err(Error::Protocol);}
    let bytes=body_without_bcc(body)?;
    let header_end=bytes.windows(4).position(|w|w==b"\r\n\r\n").ok_or(Error::Protocol)?;
    if !bytes[..header_end].is_ascii(){return Err(Error::Unsupported);}
    // A bare CR could be parsed as an SMTP line separator by a broken relay;
    // reject it before opening a socket, including if followed by a period.
    if bytes.iter().enumerate().any(|(i,b)|*b==b'\r'&&bytes.get(i+1)!=Some(&b'\n')){
        return Err(Error::Protocol);
    }
    let mut smtp=Smtp::new(Pipe::connect(endpoint)?);
    expect(smtp.reply()?,&[220])?;
    let mut ehlo=expect(smtp.request(b"EHLO localhost")?,&[250])?;
    if !smtp.pipe.get_ref().secure(){
        if !advert(&ehlo,"STARTTLS"){return Err(Error::Unsupported);}
        expect(smtp.request(b"STARTTLS")?,&[220])?;
        if !smtp.pipe.buffer().is_empty(){return Err(Error::Protocol);}
        smtp=Smtp::new(smtp.pipe.into_inner().upgrade(endpoint)?);
        ehlo=expect(smtp.request(b"EHLO localhost")?,&[250])?;
    }
    if !smtp.pipe.get_ref().secure(){return Err(Error::Unsupported);}
    let (mut command,secret)=if let Some(token)=bearer{
        if !allows_auth(&ehlo,"XOAUTH2"){return Err(Error::Unsupported);}
        (Zeroizing::new(b"AUTH XOAUTH2 ".to_vec()),super::oauth_access::xoauth(&endpoint.username,token)?)
    }else{
        if !allows_auth(&ehlo,"PLAIN"){return Err(Error::Unsupported);}
        let mut auth=Zeroizing::new(Vec::new());
        auth.push(0);
        auth.extend_from_slice(endpoint.username.as_bytes());
        auth.push(0);
        auth.extend_from_slice(&endpoint.password);
        (Zeroizing::new(b"AUTH PLAIN ".to_vec()),auth)
    };
    let encoded=Zeroizing::new(STANDARD.encode(&secret[..]));
    command.extend_from_slice(encoded.as_bytes());
    let auth=smtp.request(&command)?;
    if auth.code==334&&bearer.is_some(){
        // Complete the failure challenge with an empty line, without
        // echoing its body or reusing the connection for a new message.
        smtp.pipe.get_mut().write_all(b"\r\n").map_err(|_|Error::Transport)?;
        smtp.pipe.get_mut().flush().map_err(|_|Error::Transport)?;
        let _=smtp.reply();
        return Err(Error::Authentication);
    }
    if auth.code!=235{return Err(Error::Authentication);}

    let needs8=bytes.iter().any(|b|!b.is_ascii());
    if needs8&&!advert(&ehlo,"8BITMIME"){return Err(Error::Unsupported);}
    let ext=if needs8{" BODY=8BITMIME"}else{""};
    expect(smtp.request(format!("MAIL FROM:<{from}>{ext}").as_bytes())?,&[250])?;
    for address in recipients{
        // Do not begin DATA on a partial recipient list. The caller gets a
        // rejection rather than assuming all recipients were accepted.
        expect(smtp.request(format!("RCPT TO:<{address}>").as_bytes())?,&[250,251,252])?;
    }
    expect(smtp.request(b"DATA")?,&[354])?;
    data(&mut smtp,&bytes)?;
    let response=smtp.reply().map_err(|_|Error::Uncertain)?;
    expect(response,&[250])?;
    Ok(())
}
#[cfg(test)]
mod source_cases{
    use super::*;
    #[test]
    fn no_hidden_copy_header_is_transmitted_and_body_is_not_modified(){
        let raw=b"From: sender@example.invalid\r\nBcc: one@example.invalid,\r\n two@example.invalid\r\nSubject: fixture\r\n\r\n.\r\n";
        let sanitized=body_without_bcc(raw).unwrap();
        assert_eq!(sanitized,b"From: sender@example.invalid\r\nSubject: fixture\r\n\r\n.\r\n");
    }
}
