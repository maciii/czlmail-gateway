//! Bounded RFC 822 part lookup for a detached full raw message cache entry.
const MAX_DEPTH:usize=12;
const MAX_HEADERS:usize=64*1024;
const MAX_PARTS:usize=512;
const MAX_LINE:usize=8192;

pub(super) struct Section<'a>{
    pub bytes:&'a [u8],
    pub encoding:String,
}
fn split_header(raw:&[u8])->Option<(&[u8],&[u8])>{
    let capped=&raw[..raw.len().min(MAX_HEADERS)];
    if let Some(i)=capped.windows(4).position(|s|s==b"\r\n\r\n"){return Some((&raw[..i],&raw[i+4..]));}
    let i=capped.windows(2).position(|s|s==b"\n\n")?;
    Some((&raw[..i],&raw[i+2..]))
}
fn headers(raw:&[u8])->Option<(String,String)>{
    let mut want=None;
    let mut media:Option<String>=None;
    let mut transfer:Option<String>=None;
    for line in raw.split(|b|*b==b'\n'){
        if line.len()>MAX_LINE{return None;}
        let line=line.strip_suffix(b"\r").unwrap_or(line);
        if line.starts_with(b" ")||line.starts_with(b"\t"){
            let acc=match want{
                Some(true)=>media.as_mut(),
                Some(false)=>transfer.as_mut(),
                None=>None,
            };
            if let Some(acc)=acc{
                acc.push(' ');
                acc.push_str(std::str::from_utf8(line).ok()?.trim());
            }
            continue;
        }
        want=None;
        let Some(i)=line.iter().position(|b|*b==b':')else{continue;};
        let key=&line[..i];
        let selected=if key.eq_ignore_ascii_case(b"content-type"){
            want=Some(true);Some(&mut media)
        }else if key.eq_ignore_ascii_case(b"content-transfer-encoding"){
            want=Some(false);Some(&mut transfer)
        }else{None};
        if let Some(selected)=selected{
            if selected.is_some(){return None;}
            let value=std::str::from_utf8(&line[i+1..]).ok()?.trim();
            if value.chars().any(|c|c.is_control()&&c!='\t'){return None;}
            *selected=Some(value.into());
        }
    }
    Some((media.unwrap_or_else(||"text/plain".into()),transfer.unwrap_or_default().to_ascii_lowercase()))
}
fn boundary(media:&str)->Option<String>{
    let mut a=media.splitn(2,';');
    let kind=a.next()?;
    if !kind.trim().to_ascii_lowercase().starts_with("multipart/"){return None;}
    let b=a.next()?.as_bytes();
    let mut token=Vec::new();
    let mut parts=Vec::new();
    let (mut in_quote,mut escape)=(false,false);
    for c in b.iter().copied(){
        if escape{token.push(c);escape=false;continue;}
        match c{
            b'\\' if in_quote=>escape=true,
            b'"'=>in_quote=!in_quote,
            b';' if !in_quote=>parts.push(std::mem::take(&mut token)),
            c=>token.push(c),
        }
    }
    if in_quote||escape{return None;}
    parts.push(token);
    let mut delimit=None;
    for piece in parts{
        let s=std::str::from_utf8(&piece).ok()?;
        let Some((k,v))=s.split_once('=') else{continue;};
        if !k.trim().eq_ignore_ascii_case("boundary"){continue;}
        let v=v.trim();
        if v.is_empty()||v.len()>70||v.bytes().any(|b|b<32||b>=127)||delimit.is_some(){return None;}
        delimit=Some(v.to_owned());
    }
    delimit
}
fn right_trim(mut s:&[u8])->&[u8]{
    while s.last().is_some_and(|b|matches!(b,b'\n'|b'\r'|b' '|b'\t')){s=&s[..s.len()-1];}
    s
}
fn drop_boundary_eol(s:&[u8])->&[u8]{
    s.strip_suffix(b"\r\n").or_else(||s.strip_suffix(b"\n")).unwrap_or(s)
}
fn part<'a>(mut raw:&'a [u8],fence:&str,want:usize,budget:&mut usize)->Option<&'a [u8]>{
    let start=format!("--{fence}");
    let end=format!("--{fence}--");
    let mut n=0usize;
    let mut start_of_part=0usize;
    let body=raw;
    let mut offset=0usize;
    loop{
        if raw.is_empty(){break;}
        let size=raw.iter().position(|b|*b==b'\n').map(|i|i+1).unwrap_or(raw.len());
        let line=right_trim(&raw[..size]);
        if line==start.as_bytes()||line==end.as_bytes(){
            if n==want{return Some(drop_boundary_eol(&body[start_of_part..offset]));}
            if line==end.as_bytes(){return None;}
            *budget=budget.checked_sub(1)?;
            n+=1;
            start_of_part=offset+size;
        }
        offset+=size;
        raw=&raw[size..];
    }
    (n==want).then(||drop_boundary_eol(&body[start_of_part..]))
}
/// The numeric path is selected using MIME's multipart hierarchy, never by
/// searching for strings resembling boundaries inside arbitrary bytes.
pub(super) fn section<'a>(mut raw:&'a [u8],path:&str)->Option<Section<'a>>{
    let indexes=path.split('.').map(|s|s.parse::<usize>().ok().filter(|n|*n>0&&*n<=MAX_PARTS))
        .collect::<Option<Vec<_>>>()?;
    if indexes.is_empty()||indexes.len()>MAX_DEPTH{return None;}
    let mut budget=MAX_PARTS;
    let mut depth=0;
    loop{
        let (head,bytes)=split_header(raw)?;
        let (media,encoding)=headers(head)?;
        if let Some(fence)=boundary(&media){
            let n=*indexes.get(depth)?;
            raw=part(bytes,&fence,n,&mut budget)?;
            depth+=1;
            continue;
        }
        if media.split(';').next().unwrap_or_default().trim().to_ascii_lowercase().starts_with("multipart/"){
            return None;
        }
        return ((depth>0&&depth==indexes.len())||(depth==0&&indexes.as_slice()==[1]))
            .then_some(Section{bytes,encoding});
    }
}

#[cfg(test)]
mod cases{
    use super::*;
    #[test]
    fn quoted_boundary_nested_selection_stays_in_own_part(){
        let sample=b"Content-Type: multipart/mixed; boundary=\"outer;one\"\r\n\r\npreamble\r\n--outer;one\r\nContent-Type: text/plain\r\n\r\na\r\n--outer;one\r\nContent-Type: multipart/related;\r\n boundary=inside\r\n\r\n--inside\r\nContent-Transfer-Encoding: base64\r\n\r\nYg==\r\n--inside--\r\n--outer;one--\r\n";
        let found=section(sample,"2.1").unwrap();
        assert_eq!(found.bytes,b"Yg==");
        assert_eq!(found.encoding,"base64");
        assert_eq!(section(sample,"1").unwrap().bytes,b"a");
        assert!(section(sample,"3").is_none());
    }
}
