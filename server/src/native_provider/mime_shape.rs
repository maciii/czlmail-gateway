//! Bounded IMAP FETCH and BODYSTRUCTURE decoding into the exact legacy JSON
//! field names and section paths. Unsolicited updates or MIME quoted values
//! must not be mistaken for top-level UID/BODY response fields.
use serde::Serialize;
use std::collections::BTreeMap;

const MAX_BYTES:usize=64*1024;
const MAX_NODES:usize=8192;
const MAX_DEPTH:usize=32;
type Params=BTreeMap<String,String>;
#[derive(Debug)]
pub(super) enum Value{Nil,Atom(String),List(Vec<Value>)}
impl Value{
    pub(super) fn list(&self)->Option<&[Value]>{match self{Self::List(v)=>Some(v),_=>None}}
    pub(super) fn string(&self)->&str{match self{Self::Atom(a)=>a,_=>""}}
    pub(super) fn identifier(&self)->&str{match self{Self::List(v)=>v.first().map(Value::string).unwrap_or_default(),_=>self.string()}}
    pub(super) fn num<T:std::str::FromStr>(&self)->Option<T>{self.string().parse().ok()}
}
struct Cursor<'a>{tail:&'a [u8],used:usize}
impl<'a> Cursor<'a>{
    fn ws(&mut self){while self.tail.first().is_some_and(u8::is_ascii_whitespace){self.tail=&self.tail[1..];}}
    fn value(&mut self,depth:usize)->Option<Value>{
        self.ws();
        self.used=self.used.checked_add(1)?;
        if self.used>MAX_NODES||depth>MAX_DEPTH{return None;}
        let ch=*self.tail.first()?;
        let result=match ch{
            b'('=>{
                self.tail=&self.tail[1..];
                let mut elements=Vec::new();
                loop{
                    self.ws();
                    if self.tail.first()==Some(&b')'){self.tail=&self.tail[1..];break;}
                    elements.push(self.value(depth+1)?);
                }
                Value::List(elements)
            }
            b'"'=>{
                self.tail=&self.tail[1..];
                let mut out=Vec::new();
                loop{
                    let b=*self.tail.first()?;
                    self.tail=&self.tail[1..];
                    if b==b'"'{break;}
                    if b==b'\\'{
                        let next=*self.tail.first()?;
                        if next!=b'\\'&&next!=b'"'{return None;}
                        self.tail=&self.tail[1..];
                        out.push(next);
                    }else{
                        if b==0||b==b'\r'||b==b'\n'{return None;}
                        out.push(b);
                    }
                }
                Value::Atom(String::from_utf8_lossy(&out).into_owned())
            }
            _=>{
                let n=self.tail.iter().position(|c|c.is_ascii_whitespace()||b"()".contains(c)).unwrap_or(self.tail.len());
                if n==0{return None;}
                let atom=std::str::from_utf8(&self.tail[..n]).ok()?;
                if atom.bytes().any(|b|!b.is_ascii_graphic()){return None;}
                self.tail=&self.tail[n..];
                if atom.eq_ignore_ascii_case("NIL"){Value::Nil}else{Value::Atom(atom.into())}
            }
        };
        Some(result)
    }
}
pub(super) fn fields(raw:&[u8])->Option<BTreeMap<String,Value>>{
    if raw.len()>MAX_BYTES{return None;}
    let mut c=Cursor{tail:raw,used:0};
    if c.value(0)?.string()!="*"||c.value(0)?.num::<u32>()?==0||!c.value(0)?.string().eq_ignore_ascii_case("FETCH"){
        return None;
    }
    let Value::List(items)=c.value(0)? else{return None;};
    c.ws();
    if !c.tail.is_empty(){return None;}
    let mut out=BTreeMap::new();
    let mut it=items.into_iter();
    while let Some(key)=it.next(){
        let key=key.string().to_ascii_uppercase();
        let data=it.next()?;
        if key.is_empty()||out.insert(key,data).is_some(){return None;}
    }
    Some(out)
}

#[derive(Serialize,Default)]
#[serde(rename_all="camelCase")]
struct Shape{
    path:String,
    #[serde(rename="type")] kind:String,
    subtype:String,
    #[serde(skip_serializing_if="BTreeMap::is_empty")] params:Params,
    #[serde(skip_serializing_if="String::is_empty")] id:String,
    #[serde(skip_serializing_if="String::is_empty")] description:String,
    #[serde(skip_serializing_if="String::is_empty")] encoding:String,
    size:i64,
    #[serde(skip_serializing_if="is_zero")] lines:i64,
    #[serde(skip_serializing_if="String::is_empty")] disposition:String,
    #[serde(skip_serializing_if="BTreeMap::is_empty")] disp_params:Params,
    #[serde(skip_serializing_if="Vec::is_empty")] language:Vec<String>,
    #[serde(skip_serializing_if="String::is_empty")] location:String,
    #[serde(skip_serializing_if="Vec::is_empty")] parts:Vec<Shape>,
}
fn is_zero(x:&i64)->bool{*x==0}
fn name(value:Option<&Value>)->String{value.map(Value::string).unwrap_or_default().to_owned()}
fn params(value:Option<&Value>)->Params{
    value.and_then(Value::list).unwrap_or_default().chunks_exact(2)
        .map(|p|(p[0].string().to_ascii_lowercase(),p[1].string().into())).collect()
}
fn extra(s:&mut Shape,a:&[Value],i:usize){
    if let Some(d)=a.get(i).and_then(Value::list){
        s.disposition=name(d.first()).to_ascii_lowercase();
        s.disp_params=params(d.get(1));
    }
    s.language=match a.get(i+1){
        Some(Value::List(v))=>v.iter().map(|x|x.string().to_owned()).collect(),
        Some(Value::Atom(key)) if !key.is_empty()=>vec![key.clone()],
        _=>Vec::new(),
    };
    s.location=name(a.get(i+2));
}
fn child(path:&str,n:usize)->String{
    if path.is_empty(){n.to_string()}else{format!("{path}.{n}")}
}
fn body(v:&Value,path:String,depth:usize)->Option<Shape>{
    if depth>16{return None;}
    let l=v.list()?;
    if l.is_empty(){return None;}
    let mut p=Shape{path,..Default::default()};
    if l.first()?.list().is_some(){
        p.kind="multipart".into();
        let mut n=0;
        for item in l.iter().take_while(|v|v.list().is_some()){
            n+=1;
            p.parts.push(body(item,child(&p.path,n),depth+1)?);
        }
        p.subtype=name(l.get(n)).to_ascii_lowercase();
        p.params=params(l.get(n+1));
        extra(&mut p,l,n+2);
    }else{
        p.kind=name(l.first()).to_ascii_lowercase();
        p.subtype=name(l.get(1)).to_ascii_lowercase();
        p.params=params(l.get(2));
        p.id=name(l.get(3));
        p.description=name(l.get(4));
        p.encoding=name(l.get(5)).to_ascii_lowercase();
        p.size=l.get(6)?.num::<i64>()?.max(0);
        let mut n=7;
        if p.kind=="text"{
            p.lines=l.get(n).and_then(Value::num::<i64>).unwrap_or_default().max(0);
            n+=1;
        }else if p.kind=="message"&&matches!(p.subtype.as_str(),"rfc822"|"global")&&l.len()>=10{
            let mut nested=body(&l[8],p.path.clone(),depth+1)?;
            if nested.parts.is_empty(){nested.path=child(&p.path,1);}
            p.parts.push(nested);
            p.lines=l[9].num::<i64>().unwrap_or_default().max(0);
            n=10;
        }
        extra(&mut p,l,n+1);
    }
    if p.kind.is_empty()||p.subtype.is_empty(){return None;}
    Some(p)
}
fn attachment(p:&Shape,related:bool)->bool{
    if p.kind=="multipart"{
        return p.parts.iter().any(|n|attachment(n,related||p.subtype=="related"));
    }
    if p.disposition=="attachment"{return true;}
    let named=p.disp_params.contains_key("filename")||p.params.contains_key("name");
    named&&p.kind!="text"&&!(related&&p.kind=="image"&&p.disposition=="inline")
}
pub(super) fn stored_layout(v:&Value)->Option<(String,bool)>{
    let mut parsed=body(v,String::new(),0)?;
    if parsed.parts.is_empty(){parsed.path="1".into();}
    let link=attachment(&parsed,false);
    serde_json::to_string(&parsed).ok().map(|serialized|(serialized,link))
}
