//! Derive the limiter's client from a trusted transport peer. The listener is
//! external; this module never binds or initiates a network connection.
use http::{HeaderMap,Request,header::HeaderName};
use std::net::{IpAddr,SocketAddr};
use crate::protocol::TrustedPeer;

const MAX_NETS:usize=64;
const MAX_HOPS:usize=32;
const MAX_HEADER:usize=2048;

#[derive(Clone,Copy)]
enum Prefix{V4(u32,u8),V6(u128,u8)}
fn v4_mask(n:u8)->u32{if n==0{0}else{u32::MAX<<(32-n)}}
fn v6_mask(n:u8)->u128{if n==0{0}else{u128::MAX<<(128-n)}}
impl Prefix{
    fn parse(s:&str)->Result<Self,PeerConfigError>{
        let (address,plen)=s.split_once('/').map_or((s,None),|(ip,len)|(ip,Some(len)));
        let ip:IpAddr=address.parse().map_err(|_|PeerConfigError)?;
        let length=|default:u8|->Result<u8,PeerConfigError>{
            plen.map_or(Ok(default),|v|{
                if v.is_empty()||!v.bytes().all(|b|b.is_ascii_digit()){return Err(PeerConfigError);}
                v.parse::<u8>().ok().filter(|n|*n<=default).ok_or(PeerConfigError)
            })
        };
        match ip {
            IpAddr::V4(ip)=>{
                let n=length(32)?;
                Ok(Self::V4(u32::from(ip)&v4_mask(n),n))
            }
            IpAddr::V6(ip)=>{
                let n=length(128)?;
                if let Some(mapped)=ip.to_ipv4_mapped(){
                    // Normalize mapped clients and CIDRs to exactly one
                    // bucket family. Broader mapped networks are ambiguous.
                    if n<96{return Err(PeerConfigError);}
                    let n=n-96;
                    Ok(Self::V4(u32::from(mapped)&v4_mask(n),n))
                }else{Ok(Self::V6(u128::from(ip)&v6_mask(n),n))}
            }
        }
    }
    fn contains(self,ip:IpAddr)->bool{
        match (self,ip.to_canonical()){
            (Self::V4(net,len),IpAddr::V4(ip))=>(u32::from(ip)&v4_mask(len))==net,
            (Self::V6(net,len),IpAddr::V6(ip))=>(u128::from(ip)&v6_mask(len))==net,
            _=>false,
        }
    }
}

#[derive(Default)]
pub struct TrustedPeerPolicy{forwarded:Option<HeaderName>,trusted:Vec<Prefix>}
#[derive(Debug,thiserror::Error,PartialEq,Eq)]
#[error("invalid detached forwarding policy")]
pub struct PeerConfigError;
impl TrustedPeerPolicy{
    /// Parse the old Header@CIDR,CIDR format. A malformed or ambiguous
    /// forwarding chain never supplies a different client to admission.
    pub fn parse(raw:&str)->Result<Self,PeerConfigError>{
        let raw=raw.trim();
        if raw.is_empty(){return Ok(Self::default());}
        let (h,networks)=raw.split_once('@').ok_or(PeerConfigError)?;
        let forwarded=HeaderName::from_bytes(h.trim().as_bytes()).map_err(|_|PeerConfigError)?;
        if matches!(forwarded.as_str(),"authorization"|"cookie"|"host"|"forwarded"|"x-csrf-token"){
            return Err(PeerConfigError);
        }
        let trusted:Vec<_>=networks.split(',').map(str::trim).filter(|s|!s.is_empty())
            .take(MAX_NETS+1).map(Prefix::parse).collect::<Result<_,_>>()?;
        if trusted.is_empty()||trusted.len()>MAX_NETS{return Err(PeerConfigError);}
        Ok(Self{forwarded:Some(forwarded),trusted})
    }
    fn trusts(&self,ip:IpAddr)->bool{self.trusted.iter().any(|p|p.contains(ip))}
    pub fn client(&self,peer:SocketAddr,headers:&HeaderMap)->IpAddr{
        let direct=peer.ip().to_canonical();
        let Some(h)=self.forwarded.as_ref().filter(|_|self.trusts(direct))else{return direct;};
        let all=headers.get_all(h);
        let mut values=all.iter();
        let Some(value)=values.next().filter(|v|v.as_bytes().len()<=MAX_HEADER)
            .and_then(|v|v.to_str().ok())else{return direct;};
        if values.next().is_some(){return direct;}
        let parsed=value.split(',').take(MAX_HOPS+1).map(|s|{
            s.trim().parse::<IpAddr>().ok().map(|s|s.to_canonical()).filter(|ip|
                !ip.is_unspecified()&&!ip.is_multicast())
        }).collect::<Option<Vec<_>>>();
        let Some(hops)=parsed.filter(|hops|!hops.is_empty()&&hops.len()<=MAX_HOPS)else{return direct;};
        if h.as_str()!="x-forwarded-for"{
            return if hops.len()==1{hops[0]}else{direct};
        }
        // Proxies append to the right. Untrusted clients cannot change this
        // choice by supplying an arbitrary value earlier in the chain.
        hops.into_iter().rev().find(|ip|!self.trusts(*ip)).unwrap_or(direct)
    }
    pub fn stamp(&self,req:&mut Request<Vec<u8>>,peer:SocketAddr){
        let ip=self.client(peer,req.headers());
        req.extensions_mut().insert(TrustedPeer::from_transport(ip));
    }
}

#[cfg(test)]
mod synthetic{
    use super::*;
    #[test]
    fn only_an_approved_socket_can_supply_forwarded_metadata(){
        let policy=TrustedPeerPolicy::parse("X-Forwarded-For@192.0.2.0/24,2001:db8:42::/48").unwrap();
        let mut headers=HeaderMap::new();
        headers.insert("x-forwarded-for","203.0.113.123, 198.51.100.8, 192.0.2.18".parse().unwrap());
        let trusted:SocketAddr="192.0.2.1:4040".parse().unwrap();
        let random:SocketAddr="203.0.113.99:4040".parse().unwrap();
        assert_eq!(policy.client(trusted,&headers),"198.51.100.8".parse::<IpAddr>().unwrap());
        assert_eq!(policy.client(random,&headers),random.ip());
        headers.append("x-forwarded-for","203.0.113.100".parse().unwrap());
        assert_eq!(policy.client(trusted,&headers),trusted.ip());
    }
}
