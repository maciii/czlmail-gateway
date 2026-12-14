//! Opt-in Rust HTTP listener for an owned Gateway graph. No default is
//! changed, no address is bound before construction with the rollout permit.
use crate::gateway_host::{CLIENT_IDLE_TIMEOUT,OwnedReply,READ_HEADER_TIMEOUT,SHUTDOWN_TIMEOUT};
use http::{Method,Request,Response,StatusCode,Uri,Version};
use std::{
    collections::BTreeMap,
    io::{self,BufReader,Write},
    net::{IpAddr,Ipv4Addr,Ipv6Addr,Shutdown as NetShutdown,SocketAddr,TcpListener,TcpStream},
    sync::{Arc,atomic::{AtomicBool,AtomicUsize,Ordering},mpsc::{self,Receiver,SyncSender}},
    thread::{self,JoinHandle},
    time::{Duration,Instant},
};
use super::http1_wire::{self,ReadError};

const POOL:usize=64;
const IN_FLIGHT:usize=32;
const MAX_REQUESTS_PER_CONNECTION:usize=2000;
const MAX_CACHED_REQUEST_BYTES:usize=128*1024*1024;
const TICK:Duration=Duration::from_millis(25);
const STREAM_POLL:Duration=Duration::from_millis(75);
const PEER_WRITE_PROGRESS:Duration=Duration::from_secs(120);

#[derive(Clone,Default)]
pub struct Shutdown(Arc<AtomicBool>);
impl Shutdown{
    pub fn begin(&self){self.0.store(true,Ordering::Release);}
    pub fn draining(&self)->bool{self.0.load(Ordering::Acquire)}
}
/// The rollout gate is separate from the old GATEWAY_LISTEN config. While
/// providers are incomplete, a caller may only open the candidate on loopback
/// from an owned, inactive data copy. The production launcher has no permit.
pub struct RolloutPermit{bind:SocketAddr}
#[derive(Debug,thiserror::Error)]
pub enum ServeError{
    #[error("the explicit Rust rollout gate is not enabled")]
    GateOff,
    #[error("invalid candidate listen address; loopback only")]
    Listen,
    #[error("the Rust transport could not bind or accept")]
    Io(#[from] io::Error),
    #[error("the application or a client did not drain within the deadline")]
    DrainTimeout,
}
impl RolloutPermit{
    pub(crate) fn closed_copy(explicit_rollout:bool,configured:&str)->Result<Self,ServeError>{
        if !explicit_rollout{return Err(ServeError::GateOff);}
        let text=configured.trim();
        let text=if text.is_empty(){":8080"}else{text};
        let bind=if let Some(port)=text.strip_prefix(':'){
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST),port.parse().map_err(|_|ServeError::Listen)?)
        }else if let Some(port)=text.strip_prefix("localhost:"){
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST),port.parse().map_err(|_|ServeError::Listen)?)
        }else{text.parse().map_err(|_|ServeError::Listen)?};
        let ip=bind.ip().to_canonical();
        if !matches!(ip,IpAddr::V4(v) if v.is_loopback())&&ip!=IpAddr::V6(Ipv6Addr::LOCALHOST){
            return Err(ServeError::Listen);
        }
        Ok(Self{bind})
    }
}
/// Actual application dispatcher lives exclusively on the serving thread.
/// This prevents socket workers from opening their own SQLite/runtime copies.
pub trait Kernel{
    fn handle(&mut self,request:Request<Vec<u8>>,socket_peer:SocketAddr)->OwnedReply;
    fn work_cycle(&mut self){}
    fn drain_owned(&mut self)->bool;
}

#[derive(Clone)]
pub(super) struct BodyBudget(Arc<AtomicUsize>);
pub(super) struct BodyReservation{budget:BodyBudget,bytes:usize}
impl BodyBudget{
    fn new()->Self{Self(Arc::new(AtomicUsize::new(0)))}
    pub(super) fn reserve(&self,bytes:usize)->Option<BodyReservation>{
        self.0.fetch_update(Ordering::AcqRel,Ordering::Acquire,|old|
            old.checked_add(bytes).filter(|n|*n<=MAX_CACHED_REQUEST_BYTES)).ok()?;
        Some(BodyReservation{budget:self.clone(),bytes})
    }
}
impl Drop for BodyReservation{
    fn drop(&mut self){self.budget.0.fetch_sub(self.bytes,Ordering::AcqRel);}
}
struct Work{
    request:Request<Vec<u8>>,
    peer:SocketAddr,
    answer:SyncSender<OwnedReply>,
    reservation:BodyReservation,
}
struct Client{
    socket:TcpStream,
    task:JoinHandle<()>,
    active:Arc<AtomicBool>,
}
pub struct GatewayListener{socket:TcpListener}
impl GatewayListener{
    pub fn bind(permit:RolloutPermit)->Result<Self,ServeError>{
        let socket=TcpListener::bind(permit.bind)?;
        socket.set_nonblocking(true)?;
        Ok(Self{socket})
    }
    pub fn local_addr(&self)->io::Result<SocketAddr>{self.socket.local_addr()}
    pub fn serve(self,kernel:&mut impl Kernel,shutdown:Shutdown)->Result<(),ServeError>{
        let Self{socket}=self;
        let mut clients:BTreeMap<usize,Client>=BTreeMap::new();
        let mut next=0usize;
        let memory=BodyBudget::new();
        let (send,queue)=mpsc::sync_channel::<Work>(IN_FLIGHT);
        let mut failure=None;
        'running:while !shutdown.draining(){
            reap(&mut clients);
            if let Ok((stream,peer))=socket.accept().map_err(|e|{
                if e.kind()!=io::ErrorKind::WouldBlock&&e.kind()!=io::ErrorKind::Interrupted{
                    failure=Some(e);
                }
            }){
                if clients.len()>=POOL{
                    let _=stream.shutdown(NetShutdown::Both);
                }else{
                    next=next.wrapping_add(1);
                    if clients.contains_key(&next){failure=Some(io::Error::other("client sequence exhausted"));break;}
                    let listener_ref=match stream.try_clone(){
                        Ok(copy)=>copy,Err(e)=>{failure=Some(e);break 'running;}
                    };
                    let permit=send.clone();
                    let closed=shutdown.clone();
                    let budget=memory.clone();
                    let active=Arc::new(AtomicBool::new(false));
                    let in_thread=active.clone();
                    let task=match thread::Builder::new().name("gateway-http".into())
                        .spawn(move||{let _=client(stream,peer,permit,closed,budget,in_thread);}){
                        Ok(task)=>task,Err(e)=>{failure=Some(e);break 'running;}
                    };
                    clients.insert(next,Client{socket:listener_ref,task,active});
                }
            }
            if failure.is_some(){break;}
            for _ in 0..IN_FLIGHT{
                if shutdown.draining(){break 'running;}
                let Ok(work)=queue.try_recv()else{break;};
                let Work{request,peer,answer,reservation}=work;
                let reply=kernel.handle(request,peer);
                drop(reservation);
                let _=answer.try_send(reply);
            }
            kernel.work_cycle();
            match queue.recv_timeout(TICK){
                Ok(work)=>{
                    let Work{request,peer,answer,reservation}=work;
                    let reply=if shutdown.draining(){OwnedReply::Response(problem(StatusCode::SERVICE_UNAVAILABLE))}
                        else{kernel.handle(request,peer)};
                    drop(reservation);
                    let _=answer.try_send(reply);
                }
                Err(mpsc::RecvTimeoutError::Timeout)=>(),
                Err(mpsc::RecvTimeoutError::Disconnected)=>break,
            }
        }
        // Accept stops first. No other thread uses the application itself.
        // Stop long-lived SSE and reject queued requests before closing the DB.
        shutdown.begin();
        drop(socket);
        drop(send);
        let until=Instant::now()+SHUTDOWN_TIMEOUT;
        let mut completed=false;
        loop{
            close_buffer(&queue);
            for c in clients.values(){
                if !c.active.load(Ordering::Acquire){let _=c.socket.shutdown(NetShutdown::Both);}
            }
            let owned=kernel.drain_owned();
            reap(&mut clients);
            if owned&&clients.is_empty(){completed=true;break;}
            if Instant::now()>=until{break;}
            thread::sleep(TICK);
        }
        for client in clients.values(){let _=client.socket.shutdown(NetShutdown::Both);}
        for (_,client) in clients{let _=client.task.join();}
        if let Some(failure)=failure{return Err(failure.into());}
        if !completed{return Err(ServeError::DrainTimeout);}
        Ok(())
    }
}
fn reap(clients:&mut BTreeMap<usize,Client>){
    let done=clients.iter().filter(|(_,c)|c.task.is_finished()).map(|(id,_)|*id).collect::<Vec<_>>();
    for id in done{if let Some(c)=clients.remove(&id){let _=c.task.join();}}
}
fn close_buffer(queue:&Receiver<Work>){
    while let Ok(job)=queue.try_recv(){let _=job.answer.try_send(OwnedReply::Response(problem(StatusCode::SERVICE_UNAVAILABLE)));}
}
fn problem(status:StatusCode)->Response<Vec<u8>>{
    let mut response=Response::new(Vec::new());
    *response.status_mut()=status;
    response
}
fn limit(m:&Method,u:&Uri)->usize{
    if *m==Method::POST&&u.path().starts_with("/jmap/upload/"){crate::uploads::MAX_UPLOAD}
    else if *m==Method::POST&&u.path()=="/jmap/api"{10_000_000}
    else{64*1024}
}
fn client(stream:TcpStream,peer:SocketAddr,mailbox:SyncSender<Work>,stop:Shutdown,budget:BodyBudget,active:Arc<AtomicBool>)->io::Result<()>{
    stream.set_nonblocking(false)?;
    stream.set_write_timeout(Some(PEER_WRITE_PROGRESS))?;
    let mut reader=BufReader::with_capacity(16*1024,&stream);
    let mut writer=&stream;
    for request_index in 0..MAX_REQUESTS_PER_CONNECTION{
        active.store(false,Ordering::Release);
        if stop.draining(){break;}
        let http1_wire::Frame{req,keep_alive,reservation}=
            match http1_wire::request(&mut reader,&stream,request_index==0,READ_HEADER_TIMEOUT,CLIENT_IDLE_TIMEOUT,limit,&budget,&active){
                Ok(Some(frame))=>frame,
                Ok(None)|Err(ReadError::Idle)=>break,
                Err(ReadError::Io(e))=>return Err(e),
                Err(ReadError::Reject(status))=>{
                    http1_wire::response(&mut writer,problem(status),Version::HTTP_11,false,false,false)?;
                    break;
                }
            };
        let m=req.method().clone();
        let version=req.version();
        let (answer,read)=mpsc::sync_channel(1);
        if mailbox.try_send(Work{request:req,peer,answer,reservation}).is_err(){
            http1_wire::response(&mut writer,problem(StatusCode::SERVICE_UNAVAILABLE),version,m==Method::HEAD,false,false)?;
            break;
        }
        let answer=loop{
            match read.recv_timeout(TICK){
                Ok(reply)=>break Some(reply),
                Err(mpsc::RecvTimeoutError::Timeout) if !stop.draining()=>continue,
                _=>break None,
            }
        };
        let Some(answer)=answer else{break;};
        let keep=keep_alive&&!stop.draining()&&request_index+1<MAX_REQUESTS_PER_CONNECTION;
        match answer{
            OwnedReply::Response(response)=>{
                http1_wire::response(&mut writer,response,version,m==Method::HEAD,keep,false)?;
                if !keep{break;}
            }
            OwnedReply::Events{head,stream:events}=>{
                http1_wire::response(&mut writer,head,version,false,false,true)?;
                // Match the transport's long-lived response; timers below do
                // not impose a total WriteTimeout on the SSE session.
                let heartbeat=events.heartbeat_interval().unwrap_or_default();
                let mut write_at=Instant::now();
                while !stop.draining(){
                    if let Ok(Some(frame))=events.state_frame(){
                        http1_wire::chunk(&mut writer,frame.as_bytes(),version)?;
                        write_at=Instant::now();
                    }
                    if events.finished(){break;}
                    if heartbeat>0&&write_at.elapsed()>=Duration::from_secs(heartbeat.into()){
                        if let Ok(Some(frame))=events.heartbeat_frame(){
                            http1_wire::chunk(&mut writer,frame.as_bytes(),version)?;
                        }
                        write_at=Instant::now();
                    }
                    thread::sleep(STREAM_POLL);
                }
                if version==Version::HTTP_11{http1_wire::chunk(&mut writer,&[],version)?;}
                break;
            }
        }
    }
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod source_cases{
    use super::*;
    #[test]
    fn default_state_rejects_listener_and_preview_is_loopback_only(){
        assert!(matches!(RolloutPermit::closed_copy(false,":8080"),Err(ServeError::GateOff)));
        assert!(matches!(RolloutPermit::closed_copy(true,"0.0.0.0:8080"),Err(ServeError::Listen)));
        let permit=RolloutPermit::closed_copy(true,":8080").unwrap();
        assert_eq!(permit.bind.ip(),IpAddr::V4(Ipv4Addr::LOCALHOST));
        // The source test never creates or binds a socket.
    }
}
