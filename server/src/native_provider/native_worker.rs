//! One explicitly selected Go IMAP account, one native index/provider owner.
//! Construction stays dormant. Bring-up is called only after loopback bind.
//! Sync runs off the request loop and releases its owner before waiting.
use super::{InitialResult,NativePorts,ProviderError as Error};
use crate::{gateway_host::FixtureWorker,protocol::{RunnerLease,Status}};
use chrono::{DateTime,SecondsFormat,Utc};
use std::{
    sync::{Arc,Condvar,Mutex,atomic::{AtomicBool,Ordering}},thread::{self,JoinHandle},time::{Duration,SystemTime},
};

fn utc()->DateTime<Utc>{SystemTime::now().into()}
pub(crate) fn initial_status(when:DateTime<Utc>)->Status{
    value("syncing",0,None,when)
}
fn value(state:&str,code:i64,progress:Option<(i64,i64)>,when:DateTime<Utc>)->Status{
    Status{state:state.into(),since_utc:when.to_rfc3339_opts(SecondsFormat::Nanos,true),code,progress}
}
struct Signal{stop:bool,status:Status,sequence:u64}
struct Control{signal:Mutex<Signal>,wake:Condvar,stop_io:Arc<AtomicBool>}
impl Control{
    fn stopped(&self)->bool{self.signal.lock().map_or(true,|s|s.stop)}
    fn stop(&self){
        self.stop_io.store(true,Ordering::Release);
        if let Ok(mut s)=self.signal.lock(){s.stop=true;}
        self.wake.notify_all();
    }
    fn report(&self,state:&str,code:i64,progress:Option<(i64,i64)>){
        if let Ok(mut s)=self.signal.lock(){
            if s.stop{return;}
            if s.status.state!=state||s.status.code!=code{
                s.status=value(state,code,progress,utc());
            }else{s.status.progress=progress;}
        }
    }
    fn wait(&self,d:Duration)->bool{
        let Ok(s)=self.signal.lock() else{return false;};
        let baseline=s.sequence;
        self.wake.wait_timeout_while(s,d,|s|!s.stop&&s.sequence==baseline).is_ok_and(|(s,_)|!s.stop)
    }
}
struct Slot{control:Arc<Control>,joined:Mutex<Option<JoinHandle<()>>>}
pub(crate) struct Worker{slot:Arc<Slot>}
#[derive(Clone)]
pub(crate) struct Activate{slot:Arc<Slot>}
impl Worker{
    pub(crate) fn dormant(when:DateTime<Utc>)->(Self,Activate){
        let control=Arc::new(Control{signal:Mutex::new(Signal{stop:false,status:initial_status(when),sequence:0}),wake:Condvar::new(),stop_io:Arc::new(AtomicBool::new(false))});
        let slot=Arc::new(Slot{control,joined:Mutex::new(None)});
        (Self{slot:slot.clone()},Activate{slot})
    }
}
impl Activate{
    pub(crate) fn start(&self,lease:RunnerLease,ports:NativePorts)->Result<(),Error>{
        let mut slot=self.slot.joined.lock().map_err(|_|Error::Protocol)?;
        if slot.is_some()||self.slot.control.stopped()||!lease.live(){return Err(Error::Account);}
        let control=self.slot.control.clone();
        ports.bind_worker_stop(control.stop_io.clone())?;
        let task=thread::Builder::new().name("gateway-native-imap".into()).spawn(move||run(control,lease,ports))
            .map_err(|_|Error::Transport)?;
        *slot=Some(task);
        Ok(())
    }
}
impl FixtureWorker for Worker{
    fn stop_and_poll(&mut self)->bool{
        self.slot.control.stop();
        let Ok(mut slot)=self.slot.joined.lock() else{return false;};
        if slot.as_ref().is_some_and(|t|!t.is_finished()){return false;}
        if let Some(task)=slot.take(){let _=task.join();}
        true
    }
    fn wake(&self){
        if let Ok(mut signal)=self.slot.control.signal.lock(){signal.sequence=signal.sequence.wrapping_add(1);}
        self.slot.control.wake.notify_all();
    }
    fn observed_status(&self)->Option<Status>{
        self.slot.control.signal.try_lock().ok().map(|s|s.status.clone())
    }
}
impl Drop for Worker{
    fn drop(&mut self){
        self.slot.control.stop();
        let mut slot=self.slot.joined.lock().unwrap_or_else(|poison|poison.into_inner());
        if let Some(task)=slot.take(){let _=task.join();}
    }
}
fn run(control:Arc<Control>,lease:RunnerLease,ports:NativePorts){
    let mut wait=Duration::from_secs(3);
    let mut not_connected=0u8;
    while lease.live()&&!control.stopped(){
        let route=ports.worker_tick(utc());
        let delay=match route{
            Ok(InitialResult::More{imported})=>{
                control.report("syncing",0,Some((imported as i64,0)));
                wait=Duration::from_secs(3);
                Duration::from_secs(1)
            }
            Ok(InitialResult::Ready{..})=>{
                not_connected=0;
                control.report("ok",0,None);
                wait=Duration::from_secs(3);
                Duration::from_secs(60)
            }
            Err(Error::Busy)=>Duration::from_secs(1),
            Err(Error::Account) if !lease.live()=>break,
            Err(Error::NotConnected)=>{
                not_connected=not_connected.saturating_add(1);
                if not_connected>=8{
                    control.report("authRequired",40313,None);
                    Duration::from_secs(300)
                }else{
                    control.report("unreachable",40313,None);
                    wait=(wait*2).min(Duration::from_secs(120));wait
                }
            }
            Err(Error::Authentication|Error::Key)=>{
                control.report("authRequired",40110,None);
                Duration::from_secs(300)
            }
            Err(Error::Uncertain)=>{
                // Reconciliation proof is manual for a persisted, ambiguous
                // intent. This scheduler cannot delete the mark or replay it.
                control.report("unreachable",50210,None);
                Duration::from_secs(300)
            }
            Err(_)=>{
                control.report("unreachable",50210,None);
                wait=(wait*2).min(Duration::from_secs(120));
                wait
            }
        };
        if !control.wait(delay){break;}
    }
    ports.close_worker_session();
}
