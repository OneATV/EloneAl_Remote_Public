//! Connection-owned local withdrawal independent of routing IPC and I/O.
//! No remote capability. All positive observations require a live owner.
use std::{
    collections::HashSet,
    sync::{atomic::{AtomicBool, Ordering}, Mutex},
    time::{Duration, Instant},
};

#[cfg(feature = "stage7-native-candidate")]
mod stage7;
#[cfg(feature = "stage7-native-candidate")]
pub(crate) use stage7::Stage7Consent;

const TRANSPORT_FRESHNESS: Duration = Duration::from_secs(8);
const MAX_WITHDRAWN: usize = 1024;

#[derive(Default)]
struct Local {
    deadline: Option<Instant>,
    withdrawn: HashSet<String>,
    in_flight: Option<String>,
    paired: Option<(String, Instant)>,
    #[cfg(feature = "stage7-native-candidate")]
    legacy_started: bool,
}

#[derive(Default)]
pub struct ConsentControl {
    stopped: AtomicBool,
    local: Mutex<Local>,
    #[cfg(feature = "stage7-native-candidate")]
    stage7: stage7::Ingress,
}

impl ConsentControl {
    fn latch_stopped(&self) {
        #[cfg(feature = "stage7-native-candidate")]
        self.stage7.disable();
        self.stopped.store(true, Ordering::Release);
    }

    pub fn stop(&self) {
        // Capture/cancel the candidate cell BEFORE waiting on local.
        #[cfg(feature = "stage7-native-candidate")]
        self.stage7.disable();
        // Serialize owner retirement with admission, never with network I/O.
        let mut local = self.local.lock().unwrap_or_else(|e|e.into_inner());
        self.stopped.store(true, Ordering::Release);
        local.paired=None;
    }

    pub fn withdraw(&self, request: &str) {
        #[cfg(feature = "stage7-native-candidate")]
        self.stage7.withdraw(request);
        match self.local.lock() {
            Ok(mut local) => {
                if local.withdrawn.len() >= MAX_WITHDRAWN {
                    self.latch_stopped();
                    local.paired=None;
                    return;
                }
                local.withdrawn.insert(request.to_owned());
                if local.paired.as_ref().is_some_and(|(id,_)|id==request){local.paired=None;}
            }
            Err(_) => self.latch_stopped(),
        }
    }

    pub fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    pub(crate) fn stop_flag(&self) -> &AtomicBool {
        &self.stopped
    }

    // Only the authenticated routing owner can refresh, after validation.
    // A transport freshness gap is terminal, not a reconnect opportunity.
    pub(crate) fn refresh(&self, sent: Instant, now: Instant) -> bool {
        let Ok(mut local) = self.local.lock() else {
            self.latch_stopped();
            return false;
        };
        #[cfg(feature = "stage7-native-candidate")]
        {
            if self.stage7.blocks_legacy() {
                self.latch_stopped();
                local.paired=None;
                return false;
            }
            local.legacy_started=true;
        }
        self.refresh_locked(&mut local,sent,now)
    }

    fn refresh_locked(&self, local:&mut Local, sent:Instant, now:Instant)->bool {
        let Some(deadline) = sent.checked_add(TRANSPORT_FRESHNESS) else {
            self.latch_stopped();
            local.paired=None;
            return false;
        };
        if self.stopped() || now < sent || now >= deadline ||
            local.deadline.is_some_and(|old| now >= old)
        {
            self.latch_stopped();
            local.paired=None;
            return false;
        }
        local.deadline = Some(deadline);
        true
    }

    fn live_locked(&self,local:&mut Local,request:&str,now:Instant)->bool{
        if local.deadline.is_none_or(|d|now>=d){
            self.latch_stopped();
            local.paired=None;
        }
        !self.stopped()&&!local.withdrawn.contains(request)
    }

    pub fn live(&self, request: &str, now: Instant) -> bool {
        let Ok(mut local)=self.local.lock() else {
            self.latch_stopped();
            return false;
        };
        self.live_locked(&mut local,request,now)
    }

    // Admission is the linearization point, not a separate check preceding
    // a request. End/Stop never waits on blocking HTTP. A previously
    // admitted operation may finish in flight; its result is discarded.
    pub(crate) fn begin(&self,request:&str,setup:Option<Instant>)->Option<Admission<'_>>{
        let Ok(mut local)=self.local.lock() else {
            self.latch_stopped();
            return None;
        };
        let now=Instant::now();
        if !self.live_locked(&mut local,request,now)||local.in_flight.is_some()||
            setup.is_some_and(|d|now>=d){return None;}
        #[cfg(feature = "stage7-native-candidate")]
        {
            if self.stage7.blocks_legacy() { return None; }
            local.legacy_started = true;
        }
        local.in_flight=Some(request.to_owned());
        // Conservative: no current paired display during a blocking renewal.
        local.paired=None;
        Some(Admission{owner:self,request:request.to_owned(),finished:false})
    }

    // A diagnostic snapshot only, not an exported capability. Evaluated
    // at native monotonic time; never assume this result remains current.
    pub fn paired_remaining_ms(&self,request:&str)->u64{
        let Ok(mut local)=self.local.lock() else {return 0;};
        let now=Instant::now();
        if !self.live_locked(&mut local,request,now){return 0;}
        let Some((id,lease))=local.paired.as_ref() else{return 0;};
        if id!=request{return 0;}
        let deadline=(*lease).min(local.deadline.unwrap_or(now));
        deadline.saturating_duration_since(now).as_millis() as u64
    }
}

pub(crate) struct Admission<'a>{
    owner:&'a ConsentControl,
    request:String,
    finished:bool,
}
impl Admission<'_>{
    pub(crate) fn finish(mut self,ok:bool,lease:Option<Instant>,setup:Option<Instant>)->bool{
        let Ok(mut local)=self.owner.local.lock() else{
            self.owner.latch_stopped();
            return false;
        };
        let now=Instant::now();
        let admitted=local.in_flight.as_deref()==Some(self.request.as_str());
        local.in_flight=None;
        self.finished=true;
        let live=admitted&&ok&&self.owner.live_locked(&mut local,&self.request,now)&&
            setup.is_none_or(|d|now<d)&&lease.is_none_or(|d|now<d);
        if live {
            local.paired=lease.map(|d|(self.request.clone(),d));
        } else {
            local.paired=None;
        }
        live
    }
}
impl Drop for Admission<'_>{
    fn drop(&mut self){
        if !self.finished{
            self.owner.withdraw(&self.request);
            if let Ok(mut local)=self.owner.local.lock(){
                local.in_flight=None;
                local.paired=None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn withdrawal_is_exact_and_never_reopened_by_heartbeat() {
        let c = ConsentControl::default();
        let now = Instant::now();
        assert!(c.refresh(now, now));
        assert!(c.live("a", now));
        c.withdraw("a");
        assert!(!c.live("a", now));
        assert!(c.live("b", now));
        let next = now + Duration::from_secs(1);
        assert!(c.refresh(next,next));
        assert!(!c.live("a",next));
        c.stop();
        assert!(!c.live("b",next));
        assert!(!c.refresh(next,next));
    }

    #[test]
    fn admission_orders_with_withdrawal_and_late_completion(){
        let c=ConsentControl::default();
        let now=Instant::now();
        assert!(c.refresh(now,now));
        let admitted=c.begin("a",None).unwrap();
        assert!(c.begin("a",None).is_none());
        c.withdraw("a");
        assert!(!admitted.finish(true,Some(now+Duration::from_secs(5)),None));
        assert!(c.begin("a",None).is_none());
        assert_eq!(c.paired_remaining_ms("a"),0);
        let next=c.begin("b",None).unwrap();
        assert!(next.finish(true,Some(now+Duration::from_secs(5)),None));
        assert!(c.paired_remaining_ms("b")>0);
        c.stop();
        assert_eq!(c.paired_remaining_ms("b"),0);
        assert!(c.begin("b",None).is_none());
    }

    #[test]
    fn stale_transport_is_terminal_even_if_late_ack_arrives() {
        let c = ConsentControl::default();
        let now = Instant::now();
        assert!(c.refresh(now,now));
        let expired = now + TRANSPORT_FRESHNESS;
        assert!(!c.refresh(expired,expired));
        assert!(!c.live("a",expired));
        assert!(c.stopped());
    }
}
