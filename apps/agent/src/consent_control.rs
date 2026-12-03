//! Connection-owned local withdrawal independent of routing IPC and I/O.
//! No remote capability. All positive observations require a live owner.
use std::{
    collections::{HashMap, HashSet},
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
    in_flight: HashSet<String>,
    paired: HashMap<String, Instant>,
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
        local.paired.clear();
    }

    pub fn withdraw(&self, request: &str) {
        #[cfg(feature = "stage7-native-candidate")]
        self.stage7.withdraw(request);
        match self.local.lock() {
            Ok(mut local) => {
                if local.withdrawn.len() >= MAX_WITHDRAWN {
                    self.latch_stopped();
                    local.paired.clear();
                    return;
                }
                local.withdrawn.insert(request.to_owned());
                local.paired.remove(request);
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
                local.paired.clear();
                return false;
            }
            local.legacy_started=true;
        }
        self.refresh_locked(&mut local,sent,now)
    }

    fn refresh_locked(&self, local:&mut Local, sent:Instant, now:Instant)->bool {
        let Some(deadline) = sent.checked_add(TRANSPORT_FRESHNESS) else {
            self.latch_stopped();
            local.paired.clear();
            return false;
        };
        if self.stopped() || now < sent || now >= deadline ||
            local.deadline.is_some_and(|old| now >= old)
        {
            self.latch_stopped();
            local.paired.clear();
            return false;
        }
        local.deadline = Some(deadline);
        true
    }

    fn live_locked(&self,local:&mut Local,request:&str,now:Instant)->bool{
        if local.deadline.is_none_or(|d|now>=d){
            self.latch_stopped();
            local.paired.clear();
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
        if !self.live_locked(&mut local,request,now)||
            local.in_flight.contains(request)||
            setup.is_some_and(|d|now>=d){return None;}
        #[cfg(feature = "stage7-native-candidate")]
        {
            if self.stage7.blocks_legacy() { return None; }
            local.legacy_started = true;
        }
        local.in_flight.insert(request.to_owned());
        // A *previously admitted* Authority lease remains valid until its
        // actual deadline during a blocking network renewal. Removing it
        // here made the operator's native input gate transiently return
        // "Remote control is no longer authorized" on every renewal.
        // This does NOT extend the lease or grant an unpaired request:
        // paired_remaining_ms() still checks the old lease expiry and
        // transport freshness; withdrawal/Stop clear it immediately.
        // finish() replaces it only after successful Authority validation.
        Some(Admission{owner:self,request:request.to_owned(),finished:false})
    }

    // A diagnostic snapshot only, not an exported capability. Evaluated
    // at native monotonic time; never assume this result remains current.
    pub fn paired_remaining_ms(&self,request:&str)->u64{
        let Ok(mut local)=self.local.lock() else {return 0;};
        let now=Instant::now();
        if !self.live_locked(&mut local,request,now){return 0;}
        let Some(lease)=local.paired.get(request) else{return 0;};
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
        let admitted=local.in_flight.remove(&self.request);
        self.finished=true;
        let live=admitted&&ok&&self.owner.live_locked(&mut local,&self.request,now)&&
            setup.is_none_or(|d|now<d)&&lease.is_none_or(|d|now<d);
        if live {
            if let Some(deadline)=lease {
                local.paired.insert(self.request.clone(),deadline);
            } else {
                local.paired.remove(&self.request);
            }
        } else {
            local.paired.remove(&self.request);
        }
        live
    }
}
impl Drop for Admission<'_>{
    fn drop(&mut self){
        if !self.finished{
            self.owner.withdraw(&self.request);
            if let Ok(mut local)=self.owner.local.lock(){
                local.in_flight.remove(&self.request);
                local.paired.remove(&self.request);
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
    fn renewal_keeps_existing_unexpired_lease_until_authority_responds() {
        let c=ConsentControl::default();
        let now=Instant::now();
        assert!(c.refresh(now,now));
        let admitted=c.begin("request-a",None).unwrap();
        assert!(admitted.finish(true,Some(now+Duration::from_secs(5)),None));
        assert!(c.paired_remaining_ms("request-a")>0);

        // A second Authority HTTP request is in flight: input retains ONLY
        // the previously approved, still-unexpired lease.
        let renewal=c.begin("request-a",None).unwrap();
        assert!(c.begin("request-a",None).is_none());
        assert!(c.paired_remaining_ms("request-a")>0);
        assert!(c.paired_remaining_ms("request-b")==0);

        let next=Instant::now()+Duration::from_secs(5);
        assert!(renewal.finish(true,Some(next),None));
        assert!(c.paired_remaining_ms("request-a")>0);
    }

    #[test]
    fn renewal_failure_and_explicit_withdrawal_remove_lease_immediately() {
        let c=ConsentControl::default();
        let now=Instant::now();
        assert!(c.refresh(now,now));
        let first=c.begin("request-a",None).unwrap();
        assert!(first.finish(true,Some(now+Duration::from_secs(5)),None));
        let renewal=c.begin("request-a",None).unwrap();
        assert!(c.paired_remaining_ms("request-a")>0);
        assert!(!renewal.finish(false,Some(now+Duration::from_secs(5)),None));
        assert_eq!(c.paired_remaining_ms("request-a"),0);

        let another=c.begin("request-a",None).unwrap();
        assert!(another.finish(true,Some(Instant::now()+Duration::from_secs(5)),None));
        let in_flight=c.begin("request-a",None).unwrap();
        c.withdraw("request-a");
        assert_eq!(c.paired_remaining_ms("request-a"),0);
        assert!(!in_flight.finish(true,Some(Instant::now()+Duration::from_secs(5)),None));
        assert_eq!(c.paired_remaining_ms("request-a"),0);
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
