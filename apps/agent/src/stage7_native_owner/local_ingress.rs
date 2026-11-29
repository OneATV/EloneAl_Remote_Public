//! Private local action bridge. No IPC or frontend, no remote caller.
//! A trusted native presenter must acknowledge actual prompt display;
//! observation of a network prompt alone is not local intent.
use super::*;
use crate::consent_control::ConsentControl;

#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct PromptView{
    pub(crate) request:String,
    pub(crate) viewer:String,
    pub(crate) host:String,
    pub(crate) incoming:bool,
    pub(crate) until:Instant,
}
struct State{
    prompt:Option<PromptView>,
    accepted:bool,
    authenticated:Option<String>,
    outgoing_attempt:bool,
    action:Option<(String,Instant)>,
    sealed:bool,
    screen:Option<LiveScreen>,
}
struct LiveScreen{
    sequence:u64,
    jpeg:zeroize::Zeroizing<Vec<u8>>,
    cell:Arc<Cell>,
}
pub(super) struct LocalIngress{
    control:Arc<ConsentControl>,
    preflight:OnceLock<Arc<Cell>>,
    state:Mutex<State>,
}
fn request_id(s:&str)->bool{
    s.len()==64 && s.bytes().all(|b|b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) &&
        s.bytes().any(|b|b!=b'0')
}
fn device_id(s:&str)->bool{
    s.len()==9 && !s.starts_with('0') && s.bytes().all(|b|b.is_ascii_digit())
}
impl LocalIngress{
    pub(super) fn new()->Self{
        Self{control:Arc::new(ConsentControl::default()),preflight:OnceLock::new(),state:Mutex::new(State{
            prompt:None,accepted:false,authenticated:None,outgoing_attempt:false,action:None,sealed:false,screen:None})}
    }
    pub(super) fn control(&self)->&ConsentControl{&self.control}
    pub(super) fn bind_preflight(&self,cell:Arc<Cell>)->Result<()>{
        if self.preflight.set(Arc::clone(&cell)).is_err(){
            cell.cancel();return Err(Denied::State);
        }
        if self.control.stopped() || cell.cancelled(){cell.cancel();return Err(Denied::Cancelled);}
        Ok(())
    }
    fn state(&self)->Result<MutexGuard<'_,State>>{
        match self.state.lock(){
            Ok(s)=>Ok(s),
            Err(p)=>{let mut s=p.into_inner();s.sealed=true;s.action=None;
                if let Some(cell)=self.preflight.get(){cell.cancel();}
                self.control.stop();Err(Denied::State)}
        }
    }
    pub(super) fn stop(&self){
        // Cancellation is delivered before touching the action slot.
        if let Some(cell)=self.preflight.get(){cell.cancel();}
        self.control.stop();
        // Close the race with binding a new preflight cell while
        // ConsentControl was being stopped.
        if let Some(cell)=self.preflight.get(){cell.cancel();}
        if let Ok(mut s)=self.state(){s.sealed=true;s.action=None;s.prompt=None;s.screen=None;}
    }
    fn cancelled(&self)->bool{
        self.control.stopped() || self.preflight.get().is_some_and(|c|c.cancelled())
    }
    pub(super) fn mark_authenticated(&self,local_id:&str)->Result<()>{
        let mut s=self.state()?;
        if s.sealed || self.cancelled() || s.authenticated.is_some() || !device_id(local_id){
            return Err(Denied::State);
        }
        s.authenticated=Some(local_id.to_owned());
        Ok(())
    }
    // A bounded display snapshot, never an authorization or a fresh
    // server assertion. Cancellation overrides all positive states.
    pub(super) fn display_state(&self)->Result<&'static str>{
        let s=self.state()?;
        Ok(if self.cancelled(){"stopping"}
            else if s.sealed{"diagnostic"}
            else if s.authenticated.is_none(){"connecting"}
            else if s.accepted || s.outgoing_attempt || s.action.is_some() || s.prompt.is_some(){"pending"}
            else{"authenticated"})
    }
    // One newest frame, no unbounded queue or file persistence. The
    // producing native pair is the only caller; IPC cannot set a frame.
    pub(super) fn offer_screen(&self,cell:&Arc<Cell>,jpeg:zeroize::Zeroizing<Vec<u8>>)->Result<()>{
        let mut s=self.state()?;
        if self.cancelled() || cell.cancelled() || !s.sealed{return Err(Denied::Cancelled);}
        let sequence=match &s.screen{
            Some(old) if Arc::ptr_eq(&old.cell,cell)=>old.sequence.checked_add(1).ok_or(Denied::State)?,
            Some(_)=>return Err(Denied::State),
            None=>1,
        };
        cell.begin()?;
        s.screen=Some(LiveScreen{sequence,jpeg,cell:Arc::clone(cell)});
        if cell.finish().is_err(){s.screen=None;return Err(Denied::Cancelled);}
        Ok(())
    }
    pub(super) fn screen_after(&self,after:u64)->Result<serde_json::Value>{
        let s=self.state()?;
        let Some(frame)=s.screen.as_ref().filter(|f|f.sequence>after && !f.cell.cancelled()) else{return Ok(serde_json::Value::Null);};
        if self.cancelled(){return Ok(serde_json::Value::Null);}
        let encoded=base64::Engine::encode(&base64::engine::general_purpose::STANDARD,frame.jpeg.as_slice());
        if frame.cell.cancelled() || self.cancelled(){return Ok(serde_json::Value::Null);}
        Ok(serde_json::json!({"sequence":frame.sequence,"screen_jpeg":encoded}))
    }
    pub(super) fn request_peer(&self,id:&str)->Result<()>{
        if !device_id(id){return Err(Denied::State);}
        // Fast rejection is not a permission: submit rechecks under
        // the same lock that consumes the one outbound attempt.
        {
            let s=self.state()?;
            if s.authenticated.as_deref().is_none_or(|local|local==id) ||
                s.outgoing_attempt || s.sealed || self.cancelled(){return Err(Denied::State);}
        }
        self.submit(&format!("request {id}"))
    }
    pub(super) fn observe_prompt(&self,prompt:Option<PromptView>)->Result<()>{
        let mut s=self.state()?;
        if s.sealed || self.cancelled(){return Err(Denied::Cancelled);}
        if s.accepted && s.action.as_ref().is_some_and(|(line,_)|line.starts_with("accept ")) &&
            s.prompt!=prompt{
            drop(s);
            self.stop();
            return Err(Denied::Cancelled);
        }
        s.prompt=prompt;
        Ok(())
    }
    pub(super) fn incoming_for_display(&self)->Result<Option<PromptView>>{
        let s=self.state()?;
        if s.sealed || self.cancelled() || s.accepted || s.outgoing_attempt{return Ok(None);}
        Ok(s.prompt.clone().filter(|p|p.incoming && Instant::now()<p.until))
    }
    // Atomic native decision: a changed/expired prompt cannot be
    // substituted between acknowledgement and queued acceptance.
    pub(super) fn native_accept(&self,view:&PromptView)->Result<()>{
        let result=(||{
            let mut s=self.state()?;
            let now=Instant::now();
            if s.sealed || self.cancelled() || s.action.is_some() || s.accepted || s.outgoing_attempt ||
                !view.incoming || now>=view.until || s.prompt.as_ref()!=Some(view) ||
                !request_id(&view.request){return Err(Denied::State);}
            s.accepted=true;
            s.action=Some((format!("accept {}",view.request),now));
            Ok(())
        })();
        if result.is_err(){self.stop();}
        result
    }
    pub(super) fn submit(&self,text:&str)->Result<()>{
        if text.len()>256 || !text.is_ascii(){self.stop();return Err(Denied::State);}
        let mut parts=text.split_ascii_whitespace();
        let action=parts.next().ok_or(Denied::State)?;
        let id=parts.next();
        if parts.next().is_some(){self.stop();return Err(Denied::State);}
        // Withdrawal is immediate even when queue is busy or the
        // control/Authority owner is in a blocking operation. This
        // finite diagnostic run terminates; no promised remote ACK.
        match (action,id){
            ("quit"|"stop",None)=>{self.stop();return Ok(());}
            ("end"|"cancel"|"decline",Some(id)) if request_id(id)=>{
                self.control.withdraw(id);self.stop();return Ok(());
            }
            _=>{}
        }
        let now=Instant::now();
        let result=(||{
            let mut s=self.state()?;
            if s.sealed || self.cancelled() || s.action.is_some() || s.accepted ||
                s.outgoing_attempt{return Err(Denied::State);}
            let id=id.ok_or(Denied::State)?;
            match action{
                "request" if s.authenticated.as_deref().is_some_and(|local|local!=id) &&
                    device_id(id) && s.prompt.is_none()=>{s.outgoing_attempt=true;},
                _=>return Err(Denied::State),
            }
            s.action=Some((format!("{action} {id}"),now));
            Ok(())
        })();
        if result.is_err(){self.stop();}
        result
    }
    pub(super) fn take(&self)->Result<Option<(String,Instant)>>{
        let mut s=self.state()?;
        if s.sealed || self.cancelled(){return Err(Denied::Cancelled);}
        Ok(s.action.take())
    }
    pub(super) fn seal_positive(&self)->Result<()>{
        let mut s=self.state()?;
        if self.cancelled() || s.sealed || s.action.is_some(){return Err(Denied::State);}
        s.sealed=true;s.prompt=None;
        Ok(())
    }
}
impl Drop for LocalIngress{fn drop(&mut self){self.stop();}}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn native_decision_requires_exact_unexpired_incoming_prompt(){
        let p=PromptView{request:"ab".repeat(32),viewer:"123456789".into(),
            host:"987654321".into(),incoming:true,until:Instant::now()+Duration::from_secs(5)};
        let input=LocalIngress::new();
        input.observe_prompt(Some(p.clone())).unwrap();
        let mut changed=p.clone();changed.host="987654322".into();
        assert!(input.native_accept(&changed).is_err());
        assert!(input.control().stopped());
        let input=LocalIngress::new();
        input.observe_prompt(Some(p.clone())).unwrap();
        input.native_accept(&p).unwrap();
        assert_eq!(input.take().unwrap().unwrap().0,format!("accept {}",p.request));
        assert!(input.incoming_for_display().unwrap().is_none());
        assert!(input.native_accept(&p).is_err());
        assert!(input.control().stopped());
        let input=LocalIngress::new();
        let mut expired=p;expired.until=Instant::now();
        input.observe_prompt(Some(expired.clone())).unwrap();
        assert!(input.native_accept(&expired).is_err());
    }
    #[test]
    fn display_snapshot_never_overrides_cancellation(){
        let input=LocalIngress::new();
        assert_eq!(input.display_state(),Ok("connecting"));
        let cell=Arc::new(Cell::new());
        input.bind_preflight(Arc::clone(&cell)).unwrap();
        input.mark_authenticated("111111111").unwrap();
        assert_eq!(input.display_state(),Ok("authenticated"));
        input.request_peer("123456789").unwrap();
        assert_eq!(input.display_state(),Ok("pending"));
        cell.cancel();
        assert_eq!(input.display_state(),Ok("stopping"));
        assert!(input.request_peer("987654321").is_err());
    }
    #[test]
    fn desktop_request_waits_for_native_authentication(){
        let input=LocalIngress::new();
        assert!(input.request_peer("123456789").is_err());
        assert!(input.take().unwrap().is_none());
        input.mark_authenticated("111111111").unwrap();
        assert!(input.request_peer("bad").is_err());
        input.request_peer("123456789").unwrap();
        assert_eq!(input.take().unwrap().unwrap().0,"request 123456789");
        input.stop();
        assert!(input.request_peer("123456789").is_err());
    }
    #[test]
    fn outgoing_attempt_and_self_rejection_are_native_and_sticky(){
        let input=LocalIngress::new();
        input.mark_authenticated("111111111").unwrap();
        assert!(input.request_peer("111111111").is_err());
        assert!(input.take().unwrap().is_none());
        input.request_peer("123456789").unwrap();
        assert!(input.take().unwrap().is_some());
        assert_eq!(input.display_state(),Ok("pending"));
        assert!(input.request_peer("987654321").is_err());
        assert!(input.take().unwrap().is_none());
    }
    #[test]
    fn preflight_cancellation_denies_every_positive_ingress(){
        let p=PromptView{request:"ab".repeat(32),viewer:"123456789".into(),
            host:"987654321".into(),incoming:true,until:Instant::now()+Duration::from_secs(5)};
        let input=LocalIngress::new();
        let cell=Arc::new(Cell::new());
        input.bind_preflight(Arc::clone(&cell)).unwrap();
        input.mark_authenticated("987654321").unwrap();
        input.observe_prompt(Some(p.clone())).unwrap();
        cell.cancel();
        assert!(input.incoming_for_display().unwrap().is_none());
        assert!(input.native_accept(&p).is_err());
        assert!(input.take().is_err());
        assert!(input.seal_positive().is_err());
        let input=LocalIngress::new();
        let cell=Arc::new(Cell::new());
        input.bind_preflight(Arc::clone(&cell)).unwrap();
        cell.cancel();
        assert!(input.mark_authenticated("987654321").is_err());
    }
    #[test]
    fn queued_native_acceptance_cannot_survive_changed_prompt(){
        let input=LocalIngress::new();
        let p=PromptView{request:"ab".repeat(32),viewer:"123456789".into(),
            host:"987654321".into(),incoming:true,until:Instant::now()+Duration::from_secs(5)};
        input.observe_prompt(Some(p.clone())).unwrap();
        input.native_accept(&p).unwrap();
        assert!(input.observe_prompt(None).is_err());
        assert!(input.take().is_err());
        assert!(input.control().stopped());
    }
    #[test]
    fn prompt_observation_alone_cannot_accept(){
        let input=LocalIngress::new();
        let p=PromptView{request:"ab".repeat(32),viewer:"123456789".into(),
            host:"987654321".into(),incoming:true,until:Instant::now()+Duration::from_secs(5)};
        input.observe_prompt(Some(p.clone())).unwrap();
        assert!(input.submit(&format!("accept {}",p.request)).is_err());
        assert!(input.control().stopped());
    }
    #[test]
    fn presented_exact_prompt_and_priority_stop(){
        let input=LocalIngress::new();
        let p=PromptView{request:"ab".repeat(32),viewer:"123456789".into(),
            host:"987654321".into(),incoming:true,until:Instant::now()+Duration::from_secs(5)};
        input.observe_prompt(Some(p.clone())).unwrap();input.native_accept(&p).unwrap();
        input.submit(&format!("end {}",p.request)).unwrap();
        assert!(input.control().stopped());assert!(input.take().is_err());
    }
    #[test]
    fn stop_is_sticky_before_or_during_preflight(){
        let input=LocalIngress::new();input.stop();
        let cell=Arc::new(Cell::new());
        assert!(input.bind_preflight(Arc::clone(&cell)).is_err());assert!(cell.cancelled());
        let input=LocalIngress::new();let cell=Arc::new(Cell::new());
        input.bind_preflight(Arc::clone(&cell)).unwrap();cell.begin().unwrap();
        input.stop();assert!(cell.finish().is_err());
    }
    #[test]
    fn positive_lane_sealed_but_stop_still_delivered(){
        let input=LocalIngress::new();input.seal_positive().unwrap();
        input.submit("quit").unwrap();assert!(input.control().stopped());
        assert!(input.submit("request 123456789").is_err());
    }
}
