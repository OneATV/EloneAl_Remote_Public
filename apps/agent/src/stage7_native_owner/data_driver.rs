//! Isolated native data socket attachment, inner handshake and context binding.
//! No arbitrary application output, live caller or effect API. All socket calls share the
//! original Authority pair owner and its cancellation cell.
use super::{*,authority_binding::{BoundOwner,ExpectedContext},outer_tls::{Outer,Step},
    websocket::{Event,Profile},winsock::{Startup,Transport},inner_tls::{Credentials,InnerHandshake}};
use crate::link::TransportTicket;
use rustls::pki_types::CertificateDer;
use std::net::SocketAddr;
use zeroize::Zeroize;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Phase{Upgrade,TicketSending,Barrier,Attached,Handshaking,HandshakeReady,Binding,BindingReady,Probing,ProbeReady,Published,Terminal}

impl Phase{
    fn advance(self,step:Step)->Result<Self>{
        match (self,step){
            (Self::Upgrade,Step::Event(Event::Upgraded))=>Ok(Self::TicketSending),
            (Self::TicketSending,Step::TicketSubmitted)=>Ok(Self::Barrier),
            (Self::Barrier,Step::Event(Event::Attached))=>Ok(Self::Attached),
            _=>Err(Denied::State),
        }
    }
}

fn attach_until(start:Clock,pair:Deadline,ticket:Deadline)->Result<Deadline>{
    // U is local conservative pre-connect cap, T is anchored to
    // control send. Neither starts again when TLS/upgrade completes.
    let until=pair.intersect(ticket).intersect(Deadline::anchored(start,Duration::from_secs(3))?);
    if !until.live(start){return Err(Denied::Clock);}
    Ok(until)
}

fn checked(clock:&mut impl FnMut()->Result<Clock>,anchor:Clock,pair:Deadline,
    attachment:Deadline,phase:Phase)->Result<Clock>{
    let now=clock()?;
    now.elapsed(anchor)?;
    if phase==Phase::Terminal || !pair.live(now) ||
        (matches!(phase,Phase::Upgrade|Phase::TicketSending) && !attachment.live(now)){
        return Err(Denied::Clock);
    }
    Ok(now)
}

// One message in flight in either direction. An input cursor remains
// private to this owner even when handshake completes mid-message.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Cursor{Idle,Sending,Receiving(usize)}
impl Cursor{
    fn submitted(self)->Result<Self>{
        if self==Self::Sending{Ok(Self::Idle)}else{Err(Denied::State)}
    }
    fn advanced(self,n:usize,total:usize)->Result<Self>{
        let Self::Receiving(offset)=self else{return Err(Denied::State);};
        let next=offset.checked_add(n).ok_or(Denied::State)?;
        if n==0 || next>total{return Err(Denied::State);}
        Ok(if next==total{Self::Idle}else{Self::Receiving(next)})
    }
}

// The same trusted relay endpoint configuration must be supplied by
// the future coordinator; no network-derived host, port or roots.
pub(super) struct DataDriver{
    outer:Option<Outer>,
    inner:Option<InnerHandshake>,
    cursor:Cursor,
    time:Arc<Stage7Time>,
    ticket:Option<TransportTicket>,
    context:ExpectedContext,
    attempt:[u8;32],
    cell:Arc<Cell>,
    anchor:Clock,
    pair:Deadline,
    attachment:Deadline,
    phase:Phase,
}

impl DataDriver{
    pub(super) fn connect(bound:BoundOwner,ticket:TransportTicket,
        startup:&Arc<Startup>,host:&str,address:SocketAddr,roots:Vec<CertificateDer<'static>>,
        time:Arc<Stage7Time>,
        mut clock:impl FnMut()->Result<Clock>)->Result<Self>{
        let start=match (||{
            if !time.matches_registry(&bound.owner.registry){return Err(Denied::State);}
            let checked=time.observe()?.clock();
            let now=clock()?;
            now.elapsed(checked)?;
            Ok(now)
        })(){
            Ok(now)=>now,
            Err(e)=>{bound.owner.release_after_retirement()?;return Err(e);}
        };
        let pair=bound.owner.deadline;
        let attachment=match attach_until(start,pair,ticket.deadline()){
            Ok(until)=>until,
            Err(e)=>{bound.owner.release_after_retirement()?;return Err(e);}
        };
        if super::control_driver::configured_port(host)!=Ok(address.port()){
            bound.owner.release_after_retirement()?;
            return Err(Denied::State);
        }
        let (owner,context,attempt)=bound.into_data(&ticket,start)?;
        let cell=Arc::clone(&owner.handle.cell);
        let mut raw=Transport::new(owner);
        let connected=(||{
            raw.connect(startup,address,||checked(&mut clock,start,pair,attachment,Phase::Upgrade))?;
            while !raw.connected(){
                raw.wait(||checked(&mut clock,start,pair,attachment,Phase::Upgrade))?;
            }
            raw.check_live(checked(&mut clock,start,pair,attachment,Phase::Upgrade)?)
        })();
        if let Err(e)=connected{raw.retire()?;return Err(e);}
        let outer=Outer::new(raw,host,roots,Arc::clone(&time),Profile::Data)?;
        Ok(Self{outer:Some(outer),inner:None,cursor:Cursor::Idle,time,ticket:Some(ticket),context,attempt,cell,
            anchor:start,pair,attachment,phase:Phase::Upgrade})
    }

    fn fail(&mut self){
        self.cell.cancel();
        self.phase=Phase::Terminal;
        self.ticket=None;
        self.attempt.zeroize();
        self.inner=None;
        self.cursor=Cursor::Idle;
        if let Some(outer)=self.outer.as_mut(){outer.fail();}
    }

    // One bounded step. True means only the exact binary 02 barrier
    // was consumed, not E2E TLS completion or a diagnostic result.
    pub(super) fn attach_step(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<bool>{
        let result=self.attach_inner(&mut clock);
        if result.is_err(){self.fail();}
        result
    }

    fn attach_inner(&mut self,clock:&mut impl FnMut()->Result<Clock>)->Result<bool>{
        let phase=self.phase;
        if !matches!(phase,Phase::Upgrade|Phase::TicketSending|Phase::Barrier){return Err(Denied::State);}
        let (anchor,pair,attachment)=(self.anchor,self.pair,self.attachment);
        let mut sample=||checked(clock,anchor,pair,attachment,phase);
        let outer=self.outer.as_mut().ok_or(Denied::State)?;
        match outer.step(&mut sample)?{
            Step::Progress=>Ok(false),
            Step::Wait=>{outer.wait(&mut sample)?;Ok(false)}
            Step::Event(Event::Ping|Event::Pong)=>{outer.consume(&mut sample)?;Ok(false)}
            step=>{
                let next=phase.advance(step)?;
                match next{
                    Phase::TicketSending=>{
                        outer.consume(&mut sample)?;
                        let ticket=self.ticket.take().ok_or(Denied::State)?;
                        outer.stage_bound_ticket(ticket,&self.context.request,self.context.viewer_role,&mut sample)?;
                    }
                    Phase::Barrier=>{
                        // Output completion still checked under T/U.
                        sample()?;
                        if self.ticket.is_some(){return Err(Denied::State);}
                    }
                    Phase::Attached=>{
                        outer.consume(&mut sample)?;
                        sample()?;
                    }
                    _=>return Err(Denied::State),
                }
                if self.cell.cancelled(){return Err(Denied::Cancelled);}
                self.phase=next;
                Ok(next==Phase::Attached)
            }
        }
    }

    // Only the original attached owner can start inner TLS. No
    // Connection, raw key, or application writer escapes this driver.
    pub(super) fn begin_inner(&mut self,credentials:Credentials,
        mut clock:impl FnMut()->Result<Clock>)->Result<()>{
        let result=(||{
            if self.phase!=Phase::Attached || self.inner.is_some() ||
                self.ticket.is_some() || self.cursor!=Cursor::Idle{
                return Err(Denied::State);
            }
            let (anchor,pair,attachment)=(self.anchor,self.pair,self.attachment);
            let mut sample=||checked(&mut clock,anchor,pair,attachment,Phase::Attached);
            self.outer.as_mut().ok_or(Denied::State)?.check(&mut sample)?;
            let inner=InnerHandshake::new(credentials,&self.context,&self.attempt,
                Arc::clone(&self.time),Arc::clone(&self.cell),self.anchor,self.pair)?;
            self.attempt.zeroize();
            self.outer.as_mut().ok_or(Denied::State)?.check(&mut||inner.io_clock(&mut sample))?;
            self.inner=Some(inner);
            self.phase=Phase::Handshaking;
            Ok(())
        })();
        if result.is_err(){self.fail();}
        result
    }

    // True is a private handshake milestone ONLY, never authorization,
    // E2E probe completion, or published diagnostic success.
    pub(super) fn handshake_step(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<bool>{
        let result=self.drive_inner(&mut clock,Phase::Handshaking);
        if result.is_err(){self.fail();}
        result
    }

    pub(super) fn begin_binding(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<()>{
        let result=(||{
            if self.phase!=Phase::HandshakeReady || self.cursor==Cursor::Sending{
                return Err(Denied::State);
            }
            let (anchor,pair,attachment)=(self.anchor,self.pair,self.attachment);
            let mut sample=||checked(&mut clock,anchor,pair,attachment,Phase::HandshakeReady);
            let inner=self.inner.as_mut().ok_or(Denied::State)?;
            let outer=self.outer.as_mut().ok_or(Denied::State)?;
            outer.check(&mut||inner.io_clock(&mut sample))?;
            // Viewer sends first; no known earlier incoming frame can
            // become a response to a not-yet-submitted binding.
            if self.context.viewer_role &&
                (self.cursor!=Cursor::Idle || !outer.data_output_idle()){
                return Err(Denied::State);
            }
            inner.begin_binding(&mut sample)?;
            outer.check(&mut||inner.io_clock(&mut sample))?;
            self.phase=Phase::Binding;
            Ok(())
        })();
        if result.is_err(){self.fail();}
        result
    }

    // A private completed binding is not probe success or authority.
    pub(super) fn binding_step(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<bool>{
        let result=self.drive_inner(&mut clock,Phase::Binding);
        if result.is_err(){self.fail();}
        result
    }

    pub(super) fn begin_probe(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<()>{
        let result=(||{
            if self.phase!=Phase::BindingReady || self.cursor!=Cursor::Idle{
                return Err(Denied::State);
            }
            let (anchor,pair,attachment)=(self.anchor,self.pair,self.attachment);
            let mut sample=||checked(&mut clock,anchor,pair,attachment,Phase::BindingReady);
            let inner=self.inner.as_mut().ok_or(Denied::State)?;
            let outer=self.outer.as_mut().ok_or(Denied::State)?;
            outer.check(&mut||inner.io_clock(&mut sample))?;
            if !outer.data_output_idle(){return Err(Denied::State);}
            outer.enable_stream()?;
            inner.begin_probe(&mut sample)?;
            outer.check(&mut||inner.io_clock(&mut sample))?;
            self.phase=Phase::Probing;
            Ok(())
        })();
        if result.is_err(){self.fail();}
        result
    }

    // Private local milestone, not atomic historical publication and
    // never proof that the opposite peer received the final response.
    pub(super) fn probe_step(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<bool>{
        let result=self.drive_inner(&mut clock,Phase::Probing);
        if result.is_err(){self.fail();}
        result
    }

    fn drive_inner(&mut self,clock:&mut impl FnMut()->Result<Clock>,phase:Phase)->Result<bool>{
        if self.phase!=phase || !matches!(phase,Phase::Handshaking|Phase::Binding|Phase::Probing){
            return Err(Denied::State);
        }
        let (anchor,pair,attachment)=(self.anchor,self.pair,self.attachment);
        let mut sample=||checked(clock,anchor,pair,attachment,phase);
        let inner=self.inner.as_mut().ok_or(Denied::State)?;
        let outer=self.outer.as_mut().ok_or(Denied::State)?;
        let ready=match phase{
            Phase::Handshaking=>inner.ready(&mut sample)?,
            Phase::Binding=>inner.binding_ready(&mut sample)?,
            Phase::Probing=>inner.probe_ready(&mut sample)?,
            _=>return Err(Denied::State),
        };
        if ready{
            if self.cursor==Cursor::Sending ||
                (self.context.viewer_role && self.cursor!=Cursor::Idle){
                return Err(Denied::State);
            }
            outer.check(&mut||inner.io_clock(&mut sample))?;
            if phase==Phase::Probing{
                // Known extra bytes before the local completion
                // boundary are fatal; do not consume or relabel them.
                if self.cursor!=Cursor::Idle || !outer.data_output_idle(){
                    return Err(Denied::State);
                }
                self.phase=Phase::ProbeReady;
            }else if phase==Phase::Binding{
                // After the exact binding there is no valid incoming
                // challenge until Viewer initiates it. Reject a known
                // unprocessed suffix/record instead of relabelling.
                if self.cursor!=Cursor::Idle || !outer.data_output_idle(){
                    return Err(Denied::State);
                }
                self.phase=Phase::BindingReady;
            }else{
                // Host may retain the first binding record in the
                // same opaque message as the completed handshake.
                self.phase=Phase::HandshakeReady;
            }
            return Ok(true);
        }

        if let Cursor::Receiving(offset)=self.cursor{
            let body=outer.payload(||inner.io_clock(&mut sample))?;
            let total=body.len();
            let remaining=body.get(offset..).filter(|b|!b.is_empty()).ok_or(Denied::State)?;
            let n=match phase{
                Phase::Handshaking=>inner.receive(remaining,&mut sample)?,
                Phase::Binding=>inner.receive_binding(remaining,&mut sample)?,
                Phase::Probing=>inner.receive_probe(remaining,&mut sample)?,
                _=>return Err(Denied::State),
            };
            self.cursor=self.cursor.advanced(n,total)?;
            if self.cursor==Cursor::Idle{
                outer.consume(||inner.io_clock(&mut sample))?;
            }
            return Ok(false);
        }

        if self.cursor==Cursor::Idle && outer.data_output_idle(){
            // Do not alias the staged inner buffer across a mutable
            // call. The bounded stack copy is erased after WS staging;
            // original prefix remains owned until actual completion.
            let mut scratch=zeroize::Zeroizing::new([0u8;PREFIX_MAX]);
            let len=match inner.stage(&mut sample)?{
                Some(bytes)=>{let n=bytes.len();scratch[..n].copy_from_slice(bytes);n}
                None=>0,
            };
            if len!=0{
                outer.stage_inner_prefix(&scratch[..len],||inner.io_clock(&mut sample))?;
                self.cursor=Cursor::Sending;
                return Ok(false);
            }
        }

        match outer.step(||inner.io_clock(&mut sample))?{
            Step::Progress=>{},
            Step::Wait=>outer.wait(||inner.io_clock(&mut sample))?,
            Step::MessageSubmitted=>{
                self.cursor=self.cursor.submitted()?;
                inner.submitted(&mut sample)?;
            }
            Step::Event(Event::Opaque) if self.cursor==Cursor::Idle=>{
                self.cursor=Cursor::Receiving(0);
            }
            Step::Event(Event::Ping|Event::Pong) if self.cursor==Cursor::Idle=>{
                outer.consume(||inner.io_clock(&mut sample))?;
            }
            _=>return Err(Denied::State),
        }
        Ok(false)
    }

    pub(super) fn take_screen(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<Option<zeroize::Zeroizing<Vec<u8>>>>{
        if self.phase!=Phase::ProbeReady || self.cursor!=Cursor::Idle{return Err(Denied::State);}
        let (anchor,pair,attachment)=(self.anchor,self.pair,self.attachment);
        let mut sample=||checked(&mut clock,anchor,pair,attachment,Phase::ProbeReady);
        let inner=self.inner.as_mut().ok_or(Denied::State)?;
        let outer=self.outer.as_mut().ok_or(Denied::State)?;
        outer.check(&mut||inner.io_clock(&mut sample))?;
        inner.take_screen(&mut sample)
    }

    pub(super) fn next_screen(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<()>{
        let result=(||{
            if self.phase!=Phase::ProbeReady || self.cursor!=Cursor::Idle{return Err(Denied::State);}
            let (anchor,pair,attachment)=(self.anchor,self.pair,self.attachment);
            let mut sample=||checked(&mut clock,anchor,pair,attachment,Phase::ProbeReady);
            let inner=self.inner.as_mut().ok_or(Denied::State)?;
            let outer=self.outer.as_mut().ok_or(Denied::State)?;
            outer.check(&mut||inner.io_clock(&mut sample))?;
            if !outer.data_output_idle(){return Err(Denied::State);}
            inner.next_screen(&mut sample)?;
            self.phase=Phase::Probing;
            Ok(())
        })();
        if result.is_err(){self.fail();}
        result
    }

    // The sole final local success path. The historical slot is
    // private and cannot activate any session or effect.
    pub(super) fn publish(&mut self,writer:&super::history::HistoryWriter,
        mut clock:impl FnMut()->Result<Clock>)->Result<()>{
        let result=(||{
            if self.phase!=Phase::ProbeReady || self.cursor!=Cursor::Idle{
                return Err(Denied::State);
            }
            let (anchor,pair,attachment)=(self.anchor,self.pair,self.attachment);
            let mut sample=||checked(&mut clock,anchor,pair,attachment,Phase::ProbeReady);
            let inner=self.inner.as_mut().ok_or(Denied::State)?;
            let outer=self.outer.as_mut().ok_or(Denied::State)?;
            outer.check(&mut||inner.io_clock(&mut sample))?;
            if !outer.data_output_idle(){return Err(Denied::State);}
            let (proof,window)=inner.take_local_proof(&mut sample)?;
            outer.publish(proof,window,writer,&self.time,||inner.io_clock(&mut sample))?;
            // Do not perform another authorization check after CAS;
            // historical post-check already happened under slot lock.
            self.phase=Phase::Published;
            Ok(())
        })();
        if result.is_err(){self.fail();}
        result
    }

    pub(super) fn retire(mut self)->Result<()>{
        self.fail();
        self.outer.take().ok_or(Denied::State)?.retire()
    }
}
impl Drop for DataDriver{fn drop(&mut self){self.fail();}}

#[cfg(test)]
mod tests{
    use super::*;
    fn at(base:Instant,ms:u64)->Clock{
        Clock{instant:base+Duration::from_millis(ms),biased:1_000_000+ms*10_000}
    }
    #[test]
    fn barrier_requires_actual_ticket_submission_and_exact_event(){
        assert_eq!(Phase::Upgrade.advance(Step::Event(Event::Upgraded)),Ok(Phase::TicketSending));
        assert!(Phase::Upgrade.advance(Step::Event(Event::Attached)).is_err());
        assert!(Phase::TicketSending.advance(Step::Event(Event::Attached)).is_err());
        assert_eq!(Phase::TicketSending.advance(Step::TicketSubmitted),Ok(Phase::Barrier));
        assert!(Phase::Barrier.advance(Step::Event(Event::Opaque)).is_err());
        assert!(Phase::Barrier.advance(Step::TicketSubmitted).is_err());
        assert_eq!(Phase::Barrier.advance(Step::Event(Event::Attached)),Ok(Phase::Attached));
        assert!(Phase::Attached.advance(Step::Event(Event::Attached)).is_err());
    }
    #[test]
    fn opaque_cursor_never_replays_or_acknowledges_an_unstaged_frame(){
        assert!(Cursor::Idle.submitted().is_err());
        assert!(Cursor::Receiving(0).submitted().is_err());
        assert_eq!(Cursor::Sending.submitted(),Ok(Cursor::Idle));
        let c=Cursor::Receiving(0).advanced(5,9).unwrap();
        assert_eq!(c,Cursor::Receiving(5));
        assert!(c.advanced(0,9).is_err());
        assert!(c.advanced(5,9).is_err());
        assert_eq!(c.advanced(4,9),Ok(Cursor::Idle));
        assert!(Cursor::Sending.advanced(1,1).is_err());
        assert!(Cursor::Receiving(usize::MAX).advanced(1,usize::MAX).is_err());
    }

    #[test]
    fn ticket_and_connect_bounds_are_not_restarted(){
        let base=Instant::now();
        let pair=Deadline::anchored(at(base,0),Duration::from_secs(6)).unwrap();
        let ticket=Deadline::anchored(at(base,100),Duration::from_secs(3)).unwrap();
        let start=at(base,600);
        let until=attach_until(start,pair,ticket).unwrap();
        assert!(until.live(at(base,3099)));
        assert!(!until.live(at(base,3100)));
        assert!(attach_until(at(base,3100),pair,ticket).is_err());
        assert!(checked(&mut||Ok(at(base,3100)),start,pair,until,Phase::TicketSending).is_err());
        assert!(checked(&mut||Ok(at(base,3100)),start,pair,until,Phase::Barrier).is_ok());
        assert!(checked(&mut||Ok(at(base,6000)),start,pair,until,Phase::Barrier).is_err());
    }
}
