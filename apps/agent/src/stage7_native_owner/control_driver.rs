//! Isolated actual v2 control socket driver. No live caller, UI command
//! entry, worker spawn or automatic reconnect. The caller must own the
//! trusted finite run, verified UTC/certificate policy and WTS monitor.
use super::{*, outer_tls::{Outer, Step}, websocket::{Event, Profile}, winsock::{Startup, Transport}};
use super::attach_exchange::AttachExchange;
use crate::{consent_control::{ConsentControl, Stage7Consent}, link::{ControlV2, TransportTicket}};
use ring::signature::Ed25519KeyPair;
use rustls::pki_types::CertificateDer;
use std::net::SocketAddr;
use zeroize::Zeroize;

const PROTOCOL: &str = "eloneal-consent-probe-v2";
const POLL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase { Upgrade, Challenge, ProofSending, Welcome, Ready, CommandSending, Ack, Terminal }

impl Phase {
    fn submitted(self) -> Result<Self> {
        match self {
            Self::ProofSending => Ok(Self::Welcome),
            Self::CommandSending => Ok(Self::Ack),
            _ => Err(Denied::State),
        }
    }
}

pub(super) enum DriverEvent<'a> {
    Progress,
    Idle,
    Authenticated,
    Accepted(Stage7Consent<'a>),
    Ticket(TransportTicket),
}

fn checked_clock(protocol: &mut ControlV2<'_>, clock: &mut impl FnMut() -> Result<Clock>) -> Result<Clock> {
    let now = clock()?;
    protocol.io_check(now).map_err(|_| Denied::State)?;
    Ok(now)
}

pub(super) fn configured_port(host: &str) -> Result<u16> {
    if !super::websocket::valid_authority(host) { return Err(Denied::State); }
    match host.split_once(':') {
        Some((_, port)) => port.parse().map_err(|_| Denied::State),
        None => Ok(443),
    }
}

pub(super) struct ControlDriver<'a> {
    protocol: ControlV2<'a>,
    outer: Option<Outer>,
    key: Ed25519KeyPair,
    phase: Phase,
    next_poll: Option<Deadline>,
    exchange:Arc<AttachExchange>,
    endpoint:Endpoint,
    failed_phase:Option<&'static str>,
}

// Copied only from the original control connection configuration.
pub(super) struct Endpoint{
    pub(super) host:String,
    pub(super) local:String,
    pub(super) address:SocketAddr,
    pub(super) roots:Vec<CertificateDer<'static>>,
    pub(super) time:Arc<Stage7Time>,
    pub(super) registry:Arc<Registry>,
    pub(super) startup:Arc<Startup>,
    pub(super) monitor:u64,
    pub(super) session:u32,
}
impl<'a> ControlDriver<'a> {
    // One synchronous literal-address connect. All setup uses the
    // independent control registry slot, not an Authority data lease.
    // No DNS lookup, alternate address, proxy, retry or v1 fallback.
    pub(super) fn connect(registry: &Arc<Registry>, monitor: u64, session: u32,
        startup: &Arc<Startup>, control: &'a ConsentControl, host: &str,
        expected_id: &str, address: SocketAddr, roots: Vec<CertificateDer<'static>>,
        time:Arc<Stage7Time>,key:Ed25519KeyPair,
        mut clock: impl FnMut() -> Result<Clock>) -> Result<Self> {
        if address.port() != configured_port(host)? || !time.matches_registry(registry) {
            return Err(Denied::State);
        }
        let checked=time.observe()?.clock();
        let start = clock()?;
        start.elapsed(checked)?;
        let owner = registry.reserve_control(monitor,session,start)?;
        let cell = Arc::clone(&owner.handle.cell);
        let mut raw = Transport::new(owner);
        let exchange=match AttachExchange::new(startup,Arc::clone(&cell)){
            Ok(slot)=>slot,
            Err(e)=>{raw.retire()?;return Err(e);}
        };
        let dns = host.split(':').next().ok_or(Denied::State)?;
        let mut protocol = match ControlV2::new(control,cell,dns,expected_id,start,registry.run_until) {
            Ok(p) => p,
            Err(_) => { raw.retire()?; return Err(Denied::State); }
        };
        // The exact read-only preflight key is moved into control.
        // No second local key load at socket creation.
        let connected = (|| {
            raw.connect(startup,address,|| checked_clock(&mut protocol,&mut clock))?;
            while !raw.connected() {
                raw.wait(|| checked_clock(&mut protocol,&mut clock))?;
            }
            checked_clock(&mut protocol,&mut clock)?;
            Ok(())
        })();
        if let Err(e) = connected {
            protocol.fail();
            raw.retire()?;
            return Err(e);
        }
        let endpoint=Endpoint{host:host.to_owned(),local:expected_id.to_owned(),address,
            roots:roots.clone(),time:Arc::clone(&time),registry:Arc::clone(registry),
            startup:Arc::clone(startup),monitor,session};
        let outer = Outer::new(raw,host,roots,time,Profile::Control)?;
        Ok(Self { protocol,outer:Some(outer),key,phase:Phase::Upgrade,next_poll:None,exchange,endpoint,failed_phase:None })
    }

    fn fail(&mut self) {
        self.phase=Phase::Terminal;
        self.protocol.fail();
        self.exchange.close();
        if let Some(outer)=self.outer.as_mut(){outer.fail();}
    }

    pub(super) fn attach_exchange(&self)->Arc<AttachExchange>{Arc::clone(&self.exchange)}

    pub(super) fn endpoint(&self)->&Endpoint{&self.endpoint}
    pub(super) fn pair_bounds(&mut self,cell:&Arc<Cell>,now:Clock)->Result<(Deadline,Clock)>{
        self.protocol.pair_bounds(cell,now).map_err(|_|Denied::State)
    }

    pub(super) fn prompt(&self,now:Clock)->Option<super::local_ingress::PromptView>{
        self.protocol.local_prompt(now)
    }

    pub(super) fn can_dispatch(&self) -> bool {
        self.phase == Phase::Ready && self.outer.as_ref().is_some_and(Outer::control_idle)
    }

    fn stage(&mut self, mut bytes: Vec<u8>, guard: Option<Arc<Cell>>,
        clock: &mut impl FnMut()->Result<Clock>) -> Result<()> {
        let result=(||{
            let protocol=&mut self.protocol;
            let outer=self.outer.as_mut().ok_or(Denied::State)?;
            if !outer.control_idle(){return Err(Denied::State);}
            match guard {
                Some(cell)=>outer.stage_guarded_message(&bytes,cell,||checked_clock(protocol,clock)),
                None=>outer.stage_message(&bytes,||checked_clock(protocol,clock)),
            }
        })();
        bytes.zeroize();
        result
    }

    // The future local input owner supplies an already entered action.
    // No attach command is accepted here. The normal IntentGate still
    // checks it; cancellation is separate from command processing.
    pub(super) fn ordinary(&mut self, input: Option<(&str,Instant)>,
        mut clock: impl FnMut()->Result<Clock>) -> Result<()> {
        let result=(||{
            if !self.can_dispatch(){return Err(Denied::State);}
            let sent=checked_clock(&mut self.protocol,&mut clock)?;
            let bytes=self.protocol.ordinary(input,sent).map_err(|_|Denied::State)?;
            self.next_poll=Some(Deadline::anchored(sent,POLL)?);
            self.stage(bytes,None,&mut clock)?;
            self.phase=Phase::CommandSending;
            Ok(())
        })();
        if result.is_err(){self.fail();}
        result
    }

    // Immediate dispatch on the serialized socket owner. The future
    // cross-worker slot must hand this permit over only when idle.
    fn attach(&mut self, permit: AttachPermit,
        mut clock: impl FnMut()->Result<Clock>) -> Result<()> {
        let result=(||{
            if !self.can_dispatch(){return Err(Denied::State);}
            let sent=checked_clock(&mut self.protocol,&mut clock)?;
            let bytes=self.protocol.attach(permit,sent).map_err(|_|Denied::State)?;
            let guard=self.protocol.attach_guard().ok_or(Denied::State)?;
            self.stage(bytes,Some(guard),&mut clock)?;
            self.phase=Phase::CommandSending;
            Ok(())
        })();
        if result.is_err(){self.fail();}
        result
    }

    pub(super) fn failed_phase(&self)->Option<&'static str>{self.failed_phase}

    pub(super) fn drive_once(&mut self, mut clock: impl FnMut()->Result<Clock>) -> Result<DriverEvent<'a>> {
        let result=self.drive_inner(&mut clock);
        if result.is_err(){
            self.failed_phase=Some(self.outer.as_ref().and_then(Outer::failed_phase).unwrap_or(match self.phase{
                Phase::Upgrade=>"control_upgrade",
                Phase::Challenge=>"control_challenge",
                Phase::ProofSending=>"control_proof",
                Phase::Welcome=>"control_welcome",
                Phase::Ready|Phase::CommandSending|Phase::Ack=>"control_command",
                Phase::Terminal=>"control_consent",
            }));
            self.fail();
        }
        result
    }

    // One bounded transport step or wait. The caller can inspect its
    // local action/attach slot between steps. No background I/O owner.
    fn drive_inner(&mut self, clock:&mut impl FnMut()->Result<Clock>) -> Result<DriverEvent<'a>> {
        let now=checked_clock(&mut self.protocol,clock)?;
        let idle=self.can_dispatch();
        if idle {
            if let Some(permit)=self.exchange.take_pending(now)?{
                self.attach(permit,&mut *clock)?;
                return Ok(DriverEvent::Progress);
            }
            if self.next_poll.is_some_and(|d| !d.live(now)){
                self.ordinary(None,&mut *clock)?;
                return Ok(DriverEvent::Progress);
            }
        }
        let protocol=&mut self.protocol;
        let outer=self.outer.as_mut().ok_or(Denied::State)?;
        match outer.step(||checked_clock(protocol,clock))? {
            Step::Progress=>Ok(DriverEvent::Progress),
            Step::Wait=>{
                outer.wait_command(idle.then(||self.exchange.command_wake()),||checked_clock(protocol,clock))?;
                Ok(DriverEvent::Idle)
            }
            Step::TicketSubmitted=>Err(Denied::State),
            Step::MessageSubmitted=>{
                let now=checked_clock(protocol,clock)?;
                let next=self.phase.submitted()?;
                match self.phase {
                    Phase::ProofSending=>protocol.proof_submitted(now),
                    Phase::CommandSending=>protocol.submitted(now),
                    _=>return Err(Denied::State),
                }.map_err(|_|Denied::State)?;
                self.phase=next;
                Ok(DriverEvent::Progress)
            }
            Step::Event(Event::Upgraded)=>{
                if self.phase!=Phase::Upgrade{return Err(Denied::State);}
                outer.consume(||checked_clock(protocol,clock))?;
                let now=checked_clock(protocol,clock)?;
                protocol.upgraded(PROTOCOL,now).map_err(|_|Denied::State)?;
                self.phase=Phase::Challenge;
                Ok(DriverEvent::Progress)
            }
            Step::Event(Event::Ping|Event::Pong)=>{
                outer.consume(||checked_clock(protocol,clock))?;
                Ok(DriverEvent::Progress)
            }
            Step::Event(Event::Text)=>{
                let body=outer.payload(||checked_clock(protocol,clock))?;
                let now=checked_clock(protocol,clock)?;
                let mut proof=None;
                let event=match self.phase {
                    Phase::Challenge=>{
                        proof=Some(protocol.proof(body,&self.key,now).map_err(|_|Denied::State)?);
                        self.next_poll=Some(Deadline::anchored(now,POLL)?);
                        self.phase=Phase::ProofSending;
                        DriverEvent::Progress
                    }
                    Phase::Welcome=>{
                        protocol.welcome(body,now).map_err(|_|Denied::State)?;
                        self.phase=Phase::Ready;
                        DriverEvent::Authenticated
                    }
                    Phase::Ack=>{
                        let (consent,ticket)=protocol.ack(body,now).map_err(|_|Denied::State)?;
                        self.phase=Phase::Ready;
                        match (consent,ticket) {
                            (Some(c),None)=>DriverEvent::Accepted(c),
                            (None,Some(t))=>DriverEvent::Ticket(t),
                            (None,None)=>DriverEvent::Progress,
                            _=>return Err(Denied::State),
                        }
                    }
                    _=>return Err(Denied::State),
                };
                outer.consume(||checked_clock(protocol,clock))?;
                if let Some(mut bytes)=proof {
                    let result=if outer.control_idle(){
                        outer.stage_message(&bytes,||checked_clock(protocol,clock))
                    }else{Err(Denied::State)};
                    bytes.zeroize();
                    result?;
                }
                // A validated reply is still private until consumption and
                // the latest native sample succeed. A late token/guard
                // drops and cancels rather than reaching the next owner.
                let completed=checked_clock(protocol,clock)?;
                match &event {
                    DriverEvent::Accepted(consent) if !consent.live(completed.instant)=>return Err(Denied::State),
                    DriverEvent::Ticket(ticket) if !ticket.handoff_live(completed)=>return Err(Denied::State),
                    _=>{},
                }
                match event{
                    DriverEvent::Ticket(ticket)=>{
                        self.exchange.deliver(ticket,completed)?;
                        Ok(DriverEvent::Progress)
                    }
                    other=>Ok(other),
                }
            }
            Step::Event(_)=>Err(Denied::State),
        }
    }

    pub(super) fn retire(mut self)->Result<()> {
        self.fail();
        self.outer.take().ok_or(Denied::State)?.retire()
    }
}

impl Drop for ControlDriver<'_> {
    fn drop(&mut self){self.fail();}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_proof_and_command_output_can_advance_submission() {
        assert_eq!(Phase::ProofSending.submitted(),Ok(Phase::Welcome));
        assert_eq!(Phase::CommandSending.submitted(),Ok(Phase::Ack));
        for p in [Phase::Upgrade,Phase::Challenge,Phase::Welcome,Phase::Ready,Phase::Ack,Phase::Terminal] {
            assert!(p.submitted().is_err());
        }
    }

    #[test]
    fn configured_port_is_exact_and_no_url_fallback() {
        assert_eq!(configured_port("relay.test"),Ok(443));
        assert_eq!(configured_port("relay.test:43871"),Ok(43871));
        for host in ["relay.test:0","relay.test:0443","https://relay.test","127.0.0.1","relay.test:65536"] {
            assert!(configured_port(host).is_err());
        }
    }
}
