//! Isolated outer TLS/WebSocket transport. No live caller; no inner
//! TLS or remote effects. The future local admission owner must supply
//! actual UTC/intent/routing checks on every clock callback.
use super::{Cell, Clock, Denied, Result, Submission, Stage7Time, TimedServer, CertWindow, PREFIX_MAX};
use super::websocket::{self, Client, Event, Output, Profile};
use super::winsock::{SendProgress, Transport, Wake};
use rustls::{ClientConfig, ClientConnection, HandshakeKind, ProtocolVersion};
use rustls::pki_types::{CertificateDer,ServerName};
use std::{io::{self, Read, Write}, sync::Arc};
use zeroize::Zeroize;

const RECORD_MAX: usize = 16645;
const OUTER_BYTES: usize = 2*1024*1024;
const OUTER_RECORDS: usize = 4096;
const PLAIN_CHUNK: usize = 4096;

fn config(verifier:Arc<TimedServer>) -> Result<Arc<ClientConfig>> {
    let mut cfg=ClientConfig::builder_with_details(Arc::new(rustls::crypto::ring::default_provider()),verifier.tls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13]).map_err(|_|Denied::Io)?
        .dangerous().with_custom_certificate_verifier(verifier).with_no_client_auth();
    cfg.resumption=rustls::client::Resumption::disabled();
    cfg.enable_early_data=false;
    cfg.alpn_protocols=vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

fn tls_ready(tls: &ClientConnection) -> bool {
    !tls.is_handshaking() &&
        tls.protocol_version()==Some(ProtocolVersion::TLSv1_3) &&
        matches!(tls.handshake_kind(),Some(HandshakeKind::Full|HandshakeKind::FullWithHelloRetryRequest)) &&
        matches!(tls.alpn_protocol(),None|Some(b"http/1.1")) &&
        tls.peer_certificates().is_some_and(|v| !v.is_empty())
}

// Fixed complete record boundary, before input enters rustls.
// Limit outer records separately from the inner TLS probe budget.
fn record_total(h: &[u8]) -> Result<usize> {
    if h.len()!=5 || !matches!(h[0],20|21|22|23) || h[1..3]!=[3,3] {
        return Err(Denied::Io);
    }
    let n=usize::from(u16::from_be_bytes([h[3],h[4]]));
    if n==0 || n>RECORD_MAX-5 { return Err(Denied::Io); }
    Ok(n+5)
}

struct Record {
    bytes: Box<[u8;RECORD_MAX]>,
    used: usize,
    target: usize,
    records: usize,
    charged: usize,
    stream: bool,
    window: Option<std::time::Instant>,
}
impl Record {
    fn new()->Self {Self{bytes:Box::new([0;RECORD_MAX]),used:0,target:5,records:0,charged:0,stream:false,window:None}}
    fn advance(&mut self,n:usize)->Result<bool>{
        if n==0 || n>self.target-self.used {return Err(Denied::Io);}
        self.used+=n;
        if self.used==5 && self.target==5 {
            let total=record_total(&self.bytes[..5])?;
            let (records,bytes)=if self.stream{
                let now=std::time::Instant::now();
                if self.window.is_none_or(|t|now.duration_since(t)>=std::time::Duration::from_secs(1)){
                    self.window=Some(now);self.records=0;self.charged=0;
                }
                (32768,32*1024*1024)
            }else{(OUTER_RECORDS,OUTER_BYTES)};
            self.records=self.records.checked_add(1).filter(|v|*v<=records).ok_or(Denied::Io)?;
            self.charged=self.charged.checked_add(total).filter(|v|*v<=bytes).ok_or(Denied::Io)?;
            self.target=total;
        }
        Ok(self.used==self.target)
    }
    fn reset(&mut self){self.bytes[..self.used].zeroize();self.used=0;self.target=5;}
}
impl Drop for Record {fn drop(&mut self){self.bytes[..].zeroize();}}

// rustls write_tls drains only the prefix copied here. It is not a
// socket submission. No TLS output is regenerated or retried after
// a failed/ambiguous raw send.
struct Prefix { bytes:[u8;PREFIX_MAX], used:usize }
impl Prefix {fn new()->Self{Self{bytes:[0;PREFIX_MAX],used:0}}}
impl Write for Prefix {
    fn write(&mut self,b:&[u8])->io::Result<usize>{
        let n=b.len().min(PREFIX_MAX-self.used);
        if n==0 && !b.is_empty(){return Err(io::ErrorKind::WouldBlock.into());}
        self.bytes[self.used..self.used+n].copy_from_slice(&b[..n]);self.used+=n;Ok(n)
    }
    fn flush(&mut self)->io::Result<()> {Ok(())}
}
impl Drop for Prefix {fn drop(&mut self){self.bytes.zeroize();}}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) enum Step { Progress, Wait, MessageSubmitted, TicketSubmitted, Event(Event) }

fn output_drained(offset:usize,total:usize,tls_pending:bool,raw_pending:bool)->bool {
    total!=0 && offset==total && !tls_pending && !raw_pending
}

// One synchronous owner and one TLS object. Neither can be replaced
// while pending output remains. All waits use the original deadline.
pub(super) struct Outer {
    raw: Option<Transport>,
    send_guard: Option<Arc<Cell>>,
    tls: ClientConnection,
    verifier:Arc<TimedServer>,
    ws: Client,
    verified: bool,
    terminal: bool,
    raw_pending: bool,
    plaintext_offset: usize,
    tx_charged: usize,
    tx_window: Option<std::time::Instant>,
    streaming: bool,
    record: Record,
    plain: [u8;PLAIN_CHUNK],
    plain_start: usize,
    plain_end: usize,
    event: Option<Event>,
    step_phase: &'static str,
    failed_phase: Option<&'static str>,
}

impl Outer {
    pub(super) fn new(raw:Transport,host:&str,roots:Vec<CertificateDer<'static>>,
        time:Arc<Stage7Time>,profile:Profile)->Result<Self>{
        let prepared = (|| {
            if !raw.connected() || raw.has_pending_wire() || !websocket::valid_authority(host) {return Err(Denied::State);}
            let dns=host.split(':').next().ok_or(Denied::State)?;
            let name=ServerName::try_from(dns.to_owned()).map_err(|_|Denied::State)?;
            let verifier=TimedServer::new(time,roots,None)?;
            let mut tls=ClientConnection::new(config(Arc::clone(&verifier))?,name).map_err(|_|Denied::Io)?;
            tls.set_buffer_limit(Some(128*1024));
            Ok((tls,verifier, Client::new(profile,host)?))
        })();
        let (tls,verifier,ws) = match prepared {
            Ok(pair) => pair,
            Err(error) => { raw.retire()?; return Err(error); }
        };
        Ok(Self{raw:Some(raw),send_guard:None,tls,verifier,ws,verified:false,terminal:false,
            raw_pending:false,plaintext_offset:0,tx_charged:0,tx_window:None,streaming:false,record:Record::new(),
            plain:[0;PLAIN_CHUNK],plain_start:0,plain_end:0,event:None,
            step_phase:"outer_check",failed_phase:None})
    }

    pub(super) fn fail(&mut self){
        if let Some(cell)=self.send_guard.take(){cell.cancel();}
        self.terminal=true;self.event=None;self.ws.fail();self.plain.zeroize();
        self.record.reset();
        if let Some(raw)=self.raw.as_mut(){raw.fail();}
    }

    // Check the actual TLS verification interval at each raw I/O
    // observation; the caller still enforces protocol/intent/routing.
    fn timed_clock(verifier:&TimedServer,require_peer:bool,
        clock:&mut impl FnMut()->Result<Clock>)->Result<Clock>{
        let earlier=clock()?;
        let now=verifier.check(require_peer)?;
        now.elapsed(earlier)?;
        Ok(now)
    }

    pub(super) fn check(&mut self,clock:&mut impl FnMut()->Result<Clock>)->Result<()>{
        if self.terminal || self.send_guard.as_ref().is_some_and(|c| c.cancelled()) {return Err(Denied::State);}
        let now=Self::timed_clock(&self.verifier,self.verified,clock)?;
        self.raw.as_mut().ok_or(Denied::State)?.check_live(now)
    }

    pub(super) fn failed_phase(&self)->Option<&'static str>{self.failed_phase}

    pub(super) fn step(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<Step>{
        let result=self.step_inner(&mut clock);
        if result.is_err(){self.failed_phase=Some(self.step_phase);self.fail();}
        result
    }

    fn step_inner(&mut self,clock:&mut impl FnMut()->Result<Clock>)->Result<Step>{
        self.step_phase="outer_check";
        self.check(clock)?;
        if self.event.is_some() || self.raw.as_ref().ok_or(Denied::State)?.has_pending_wire()!=self.raw_pending {
            return Err(Denied::State);
        }
        if self.raw_pending {
            self.step_phase="outer_tcp_write";
            match self.raw.as_mut().ok_or(Denied::State)?.send_step(self.send_guard.as_ref(),||
                Self::timed_clock(&self.verifier,self.verified,clock))? {
                SendProgress::WouldBlock=>return Ok(Step::Wait),
                SendProgress::Pending=>return Ok(Step::Progress),
                SendProgress::Complete=>self.raw_pending=false,
            }
            return Ok(Step::Progress);
        }
        if self.tls.wants_write(){
            self.step_phase="outer_tls_output";
            let mut prefix=Prefix::new();
            let n=self.tls.write_tls(&mut prefix).map_err(|_|Denied::Io)?;
            if n==0 || n!=prefix.used{return Err(Denied::Io);}
            let max=if self.streaming{
                let now=std::time::Instant::now();
                if self.tx_window.is_none_or(|t|now.duration_since(t)>=std::time::Duration::from_secs(1)){
                    self.tx_window=Some(now);self.tx_charged=0;
                }
                32*1024*1024
            }else{OUTER_BYTES};
            self.tx_charged=self.tx_charged.checked_add(n).filter(|v|*v<=max).ok_or(Denied::Io)?;
            self.check(clock)?;
            self.raw.as_mut().ok_or(Denied::State)?.stage(&prefix.bytes[..n])?;
            self.raw_pending=true;
            return Ok(Step::Progress);
        }
        // Handshake output (including Finished) is fully submitted
        // before any HTTP upgrade plaintext can enter rustls.
        if !self.verified && !self.tls.is_handshaking(){
            self.step_phase="outer_tls_verify";
            if !tls_ready(&self.tls){return Err(Denied::Io);}
            self.verifier.check(true)?;
            self.check(clock)?;
            self.verified=true;
        }
        if self.verified {
            if let Some(out)=self.ws.pending(){
                self.step_phase="outer_ws_write";
                if self.plaintext_offset>out.len(){return Err(Denied::State);}
                if output_drained(self.plaintext_offset,out.len(),self.tls.wants_write(),self.raw_pending){
                    // No raw pending or rustls pending ciphertext here.
                    self.check(clock)?;
                    if self.raw.as_ref().ok_or(Denied::State)?.has_pending_wire(){return Err(Denied::State);}
                    let kind=self.ws.pending_kind().ok_or(Denied::State)?;
                    self.ws.complete_output(true)?;
                    self.check(clock)?;
                    self.plaintext_offset=0;
                    match kind {
                        Output::Frame => { self.send_guard=None; return Ok(Step::MessageSubmitted); }
                        Output::Ticket => return Ok(Step::TicketSubmitted),
                        Output::Upgrade|Output::Pong => {},
                    }
                }else{
                    let end=out.len().min(self.plaintext_offset+PLAIN_CHUNK);
                    let part=&out[self.plaintext_offset..end];
                    let n=self.tls.writer().write(part).map_err(|_|Denied::Io)?;
                    if n==0 || n>part.len() || !self.tls.wants_write(){return Err(Denied::Io);}
                    self.plaintext_offset+=n;
                }
                return Ok(Step::Progress);
            }
            if self.plain_start<self.plain_end{
                self.step_phase="outer_ws_parse";
                let (n,event)=self.ws.feed(&self.plain[self.plain_start..self.plain_end])?;
                if n==0 || n>self.plain_end-self.plain_start{return Err(Denied::Io);}
                self.plain[self.plain_start..self.plain_start+n].zeroize();
                self.plain_start+=n;
                self.check(clock)?;
                if event==Some(Event::Closed){return Err(Denied::Io);}
                if let Some(e)=event{self.event=Some(e);return Ok(Step::Event(e));}
                return Ok(Step::Progress);
            }
            self.step_phase="outer_tls_plain";
            match self.tls.reader().read(&mut self.plain){
                Ok(0)=>return Err(Denied::Io),
                Ok(n)=>{self.plain_start=0;self.plain_end=n;return Ok(Step::Progress);}
                Err(e) if e.kind()==io::ErrorKind::WouldBlock=>{},
                Err(_)=>return Err(Denied::Io),
            }
        }
        self.step_phase="outer_tcp_read";
        if !self.tls.wants_read(){return Err(Denied::Io);}
        let end=self.record.target.min(self.record.used+PREFIX_MAX);
        let raw=self.raw.as_mut().ok_or(Denied::State)?;
        match raw.recv_step(&mut self.record.bytes[self.record.used..end],||
            Self::timed_clock(&self.verifier,self.verified,clock))?{
            Submission::WouldBlock=>Ok(Step::Wait),
            Submission::Accepted(n)=>{
                self.step_phase="outer_tls_record";
                if self.record.advance(n)?{
                    let mut input=&self.record.bytes[..self.record.used];
                    while !input.is_empty(){
                        let old=input.len();
                        let count=self.tls.read_tls(&mut input).map_err(|_|Denied::Io)?;
                        if count==0 || old-input.len()!=count{return Err(Denied::Io);}
                        self.step_phase="outer_tls_process";
                        let state=self.tls.process_new_packets().map_err(|_|Denied::Io)?;
                        if state.peer_has_closed(){return Err(Denied::Io);}
                        // No application data before complete handshake.
                        if self.tls.is_handshaking() && state.plaintext_bytes_to_read()!=0{return Err(Denied::Io);}
                    }
                    self.record.reset();
                    self.check(clock)?;
                }
                Ok(Step::Progress)
            }
        }
    }

    // Only invoke after Step::Wait. Wake never establishes permission.
    pub(super) fn wait(&mut self,clock:impl FnMut()->Result<Clock>)->Result<()>{
        self.wait_command(None,clock)
    }

    pub(super) fn wait_command(&mut self,command:Option<&Wake>,mut clock:impl FnMut()->Result<Clock>)->Result<()>{
        let result=(||{self.check(&mut clock)?;self.raw.as_mut().ok_or(Denied::State)?.wait_command(command,||Self::timed_clock(&self.verifier,self.verified,&mut clock))?;Ok(())})();
        if result.is_err(){self.failed_phase=Some("outer_tcp_wait");self.fail();}
        result
    }

    pub(super) fn payload(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<&[u8]>{
        if self.check(&mut clock).is_err() || self.event.is_none(){self.fail();return Err(Denied::State);}
        self.ws.payload().ok_or(Denied::State)
    }

    pub(super) fn consume(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<()>{
        let result=(||{self.check(&mut clock)?;self.event.take().ok_or(Denied::State)?;
            self.ws.consume_event()?;self.check(&mut clock)})();
        if result.is_err(){self.fail();}
        result
    }

    pub(super) fn stage_bound_ticket(&mut self,ticket:crate::link::TransportTicket,
        request:&[u8;32],role:bool,mut clock:impl FnMut()->Result<Clock>)->Result<()>{
        let result=(||{
            self.check(&mut clock)?;
            if !self.verified || self.event.is_some() || self.plain_start!=self.plain_end ||
                !self.tls.wants_read() || self.raw_pending || self.tls.wants_write(){
                return Err(Denied::State);
            }
            let now=clock()?;
            let token=self.raw.as_mut().ok_or(Denied::State)?.redeem_ticket(ticket,request,role,now)?;
            self.stage_ticket(*token,&mut clock)
        })();
        if result.is_err(){self.fail();}
        result
    }

    fn stage_ticket(&mut self,mut token:[u8;32],mut clock:impl FnMut()->Result<Clock>)->Result<()>{
        let result=(||{self.check(&mut clock)?;if !self.verified || self.event.is_some(){return Err(Denied::State);}
            self.ws.stage_ticket(token)?;self.check(&mut clock)})();
        token.zeroize();
        if result.is_err(){self.fail();}
        result
    }

    // No previously buffered text, partial frame or pending ciphertext
    // may be relabelled as a reply to a not-yet-submitted control command.
    pub(super) fn control_idle(&self) -> bool {
        self.verified && !self.terminal && self.event.is_none() &&
            self.send_guard.is_none() && !self.raw_pending && !self.tls.wants_write() &&
            self.tls.wants_read() && self.plain_start == self.plain_end &&
            self.record.used == 0 && self.ws.control_idle() &&
            self.raw.as_ref().is_some_and(|r| !r.has_pending_wire())
    }

    // Data phase uses only private fixed inner ciphertext prefixes.
    // Consume already buffered inbound bytes before staging; never
    // reclassify an observed earlier frame as a later flight.
    pub(super) fn enable_stream(&mut self)->Result<()>{
        if !self.data_output_idle(){return Err(Denied::State);}
        self.ws.enable_stream()?;self.record.stream=true;self.streaming=true;Ok(())
    }

    pub(super) fn data_output_idle(&self)->bool{
        self.verified && !self.terminal && self.event.is_none() &&
            self.send_guard.is_none() && !self.raw_pending && !self.tls.wants_write() &&
            self.tls.wants_read() && self.plaintext_offset==0 &&
            self.plain_start==self.plain_end &&
            self.record.used==0 && self.ws.data_output_idle() &&
            self.raw.as_ref().is_some_and(|r|!r.has_pending_wire())
    }

    pub(super) fn stage_inner_prefix(&mut self,body:&[u8],mut clock:impl FnMut()->Result<Clock>)->Result<()>{
        if !self.data_output_idle() || body.is_empty() || body.len()>PREFIX_MAX{
            self.fail();return Err(Denied::State);
        }
        self.stage_message(body,&mut clock)
    }

    pub(super) fn stage_guarded_message(&mut self, body:&[u8], guard:Arc<Cell>,
        mut clock:impl FnMut()->Result<Clock>)->Result<()>{
        let result=(||{
            if !self.control_idle() || guard.cancelled(){return Err(Denied::State);}
            self.stage_message(body,&mut clock)?;
            self.send_guard=Some(Arc::clone(&guard));
            self.check(&mut clock)
        })();
        if result.is_err(){guard.cancel();self.fail();}
        result
    }

    pub(super) fn stage_message(&mut self,body:&[u8],mut clock:impl FnMut()->Result<Clock>)->Result<()>{
        let result=(||{self.check(&mut clock)?;if !self.verified || self.event.is_some(){return Err(Denied::State);}
            self.ws.stage_message(body)?;self.check(&mut clock)})();
        if result.is_err(){self.fail();}
        result
    }

    // Close protocol output by moving the actual socket owner into
    // Pending/Published. No generic historical record input.
    pub(super) fn publish(&mut self,proof:super::inner_tls::LocalProof,
        inner_window:CertWindow,writer:&super::history::HistoryWriter,
        time:&Arc<Stage7Time>,mut clock:impl FnMut()->Result<Clock>)->Result<()>{
        let result=(||{
            if !self.data_output_idle() || !self.verifier.matches_time(time){
                return Err(Denied::State);
            }
            let window=inner_window.intersect(self.verifier.verified_window()?)?;
            let verifier=&self.verifier;
            self.raw.as_mut().ok_or(Denied::State)?.publish(proof,writer,
                ||Self::timed_clock(verifier,true,&mut clock),
                ||time.publication_clock(window))
        })();
        if result.is_err(){self.fail();}
        result
    }

    pub(super) fn retire(mut self)->Result<()>{
        self.fail();
        self.raw.take().ok_or(Denied::State)?.retire()
    }
}
impl Drop for Outer {fn drop(&mut self){self.fail();}}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn record_header_limits(){
        assert_eq!(record_total(&[23,3,3,0x41,0]),Ok(RECORD_MAX));
        for h in [[23,3,3,0x41,1],[23,3,3,0,0],[23,3,1,0,1],[24,3,3,0,1]]{
            assert!(record_total(&h).is_err());
        }
    }
    #[test]
    fn charges_record_before_body_and_retains_budget(){
        let mut r=Record::new();
        r.bytes[..5].copy_from_slice(&[23,3,3,0,4]);
        assert!(!r.advance(2).unwrap());assert!(!r.advance(3).unwrap());
        assert_eq!(r.charged,9);assert_eq!(r.records,1);
        assert!(r.advance(4).unwrap());r.reset();
        assert_eq!(r.charged,9);assert_eq!(r.records,1);
        r.records=OUTER_RECORDS;r.bytes[..5].copy_from_slice(&[23,3,3,0,1]);
        assert!(r.advance(5).is_err());
    }
    #[test]
    fn prefix_writer_never_consumes_more_than_capacity(){
        let mut p=Prefix::new();
        assert_eq!(p.write(&[7;PREFIX_MAX+1]).unwrap(),PREFIX_MAX);
        assert_eq!(p.used,PREFIX_MAX);assert!(p.write(b"x").is_err());
    }
    #[test]
    fn output_completion_requires_all_layers_drained(){
        assert!(!output_drained(10,20,false,false));
        assert!(!output_drained(20,20,true,false));
        assert!(!output_drained(20,20,false,true));
        assert!(!output_drained(0,0,false,false));
        assert!(output_drained(20,20,false,false));
    }
    // Root admission is now performed by TimedServer, with actual
    // independent UTC evidence, before the TLS object is constructed.
}
