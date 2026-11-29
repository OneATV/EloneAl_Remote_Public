//! Private Stage 7 WebSocket plaintext adapter, above independently
//! verified outer TLS. No socket opening, automatic fallback or live
//! caller. The sole TLS driver must report complete wire submission,
//! not merely acceptance by its TLS plaintext writer.
use super::{Denied, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ring::{digest, rand::{SecureRandom, SystemRandom}};
use zeroize::Zeroize;

const MAX: usize = 32768;
const CONTROL_MAX: usize = 2048;
const UPGRADE_MAX: usize = 512;
const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const TEXT: u8 = 1;
const BINARY: u8 = 2;
const CLOSE: u8 = 8;
const PING: u8 = 9;
const PONG: u8 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Profile { Control, Data }
impl Profile {
    fn path(self) -> &'static str {
        match self { Self::Control => "/v1/devices/connect", Self::Data => "/v1/probe/data" }
    }
    fn protocol(self) -> &'static str {
        match self { Self::Control => "eloneal-consent-probe-v2", Self::Data => "eloneal-probe-data-v1" }
    }
    fn opcode(self) -> u8 { if self == Self::Control { TEXT } else { BINARY } }
    fn max(self) -> usize { if self == Self::Control { CONTROL_MAX } else { MAX } }
    fn byte_max(self) -> usize { if self == Self::Control { 512*1024 } else { 640*1024 } }
}

// Configured HTTP authority, not input from the network. Require
// ASCII DNS labels and an optional canonical decimal nonzero port.
// TLS must verify the independently configured DNS name, not the
// selected literal connection address. No IP/URL/userinfo fallback.
pub(super) fn valid_authority(host: &str) -> bool {
    let (name, port) = match host.split_once(':') {
        Some((n,p)) => (n,Some(p)),
        None => (host,None),
    };
    if name.is_empty() || name.len()>253 || name.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    if let Some(p)=port {
        if p.is_empty() || p.len()>5 || p.starts_with('0') ||
            !p.bytes().all(|b| b.is_ascii_digit()) ||
            p.parse::<u16>().ok().filter(|v| *v!=0).is_none() { return false; }
    }
    name.split('.').all(|label| !label.is_empty() && label.len()<=63 &&
        !label.starts_with('-') && !label.ends_with('-') &&
        label.bytes().all(|b| b.is_ascii_alphanumeric() || b==b'-'))
}

fn upgrade(profile: Profile, host: &str, raw: [u8;16]) -> Result<(String,String)> {
    if !valid_authority(host) || raw==[0;16] { return Err(Denied::State); }
    let key=STANDARD.encode(raw);
    let request=format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Protocol: {}\r\n\r\n",
        profile.path(),host,key,profile.protocol());
    // RFC6455 public transform ONLY. Outer TLS authenticates Relay.
    let accept=STANDARD.encode(digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY,
        format!("{key}{GUID}").as_bytes()).as_ref());
    // The isolated Go candidate emits this exact narrow response.
    // Reject all alternative status/header shapes, extensions,
    // duplicate fields, redirects and protocol substitutions.
    let expected=format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: {}\r\n\r\n",profile.protocol());
    if request.len()>UPGRADE_MAX || expected.len()>UPGRADE_MAX { return Err(Denied::State); }
    Ok((request,expected))
}

#[derive(Default)]
struct Budget { data: u16, service: u8, bytes: usize, stream: bool, window: Option<std::time::Instant> }
impl Budget {
    fn charge(&mut self, p: Profile, service: bool, n: usize, count: bool) -> Result<()> {
        let (frames,services,bytes)=if self.stream && p==Profile::Data{
            let now=std::time::Instant::now();
            if self.window.is_none_or(|t|now.duration_since(t)>=std::time::Duration::from_secs(1)){
                self.window=Some(now);self.data=0;self.service=0;self.bytes=0;
            }
            (8192,128,16*1024*1024)
        }else{(256,16,p.byte_max())};
        if service {
            if self.service>=services || n>125 { return Err(Denied::Io); }
            self.service+=1;
        } else {
            if self.data>=frames { return Err(Denied::Io); }
            self.data+=1;
            if count {
                self.bytes=self.bytes.checked_add(n).filter(|b| *b<=bytes).ok_or(Denied::Io)?;
            }
        }
        Ok(())
    }
}

fn valid_close(body: &[u8]) -> bool {
    if body.is_empty() { return true; }
    if body.len()<2 || body.len()>125 { return false; }
    let code=u16::from_be_bytes([body[0],body[1]]);
    (matches!(code,1000|1001|1002|1003|1007|1008|1009|1011|1012|1013|1014) ||
        (3000..=4999).contains(&code)) && std::str::from_utf8(&body[2..]).is_ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Event { Upgraded, Attached, Text, Opaque, Ping, Pong, Closed }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State { UpgradePending, UpgradeRead, TicketReady, TicketPending, AwaitAck, Active, Terminal }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Output { Upgrade, Ticket, Frame, Pong }
#[derive(Clone, Copy)]
struct Header { opcode:u8, fin:bool, n:usize, read:usize }

// One receive message and a separate fixed service scratch. Headers
// are incrementally read before any payload copy. No allocation based
// on a declared length, no application queue, no implicit pong.
pub(super) struct Client {
    profile: Profile,
    state: State,
    tx: Box<[u8]>,
    tx_len: usize,
    output: Option<Output>,
    expected: Box<[u8]>,
    upgrade_read: usize,
    rx: Box<[u8]>,
    service: [u8;125],
    header: [u8;4],
    header_used: usize,
    frame: Option<Header>,
    used: usize,
    fragments: u8,
    event: Option<Event>,
    event_len: usize,
    ingress: Budget,
    egress: Budget,
}

impl Client {
    pub(super) fn new(profile: Profile, host: &str) -> Result<Self> {
        let mut raw=[0;16];
        SystemRandom::new().fill(&mut raw).map_err(|_|Denied::Io)?;
        Self::with_key(profile,host,raw)
    }
    fn with_key(profile: Profile, host: &str, raw:[u8;16]) -> Result<Self> {
        let (request,expected)=upgrade(profile,host,raw)?;
        let mut tx=vec![0; profile.max()+8].into_boxed_slice();
        tx[..request.len()].copy_from_slice(request.as_bytes());
        Ok(Self {
            profile,state:State::UpgradePending,tx,tx_len:request.len(),
            output:Some(Output::Upgrade),expected:expected.into_bytes().into_boxed_slice(),upgrade_read:0,
            rx:vec![0;profile.max()].into_boxed_slice(),service:[0;125],header:[0;4],header_used:0,
            frame:None,used:0,fragments:0,event:None,event_len:0,
            ingress:Budget::default(),egress:Budget::default(),
        })
    }

    pub(super) fn fail(&mut self) {
        self.state=State::Terminal;
        self.output=None;
        self.tx_len=0;
        self.tx.as_mut().zeroize();
        self.rx.as_mut().zeroize();
        self.service.zeroize();
        self.expected.as_mut().zeroize();
        self.header.zeroize();
        self.header_used=0;
        self.used=0;
        self.fragments=0;
        self.frame=None;
        self.event=None;
        self.event_len=0;
    }

    // Borrowed unchanged bytes for the single outer TLS writer.
    // The caller must maintain its own TLS plaintext/ciphertext cursor.
    pub(super) fn pending(&self) -> Option<&[u8]> {
        self.output.map(|_| &self.tx[..self.tx_len])
    }

    pub(super) fn pending_kind(&self) -> Option<Output> { self.output }

    pub(super) fn control_idle(&self) -> bool {
        self.profile == Profile::Control && self.state == State::Active &&
            self.output.is_none() && self.event.is_none() && self.header_used == 0 &&
            self.frame.is_none() && self.used == 0 && self.fragments == 0
    }

    pub(super) fn enable_stream(&mut self)->Result<()>{
        if !self.data_output_idle(){return Err(Denied::State);}
        self.ingress.stream=true;self.egress.stream=true;
        Ok(())
    }

    pub(super) fn data_output_idle(&self)->bool{
        self.profile==Profile::Data && self.state==State::Active &&
            self.output.is_none() && self.event.is_none() &&
            self.header_used==0 && self.frame.is_none() && self.used==0 && self.fragments==0
    }

    // Only after complete ciphertext submission to the actual guarded
    // raw owner. The boolean is NOT standalone proof of submission;
    // no live caller is admitted until that boundary is connected.
    pub(super) fn complete_output(&mut self, success: bool) -> Result<()> {
        let result=(|| {
            if !success || self.state==State::Terminal { return Err(Denied::Io); }
            let out=self.output.take().ok_or(Denied::State)?;
            match (out,self.state) {
                (Output::Upgrade,State::UpgradePending)=>self.state=State::UpgradeRead,
                (Output::Ticket,State::TicketPending)=>self.state=State::AwaitAck,
                (Output::Frame,State::Active)=>{},
                (Output::Pong,State::Active|State::AwaitAck|State::TicketReady)=>{},
                _=>return Err(Denied::State),
            }
            self.tx[..self.tx_len].zeroize();
            self.tx_len=0;
            Ok(())
        })();
        if result.is_err() { self.fail(); }
        result
    }

    fn stage_frame(&mut self, opcode:u8, body:&[u8], out:Output) -> Result<()> {
        if self.output.is_some() || self.state==State::Terminal || body.len()>self.profile.max() {
            return Err(Denied::State);
        }
        let service=opcode==PONG;
        self.egress.charge(self.profile,service,body.len(),self.state==State::Active)?;
        let mut mask=[0;4];
        SystemRandom::new().fill(&mut mask).map_err(|_|Denied::Io)?;
        self.tx[0]=0x80|opcode;
        let at=if body.len()<126 {
            self.tx[1]=0x80|body.len() as u8;2
        } else {
            self.tx[1]=0xfe;
            self.tx[2..4].copy_from_slice(&(body.len() as u16).to_be_bytes());4
        };
        self.tx[at..at+4].copy_from_slice(&mask);
        for (i,b) in body.iter().enumerate() { self.tx[at+4+i]=*b^mask[i&3]; }
        self.tx_len=at+4+body.len();
        self.output=Some(out);
        Ok(())
    }

    // Consumes a private one-use transport token. Caller must already
    // have verified exact attach ACK, local intent and Authority.
    pub(super) fn stage_ticket(&mut self, mut token:[u8;32]) -> Result<()> {
        let mut body=[0;33];
        let result=if self.state==State::TicketReady && self.event.is_none() && token!=[0;32] {
            body[0]=1;body[1..].copy_from_slice(&token);
            self.stage_frame(BINARY,&body,Output::Ticket).map(|_| {self.state=State::TicketPending;})
        } else { Err(Denied::State) };
        token.zeroize();body.zeroize();
        if result.is_err() { self.fail(); }
        result
    }

    pub(super) fn stage_message(&mut self, body:&[u8]) -> Result<()> {
        let result=if self.state==State::Active && self.event.is_none() && !body.is_empty() &&
            body.len()<=self.profile.max() &&
            (self.profile==Profile::Data || std::str::from_utf8(body).is_ok()) {
            self.stage_frame(self.profile.opcode(),body,Output::Frame)
        } else { Err(Denied::State) };
        if result.is_err() { self.fail(); }
        result
    }

    // An inbound frame becomes eligible for copying only after all
    // header, phase, cumulative size and count checks succeed.
    fn admit_header(&mut self) -> Result<Header> {
        let first=self.header[0];
        let second=self.header[1];
        if first&0x70!=0 || second&0x80!=0 { return Err(Denied::Io); }
        let fin=first&0x80!=0;
        let opcode=first&15;
        let n=match second&127 {
            127=>return Err(Denied::Io), // cannot fit configured cap
            126=>{
                let n=u16::from_be_bytes([self.header[2],self.header[3]]) as usize;
                if n<126 { return Err(Denied::Io); } n
            }
            v=>v as usize,
        };
        let service=matches!(opcode,CLOSE|PING|PONG);
        if service {
            self.ingress.charge(self.profile,true,n,false)?;
            if !fin || (opcode==CLOSE && n==1) { return Err(Denied::Io); }
        } else {
            if !matches!(self.state,State::AwaitAck|State::Active) { return Err(Denied::State); }
            self.ingress.charge(self.profile,false,n,self.state==State::Active)?;
            if self.fragments==0 {
                if opcode!=self.profile.opcode() { return Err(Denied::Io); }
                self.used=0;
            } else if opcode!=0 { return Err(Denied::Io); }
            let max=if self.state==State::AwaitAck {1} else {self.profile.max()};
            let total=self.used.checked_add(n).filter(|v| *v<=max).ok_or(Denied::Io)?;
            if self.fragments>=64 || (fin && (total==0 || (self.state==State::AwaitAck && total!=1))) {
                return Err(Denied::Io);
            }
            self.fragments+=1;
        }
        Ok(Header{opcode,fin,n,read:0})
    }

    fn finish_frame(&mut self,h:Header) -> Result<()> {
        if matches!(h.opcode,CLOSE|PING|PONG) {
            if h.opcode==CLOSE {
                if !valid_close(&self.service[..h.n]) { return Err(Denied::Io); }
                self.state=State::Terminal;
            }
            self.event=Some(match h.opcode { CLOSE=>Event::Closed,PING=>Event::Ping,_=>Event::Pong });
            self.event_len=h.n;
        } else {
            self.used+=h.n;
            if h.fin {
                let event=if self.state==State::AwaitAck {
                    if self.rx[..self.used]!=[2] { return Err(Denied::Io); }
                    self.state=State::Active;
                    Event::Attached
                } else if self.profile==Profile::Control {
                    std::str::from_utf8(&self.rx[..self.used]).map_err(|_|Denied::Io)?;
                    Event::Text
                } else { Event::Opaque };
                self.event=Some(event);
                self.event_len=self.used;
                self.fragments=0;
            }
        }
        self.frame=None;
        self.header_used=0;
        Ok(())
    }

    // Return exactly the consumed prefix; a coalesced next frame stays
    // with the outer TLS reader. Never discard trailing plaintext.
    // One pending event must be consumed before advancing.
    pub(super) fn feed(&mut self,input:&[u8]) -> Result<(usize,Option<Event>)> {
        let result=self.feed_inner(input);
        if result.is_err() { self.fail(); }
        result
    }
    fn feed_inner(&mut self,input:&[u8]) -> Result<(usize,Option<Event>)> {
        if self.output.is_some() || self.event.is_some() || self.state==State::Terminal {
            return Err(Denied::State);
        }
        if self.state==State::UpgradeRead {
            let n=input.len().min(self.expected.len()-self.upgrade_read);
            if input[..n]!=self.expected[self.upgrade_read..self.upgrade_read+n] { return Err(Denied::Io); }
            self.upgrade_read+=n;
            if self.upgrade_read==self.expected.len() {
                self.expected.as_mut().zeroize();
                self.state=if self.profile==Profile::Control {State::Active} else {State::TicketReady};
                self.event=Some(Event::Upgraded);
            }
            return Ok((n,self.event));
        }
        if !matches!(self.state,State::TicketReady|State::AwaitAck|State::Active) {return Err(Denied::State);}
        let mut at=0;
        while at<input.len() {
            if self.frame.is_none() {
                let need=if self.header_used<2 {2} else if self.header[1]&127==126 {4} else {2};
                let n=(need-self.header_used).min(input.len()-at);
                self.header[self.header_used..self.header_used+n].copy_from_slice(&input[at..at+n]);
                self.header_used+=n;at+=n;
                if self.header_used<2 { break; }
                // Reject the oversized 64-bit length form at byte 2.
                let opcode=self.header[0]&15;
                if self.header[0]&0x70!=0 || self.header[1]&0x80!=0 ||
                    !matches!(opcode,0|TEXT|BINARY|CLOSE|PING|PONG) ||
                    self.header[1]&127==127 ||
                    (opcode>=CLOSE && (self.header[0]&0x80==0 || self.header[1]&127>125)) {
                    return Err(Denied::Io);
                }
                let need=if self.header[1]&127==126 {4} else {2};
                if self.header_used<need { continue; }
                self.frame=Some(self.admit_header()?);
            }
            let mut h=self.frame.ok_or(Denied::State)?;
            let n=(h.n-h.read).min(input.len()-at);
            let dst=if h.opcode>=CLOSE { &mut self.service[h.read..h.read+n] }
                else { &mut self.rx[self.used+h.read..self.used+h.read+n] };
            dst.copy_from_slice(&input[at..at+n]);
            h.read+=n;at+=n;
            if h.read==h.n {
                self.finish_frame(h)?;
                if self.event.is_some() { break; }
            } else {self.frame=Some(h);}
        }
        Ok((at,self.event))
    }

    pub(super) fn payload(&self) -> Option<&[u8]> {
        match self.event? {
            Event::Text|Event::Opaque=>Some(&self.rx[..self.event_len]),
            Event::Ping|Event::Pong|Event::Closed=>Some(&self.service[..self.event_len]),
            Event::Upgraded|Event::Attached=>Some(&[]),
        }
    }
    // Ping is handled locally, never forwarded to inner TLS. Separate
    // scratch preserves an interrupted fragmented message.
    pub(super) fn consume_event(&mut self) -> Result<()> {
        let result=(|| {
            match self.event.take().ok_or(Denied::State)? {
                Event::Ping=>{
                    let mut body=[0;125];
                    body[..self.event_len].copy_from_slice(&self.service[..self.event_len]);
                    let result=self.stage_frame(PONG,&body[..self.event_len],Output::Pong);
                    body.zeroize();
                    result?;
                    self.service.zeroize();
                }
                Event::Pong=>self.service.zeroize(),
                Event::Closed=>{ self.fail(); return Err(Denied::Io); }
                Event::Text|Event::Opaque|Event::Attached=>{self.rx[..self.used].zeroize();self.used=0;}
                Event::Upgraded=>{},
            }
            self.event_len=0;
            Ok(())
        })();
        if result.is_err() { self.fail(); }
        result
    }
}
impl Drop for Client { fn drop(&mut self) { self.fail(); } }

#[cfg(test)]
mod tests {
    use super::*;
    fn upgraded(p:Profile)->Client {
        let mut c=Client::with_key(p,"relay.test:43871",[7;16]).unwrap();
        let expected=c.expected.to_vec();
        c.complete_output(true).unwrap();
        for b in expected { assert_eq!(c.feed(&[b]).unwrap().0,1); }
        assert_eq!(c.event,Some(Event::Upgraded));
        c.consume_event().unwrap();
        c
    }
    fn attached()->Client {
        let mut c=upgraded(Profile::Data);
        c.stage_ticket([3;32]).unwrap();
        let wire=c.pending().unwrap();
        assert_eq!(wire[..2],[0x82,0xa1]);
        for i in 0..33 { assert_eq!(wire[6+i]^wire[2+(i&3)],if i==0 {1} else {3}); }
        c.complete_output(true).unwrap();
        assert_eq!(c.feed(&[0x82,1,2]).unwrap(),(3,Some(Event::Attached)));
        c.consume_event().unwrap();
        c
    }
    #[test]
    fn rfc_upgrade_vector_and_host_injection() {
        let (_,expected)=upgrade(Profile::Data,"relay.test",*b"the sample nonce").unwrap();
        assert!(expected.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        for host in ["relay.test\r\nX: evil","https://relay.test","127.0.0.1","relay.test:0","relay.test:080"] {
            assert!(upgrade(Profile::Control,host,[1;16]).is_err());
        }
    }
    #[test]
    fn reject_wrong_upgrade_and_early_ack() {
        let mut c=Client::with_key(Profile::Data,"relay.test",[1;16]).unwrap();
        c.complete_output(true).unwrap();
        assert!(c.feed(b"HTTP/1.1 200").is_err());
        let mut c=upgraded(Profile::Data);
        assert!(c.feed(&[0x82,1,2]).is_err());
        let mut c=upgraded(Profile::Data);
        c.stage_ticket([1;32]).unwrap();
        assert!(c.feed(&[0x82,1,2]).is_err());
    }
    #[test]
    fn data_barrier_and_coalesced_messages() {
        let mut c=attached();
        let bytes=[0x82,2,6,7,0x82,1,9];
        assert_eq!(c.feed(&bytes).unwrap(),(4,Some(Event::Opaque)));
        assert_eq!(c.payload(),Some(&[6,7][..]));
        c.consume_event().unwrap();
        assert_eq!(c.feed(&bytes[4..]).unwrap(),(3,Some(Event::Opaque)));
        assert_eq!(c.payload(),Some(&[9][..]));
    }
    #[test]
    fn fragmented_message_survives_ping() {
        let mut c=attached();
        assert_eq!(c.feed(&[0x02,1,8,0x89,1,7]).unwrap(),(6,Some(Event::Ping)));
        c.consume_event().unwrap();
        let wire=c.pending().unwrap();
        assert_eq!(wire[..2],[0x8a,0x81]);
        assert_eq!(wire[6]^wire[2],7);
        c.complete_output(true).unwrap();
        assert_eq!(c.feed(&[0x80,1,9]).unwrap(),(3,Some(Event::Opaque)));
        assert_eq!(c.payload(),Some(&[8,9][..]));
    }
    #[test]
    fn rejects_bad_headers_before_payload() {
        for bytes in [&[0xc2,1][..],&[0x82,0x81][..],&[0x82,127][..],&[0x82,126,0,1][..],
            &[0x82,126,0x80,1][..],&[0x81,1][..],&[0x88,1][..],&[0x09,1][..]] {
            let mut c=attached();
            assert!(c.feed(bytes).is_err());
            assert_eq!(c.state,State::Terminal);
        }
    }
    #[test]
    fn fragment_and_service_budgets() {
        let mut c=attached();
        c.feed(&[0x02,0]).unwrap();
        for _ in 1..64 { c.feed(&[0,0]).unwrap(); }
        assert!(c.feed(&[0x80,1]).is_err());
        let mut c=attached();
        for _ in 0..16 {
            assert_eq!(c.feed(&[0x8a,0]).unwrap().1,Some(Event::Pong));
            c.consume_event().unwrap();
        }
        assert!(c.feed(&[0x8a,0]).is_err());
    }
    #[test]
    fn outgoing_pending_and_failed_submission_terminal() {
        let mut c=attached();
        c.stage_message(b"opaque").unwrap();
        assert!(c.stage_message(b"overwrite").is_err());
        assert!(c.pending().is_none());
        let mut c=attached();
        c.stage_message(b"opaque").unwrap();
        assert!(c.complete_output(false).is_err());
        assert!(c.stage_message(b"retry").is_err());
    }
    #[test]
    fn canonical_extended_length_split_and_byte_cap() {
        let mut c=attached();
        let mut frame=vec![0x82,126,0x80,0];
        frame.resize(MAX+4,7);
        for chunk in frame.chunks(17) {
            let (used,_)=c.feed(chunk).unwrap();
            assert_eq!(used,chunk.len());
        }
        assert_eq!(c.payload().unwrap().len(),MAX);
        c.consume_event().unwrap();
        for _ in 1..20 {
            assert_eq!(c.feed(&frame).unwrap(),(frame.len(),Some(Event::Opaque)));
            c.consume_event().unwrap();
        }
        assert_eq!(c.ingress.bytes,640*1024);
        assert!(c.feed(&[0x82,1]).is_err());
        let mut c=attached();
        let body=[1;MAX];
        for _ in 0..20 {
            c.stage_message(&body).unwrap();
            let wire=c.pending().unwrap();
            assert_eq!(wire[..4],[0x82,0xfe,0x80,0]);
            c.complete_output(true).unwrap();
        }
        assert!(c.stage_message(b"x").is_err());
    }

    #[test]
    fn ingress_and_egress_frame_count_includes_attach() {
        let mut c=attached();
        for _ in 0..255 {
            c.feed(&[0x82,1,9]).unwrap();
            c.consume_event().unwrap();
            c.stage_message(b"x").unwrap();
            c.complete_output(true).unwrap();
        }
        assert!(c.feed(&[0x82,1]).is_err());
        let mut c=attached();
        for _ in 0..255 {
            c.stage_message(b"x").unwrap();
            c.complete_output(true).unwrap();
        }
        assert!(c.stage_message(b"x").is_err());
    }

    #[test]
    fn upgrade_prefix_preserves_coalesced_control_frame() {
        let mut c=Client::with_key(Profile::Control,"relay.test",[1;16]).unwrap();
        let mut input=c.expected.to_vec();
        let response_len=input.len();
        input.extend([0x81,2,b'{',b'}']);
        c.complete_output(true).unwrap();
        assert_eq!(c.feed(&input).unwrap(),(response_len,Some(Event::Upgraded)));
        c.consume_event().unwrap();
        assert_eq!(c.feed(&input[response_len..]).unwrap(),(4,Some(Event::Text)));
        assert_eq!(c.payload(),Some(&b"{}"[..]));
    }

    #[test]
    fn control_utf8_and_close_status() {
        let mut c=upgraded(Profile::Control);
        assert!(c.feed(&[0x81,1,0xff]).is_err());
        let mut c=attached();
        assert!(c.feed(&[0x88,2,3,242]).is_err()); // 1010 server forbidden
        let mut c=attached();
        assert_eq!(c.feed(&[0x88,2,3,232]).unwrap().1,Some(Event::Closed));
        assert!(c.consume_event().is_err());
    }
}
