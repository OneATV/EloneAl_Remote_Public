//! Disconnected Stage 7 source candidate. Intentionally NOT declared
//! by trusted_tls.rs. Future test-only child of trusted_tls, subject
//! to actual-code review and separate execution admission.
#![cfg(test)]
use super::{fingerprint, PinnedClient, PinnedServer, TrustedCredentials, TrustedContext,
    TrustedRole, MAX_CERT_BYTES, TLS_BUFFER_LIMIT, MAX_TLS_RECORD};
use ring::digest::{Context, SHA256};
use rustls::{client::{Resumption, WebPkiServerVerifier}, server::{NoServerSessionStorage,
    WebPkiClientVerifier}, ClientConfig, ClientConnection, ServerConfig, ServerConnection,
    Connection, HandshakeKind, ProtocolVersion, pki_types::ServerName};
use std::{io::{Read, Write, Cursor}, sync::Arc};

const ALPN: &[u8] = b"eloneal-trusted-probe-v2";
const BIND: usize = 182;
const MSG: usize = 36;
type Bytes = [u8; 32];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Reject { Context, Protocol, Tls, Budget, Terminal }
type R<T> = Result<T, Reject>;

fn role_byte(r: TrustedRole) -> u8 {
    match r { TrustedRole::Viewer => 1, TrustedRole::Host => 2 }
}
fn opposite(r: TrustedRole) -> TrustedRole {
    match r { TrustedRole::Viewer => TrustedRole::Host, TrustedRole::Host => TrustedRole::Viewer }
}
struct ProbeContext { trusted: TrustedContext, attempt: Bytes }
impl ProbeContext {
    fn new(trusted: TrustedContext, attempt: Bytes) -> R<Self> {
        if !trusted.valid() || attempt == [0; 32] { return Err(Reject::Context); }
        Ok(Self { trusted, attempt })
    }
    fn binding(&self, r: TrustedRole) -> [u8; BIND] {
        let mut b = [0; BIND];
        b[..150].copy_from_slice(&self.trusted.record(r));
        b[0] = 2; b[2] = 2;
        b[150..].copy_from_slice(&self.attempt);
        b
    }
    fn history_digest(&self) -> Bytes {
        let b = self.binding(TrustedRole::Viewer);
        let mut h = Context::new(&SHA256);
        h.update(b"EloneAl-Remote/probe-result/v2\n");
        h.update(&b[..1]); h.update(&b[2..]);
        let mut out = [0; 32]; out.copy_from_slice(h.finish().as_ref()); out
    }
    fn pins(&self, r: TrustedRole) -> (Bytes, Bytes) {
        match r {
            TrustedRole::Viewer => (self.trusted.viewer_pin, self.trusted.host_pin),
            TrustedRole::Host => (self.trusted.host_pin, self.trusted.viewer_pin),
        }
    }
}
fn message(r: TrustedRole, kind: u8, value: Bytes) -> R<[u8; MSG]> {
    if !matches!(kind, 1 | 2) || value == [0; 32] { return Err(Reject::Protocol); }
    let mut b = [0; MSG];
    b[..4].copy_from_slice(&[2, 2, role_byte(r), kind]);
    b[4..].copy_from_slice(&value); Ok(b)
}
fn parse_message(b: &[u8], r: TrustedRole, kind: u8) -> R<Bytes> {
    if b.len() != MSG || b[..4] != [2, 2, role_byte(r), kind] { return Err(Reject::Protocol); }
    let v: Bytes = b[4..].try_into().map_err(|_| Reject::Protocol)?;
    if v == [0; 32] { return Err(Reject::Protocol); } Ok(v)
}

// Reuse the original exact leaf pin + WebPKI verifiers. This duplicate
// config construction is private and avoids modifying the v1 API/profile.
fn connection(c: TrustedCredentials, ctx: &ProbeContext, r: TrustedRole) -> R<Connection> {
    let (local, peer) = ctx.pins(r);
    if fingerprint(&c.local) != local || c.peer_leaf_sha256 != peer { return Err(Reject::Context); }
    if c.local.len() > MAX_CERT_BYTES || c.root.len() > MAX_CERT_BYTES { return Err(Reject::Context); }
    let roots = c.roots().map_err(|_| Reject::Tls)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut conn = match r {
        TrustedRole::Viewer => {
            let standard = WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
                .build().map_err(|_| Reject::Tls)?;
            let mut cfg = ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13]).map_err(|_| Reject::Tls)?
                .dangerous().with_custom_certificate_verifier(Arc::new(PinnedServer { standard, pin: peer }))
                .with_client_auth_cert(vec![c.local], c.private_key).map_err(|_| Reject::Tls)?;
            cfg.alpn_protocols = vec![ALPN.to_vec()];
            cfg.enable_early_data = false;
            cfg.resumption = Resumption::disabled();
            cfg.enable_secret_extraction = false;
            let id = std::str::from_utf8(&ctx.trusted.host_id).map_err(|_| Reject::Context)?;
            let name = ServerName::try_from(format!("er-{id}.invalid")).map_err(|_| Reject::Context)?;
            Connection::Client(ClientConnection::new(Arc::new(cfg), name).map_err(|_| Reject::Tls)?)
        }
        TrustedRole::Host => {
            let standard = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
                .build().map_err(|_| Reject::Tls)?;
            let mut cfg = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13]).map_err(|_| Reject::Tls)?
                .with_client_cert_verifier(Arc::new(PinnedClient { standard, pin: peer }))
                .with_single_cert(vec![c.local], c.private_key).map_err(|_| Reject::Tls)?;
            cfg.alpn_protocols = vec![ALPN.to_vec()];
            cfg.session_storage = Arc::new(NoServerSessionStorage {});
            cfg.send_tls13_tickets = 0; cfg.max_early_data_size = 0;
            cfg.send_half_rtt_data = false; cfg.enable_secret_extraction = false;
            Connection::Server(ServerConnection::new(Arc::new(cfg)).map_err(|_| Reject::Tls)?)
        }
    };
    conn.set_buffer_limit(Some(TLS_BUFFER_LIMIT));
    Ok(conn)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step { Handshake, ViewerBinding, HostBinding, ViewerEcho, ViewerChallenge, HostChallenge,
    HostEcho, FinalDrain, Done, Failed }
struct Peer {
    conn: Option<Connection>, ctx: ProbeContext, role: TrustedRole,
    step: Step, nonce: Bytes, used: usize, pending: [u8; BIND],
    phase: usize, budget: usize, records: usize,
    emitted: Vec<u8>, sent: usize, rx: Vec<u8>, closed: bool,
    rx_phase: usize, rx_plaintext_allowed: bool, completion: Option<Bytes>,
}
impl Peer {
    // Nonce is injected synthetic data, not an RNG or live Authority API.
    fn new(c: TrustedCredentials, ctx: ProbeContext, role: TrustedRole, nonce: Bytes) -> R<Self> {
        if nonce == [0; 32] { return Err(Reject::Protocol); }
        let conn = connection(c, &ctx, role)?;
        Ok(Self { conn: Some(conn), ctx, role, step: Step::Handshake, nonce,
            used: 0, pending: [0; BIND], phase: 0, budget: 256*1024, records: 128,
            emitted: Vec::new(), sent: 0, rx: Vec::new(), closed: false,
            rx_phase: 0, rx_plaintext_allowed: false, completion: None })
    }
    fn abort(&mut self) { self.conn = None; self.pending.fill(0); self.nonce.fill(0); self.emitted.clear(); self.rx.clear(); self.sent=0; self.closed=true; if self.completion.is_none() {self.step = Step::Failed;} }
    fn output_clear(&mut self) -> R<bool> {
        Ok(self.emitted.is_empty() && !self.c()?.wants_write())
    }
    fn c(&mut self) -> R<&mut Connection> { self.conn.as_mut().ok_or(Reject::Terminal) }
    fn queue(&mut self, bytes: &[u8]) -> R<()> {
        self.c()?.writer().write_all(bytes).map_err(|_| Reject::Tls)
    }
    fn phase(&mut self, p: usize) {
        self.phase = p;
        self.budget = if p == 2 { 64*1024 } else { 256*1024 };
        self.records = if p == 2 { 16 } else { 128 };
    }
    fn progress(&mut self) -> R<()> {
        // Freeze phase while an admitted record is incomplete. A transition
        // may occur only at a record boundary; no new phase budget for its tail.
        if !self.rx.is_empty() { return Ok(()); }
        if self.closed { return Ok(()); }
        if self.step == Step::Handshake {
            if !self.emitted.is_empty() { return Ok(()); }
            let pin = self.ctx.pins(self.role).1;
            let c = self.c()?;
            if c.is_handshaking() || c.wants_write() { return Ok(()); }
            if c.protocol_version() != Some(ProtocolVersion::TLSv1_3)
                || c.alpn_protocol() != Some(ALPN)
                || !matches!(c.handshake_kind(), Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest))
                || !c.peer_certificates().is_some_and(|v| v.len()==1 && fingerprint(&v[0])==pin) {
                return Err(Reject::Tls);
            }
            self.phase(1);
            if self.role == TrustedRole::Viewer {
                self.step = Step::HostBinding;
                let b = self.ctx.binding(self.role); self.queue(&b)?;
            } else { self.step = Step::ViewerBinding; }
        }
        // Host binding must fully drain before application phase.
        if self.step == Step::HostChallenge && self.phase == 1 && self.output_clear()? {
            self.phase(2);
        }
        if self.step == Step::FinalDrain && self.output_clear()? {
            self.step = Step::Done;
            self.completion = Some(self.ctx.history_digest());
        }
        Ok(())
    }
    fn expected(&self) -> usize {
        match self.step {
            Step::ViewerBinding | Step::HostBinding => BIND,
            Step::ViewerEcho | Step::ViewerChallenge | Step::HostChallenge | Step::HostEcho => MSG,
            _ => 0,
        }
    }
    fn plaintext_allowed(&mut self) -> R<bool> {
        let allowed_phase = match self.step {
            Step::ViewerBinding | Step::HostBinding => self.phase == 1,
            Step::HostChallenge | Step::ViewerEcho | Step::ViewerChallenge | Step::HostEcho => self.phase == 2,
            _ => false,
        };
        Ok(allowed_phase && self.output_clear()?)
    }
    fn consume(&mut self, b: &[u8]) -> R<()> {
        match self.step {
            Step::ViewerBinding => {
                if b != self.ctx.binding(TrustedRole::Viewer) { return Err(Reject::Context); }
                let local = self.ctx.binding(self.role); self.queue(&local)?;
                self.step = Step::HostChallenge;
            }
            Step::HostBinding => {
                if b != self.ctx.binding(TrustedRole::Host) || self.c()?.wants_write() {
                    return Err(Reject::Context);
                }
                self.phase(2);
                let challenge = message(self.role, 1, self.nonce)?;
                self.queue(&challenge)?; self.step = Step::ViewerEcho;
            }
            Step::HostChallenge => {
                if self.phase != 2 { return Err(Reject::Protocol); }
                let v = parse_message(b, TrustedRole::Viewer, 1)?;
                if v == self.nonce { return Err(Reject::Protocol); }
                let reply = message(self.role, 2, v)?;
                let challenge = message(self.role, 1, self.nonce)?;
                self.queue(&reply)?; self.queue(&challenge)?; self.step = Step::HostEcho;
            }
            Step::ViewerEcho => {
                if self.c()?.wants_write() || parse_message(b, TrustedRole::Host, 2)? != self.nonce {
                    return Err(Reject::Protocol);
                }
                self.step = Step::ViewerChallenge;
            }
            Step::ViewerChallenge => {
                let h = parse_message(b, TrustedRole::Host, 1)?;
                if h == self.nonce { return Err(Reject::Protocol); }
                let reply = message(self.role, 2, h)?;
                self.queue(&reply)?; self.step = Step::FinalDrain;
            }
            Step::HostEcho => {
                if self.c()?.wants_write() || parse_message(b, TrustedRole::Viewer, 2)? != self.nonce {
                    return Err(Reject::Protocol);
                }
                self.step = Step::FinalDrain;
            }
            _ => return Err(Reject::Protocol),
        }
        Ok(())
    }
    // Only a complete TLS record is accepted by this memory adapter.
    // No production transport and no arbitrary plaintext is exposed.
    fn ingest_inner(&mut self, record: &[u8]) -> R<()> {
        // The assembler has already reserved the entire record and one count.
        // No progress/phase reset or second charge before processing this record.
        if self.closed || self.step == Step::Failed || self.rx_phase != self.phase || record.len() < 6
            || record.len() > MAX_TLS_RECORD
            || 5 + u16::from_be_bytes([record[3], record[4]]) as usize != record.len() { return Err(Reject::Budget); }
        let c = self.c()?;
        let mut input = record;
        while !input.is_empty() {
            if c.read_tls(&mut input).map_err(|_| Reject::Tls)? == 0 { return Err(Reject::Tls); }
        }
        let state = c.process_new_packets().map_err(|_| Reject::Tls)?;
        let mut left = state.plaintext_bytes_to_read();
        if self.step == Step::Done {
            if state.peer_has_closed() && left == 0 { self.closed=true; self.conn=None; return Ok(()); }
            return Err(Reject::Protocol);
        }
        if state.peer_has_closed() { return Err(Reject::Protocol); }
        // No app data during handshake; bound plaintext before reading.
        if left > 2*BIND || (self.step == Step::Handshake && left != 0) { return Err(Reject::Protocol); }
        while left != 0 {
            // Admission precedes even the first fragment, not just consume().
            if !self.rx_plaintext_allowed || !self.plaintext_allowed()? { return Err(Reject::Protocol); }
            let expect = self.expected();
            if expect == 0 || self.used >= expect { return Err(Reject::Protocol); }
            let n = left.min(expect-self.used);
            let mut tmp = [0; BIND];
            self.c()?.reader().read_exact(&mut tmp[..n]).map_err(|_| Reject::Tls)?;
            self.pending[self.used..self.used+n].copy_from_slice(&tmp[..n]);
            self.used += n; left -= n;
            if self.used == expect {
                let b = self.pending;
                self.pending.fill(0); self.used = 0;
                self.consume(&b[..expect])?;
                // Only the two ordered Host probe messages may share a record.
                if left != 0 && self.step != Step::ViewerChallenge { return Err(Reject::Protocol); }
            }
        }
        self.progress()
    }
    fn ingest(&mut self, record: &[u8]) -> R<()> {
        let r = self.ingest_inner(record); if r.is_err() { self.abort(); } r
    }
    // Emit at most one bounded batch. Emission is NOT submission.
    // An accepted prefix is never emitted again; zero models WouldBlock.
    fn emit_inner(&mut self) -> R<()> {
        self.progress()?;
        if !self.emitted.is_empty() || self.closed || self.completion.is_some() { return Ok(()); }
        if !self.c()?.wants_write() { return Ok(()); }
        let limit=self.budget.min(MAX_TLS_RECORD);
        if limit==0 { return Err(Reject::Budget); }
        let mut buf=vec![0;limit];
        let mut w=Cursor::new(buf.as_mut_slice());
        let n=self.c()?.write_tls(&mut w).map_err(|_|Reject::Tls)?;
        if n==0 || n!=w.position() as usize || n>limit {return Err(Reject::Budget);}
        self.budget-=n;buf.truncate(n);self.emitted=buf;self.sent=0;Ok(())
    }
    fn emit(&mut self)->R<()> {
        let r=self.emit_inner();if r.is_err(){self.abort();}r
    }
    fn accept_prefix(&mut self, offset:usize, count:usize)->R<Vec<u8>> {
        let result=(|| {
            if self.closed || self.step==Step::Failed || self.emitted.is_empty() || offset!=self.sent
                || count>self.emitted.len()-self.sent {return Err(Reject::Protocol);}
            let end=self.sent+count;
            let accepted=self.emitted[self.sent..end].to_vec();
            self.sent=end;
            if self.sent==self.emitted.len(){self.emitted.clear();self.sent=0;self.progress()?;}
            Ok(accepted)
        })();
        if result.is_err(){self.abort();}result
    }
    // Charge header bytes before copying, and reserve the entire body as
    // soon as its length is known. Reserve one record count at its first byte.
    // Phase and plaintext admission are captured at that same boundary.
    fn receive_inner(&mut self,mut bytes:&[u8])->R<()> {
        while !bytes.is_empty() {
            if self.completion.is_some() {
                // Completion ends this one-use transport. No post-probe
                // alert/application parsing, nor a fresh cleanup budget.
                // A late read is a terminal transport event, not a new proof.
                self.abort();return Err(Reject::Terminal);
            }
            if self.closed{return Err(Reject::Terminal);}
            if self.rx.is_empty(){
                self.progress()?;
                if self.completion.is_some(){self.abort();return Err(Reject::Terminal);}
                if self.records==0||self.budget<5{return Err(Reject::Budget);}
                self.records-=1;self.rx_phase=self.phase;
                self.rx_plaintext_allowed=self.plaintext_allowed()?;
            }
            if self.rx.len()<5 {
                let n=(5-self.rx.len()).min(bytes.len());
                if n>self.budget{return Err(Reject::Budget);}
                self.budget-=n;
                self.rx.extend_from_slice(&bytes[..n]);bytes=&bytes[n..];
                if self.rx.len()<5{continue;}
                let body=u16::from_be_bytes([self.rx[3],self.rx[4]]) as usize;
                if body==0||body+5>MAX_TLS_RECORD||body>self.budget{return Err(Reject::Budget);}
                self.budget-=body; // reserve before copying any payload
            }
            let size=5+u16::from_be_bytes([self.rx[3],self.rx[4]]) as usize;
            let n=(size-self.rx.len()).min(bytes.len());
            self.rx.extend_from_slice(&bytes[..n]);bytes=&bytes[n..];
            if self.rx.len()==size{
                let record=std::mem::take(&mut self.rx);
                self.ingest(&record)?;
            }
        }Ok(())
    }
    fn receive(&mut self,bytes:&[u8])->R<()>{
        let r=self.receive_inner(bytes);if r.is_err(){self.abort();}r
    }
    fn eof(&mut self)->R<()> {
        if self.completion.is_some() && self.rx.is_empty(){self.abort();Ok(())}
        else{self.abort();Err(Reject::Protocol)}
    }
    fn result(&self)->R<Bytes>{self.completion.ok_or(Reject::Terminal)}

}

// The synthetic acceptance boundary is distinct from delivery. The caller
// can deliberately lose an accepted batch before passing it to receive().
fn move_memory(from:&mut Peer,to:&mut Peer)->R<bool>{
    let mut moved=false;
    // Drain one flight before switching direction, bounded by record/byte budgets.
    for _ in 0..384 {
        from.emit()?;
        if from.emitted.is_empty(){return Ok(moved);}
        let remaining=from.emitted.len()-from.sent;
        let offset=from.sent;
        let _=from.accept_prefix(offset,0)?; // deterministic WouldBlock
        let accepted=from.accept_prefix(offset,remaining.min(1024))?;
        // Split header and body at arbitrary boundaries; retain incomplete record.
        for part in accepted.chunks(257){to.receive(part)?;}
        moved=true;
    }Err(Reject::Budget)
}
fn run_memory(v: &mut Peer, h: &mut Peer) -> R<(Bytes,Bytes)> {
    let result = (|| {
        for _ in 0..384 {
            let a = move_memory(v,h)?;
            let b = move_memory(h,v)?;
            if let (Ok(x),Ok(y)) = (v.result(),h.result()) {
                if x != y { return Err(Reject::Context); }
                return Ok((x,y));
            }
            if !a && !b { return Err(Reject::Protocol); }
        }
        Err(Reject::Budget)
    })();
    if result.is_err() {
        if v.step!=Step::Done {v.abort();}
        if h.step!=Step::Done {h.abort();}
    }
    result
}

fn fixture() -> TrustedContext {
    TrustedContext { request:[7;32], deployment:[8;32], viewer_id:*b"123456789",
        host_id:*b"987654321", viewer_pin:[9;32], host_pin:[10;32] }
}
#[test]
#[ignore = "Stage 7 disconnected source; execution not admitted"]
fn binding_and_digest_vector() {
    let ctx = ProbeContext::new(fixture(),[11;32]).unwrap();
    let a = ctx.binding(TrustedRole::Viewer);
    let b = ctx.binding(TrustedRole::Host);
    assert_eq!(a[..4],[2,1,2,1]); assert_eq!(b[..4],[2,2,2,1]);
    assert_eq!(a[150..],[11;32]); assert_eq!(a[2..],b[2..]);
    assert_eq!(ctx.history_digest(), [
        0x33,0xc8,0x96,0x7b,0xfc,0xa6,0x5e,0x7b,0x61,0x9a,0x9e,0xdc,0x14,0x98,0x37,0xbe,
        0xdf,0x83,0x45,0x93,0xdf,0xd9,0x76,0x46,0x82,0x23,0xc0,0x5b,0xe8,0x83,0x3a,0x4d]);
    assert!(ProbeContext::new(fixture(),[0;32]).is_err());
}
#[test]
#[ignore = "Stage 7 disconnected source; execution not admitted"]
fn message_rejects_reflection_wrong_type_and_zero() {
    let mut n = [4;32]; n[0]=0;
    let b=message(TrustedRole::Viewer,1,n).unwrap();
    assert_eq!(parse_message(&b,TrustedRole::Viewer,1).unwrap(),n);
    assert!(parse_message(&b,TrustedRole::Host,1).is_err());
    assert!(parse_message(&b,TrustedRole::Viewer,2).is_err());
    assert!(parse_message(&b[..35],TrustedRole::Viewer,1).is_err());
    assert!(message(TrustedRole::Viewer,1,[0;32]).is_err());
}
fn pair(wrong_attempt: bool, wrong_pin: bool, wrong_dns: bool) -> (Peer,Peer) {
    use rcgen::{BasicConstraints,CertificateParams,ExtendedKeyUsagePurpose,IsCa,Issuer,KeyPair,KeyUsagePurpose};
    use rustls::pki_types::PrivatePkcs8KeyDer;
    let mut ca=CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages=vec![KeyUsagePurpose::KeyCertSign];
    let ck=KeyPair::generate().unwrap(); let root=ca.self_signed(&ck).unwrap();
    let issuer=Issuer::from_params(&ca,&ck);
    let leaf = |name: &str| {
        let mut p=CertificateParams::new(vec![name.to_owned()]).unwrap();
        p.key_usages=vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages=vec![ExtendedKeyUsagePurpose::ClientAuth,ExtendedKeyUsagePurpose::ServerAuth];
        let k=KeyPair::generate().unwrap();
        (p.signed_by(&k,&issuer).unwrap(),k)
    };
    let (v,vk)=leaf("er-123456789.invalid");
    let (h,hk)=leaf(if wrong_dns {"wrong.invalid"} else {"er-987654321.invalid"});
    let mut c=fixture(); c.viewer_pin=fingerprint(v.der()); c.host_pin=fingerprint(h.der());
    let mut vc=c;
    if wrong_pin { vc.host_pin[0]^=1; }
    let viewer=Peer::new(TrustedCredentials{root:root.der().clone(),local:v.der().clone(),
        private_key:PrivatePkcs8KeyDer::from(vk.serialize_der()).into(),peer_leaf_sha256:vc.host_pin},
        ProbeContext::new(vc,[11;32]).unwrap(),TrustedRole::Viewer,[12;32]).unwrap();
    let host=Peer::new(TrustedCredentials{root:root.der().clone(),local:h.der().clone(),
        private_key:PrivatePkcs8KeyDer::from(hk.serialize_der()).into(),peer_leaf_sha256:c.viewer_pin},
        ProbeContext::new(c,if wrong_attempt {[13;32]} else {[11;32]}).unwrap(),
        TrustedRole::Host,[14;32]).unwrap();
    (viewer,host)
}
#[test]
#[ignore = "Stage 7 disconnected source; execution not admitted"]
fn synthetic_tls_success_and_wrong_context() {
    let (mut v,mut h)=pair(false,false,false);
    assert!(run_memory(&mut v,&mut h).is_ok());
    for (a,p,d) in [(true,false,false),(false,true,false),(false,false,true)] {
        let (mut v,mut h)=pair(a,p,d);
        assert!(run_memory(&mut v,&mut h).is_err());
        assert!(v.result().is_err() && h.result().is_err());
    }
}

#[test]
#[ignore = "Stage 7 disconnected source; execution not admitted"]
fn early_plaintext_prefix_and_failed_submission() {
    let (mut v,mut h)=pair(false,false,false);
    // Complete first handshake flight, then advance only to the Host's
    // queued binding; malicious viewer emits a prefix before Host submits it.
    move_memory(&mut v,&mut h).unwrap();
    move_memory(&mut h,&mut v).unwrap();
    move_memory(&mut v,&mut h).unwrap();
    assert_eq!(h.phase,1);
    assert!(h.step==Step::HostChallenge);
    v.queue(&message(TrustedRole::Viewer,1,[12;32]).unwrap()[..1]).unwrap();
    v.emit().unwrap();
    let off=v.sent;let n=v.emitted.len()-off;
    let early=v.accept_prefix(off,n).unwrap();
    assert!(h.receive(&early).is_err());
    assert!(h.result().is_err());
}
#[test]
#[ignore = "Stage 7 disconnected source; execution not admitted"]
fn incomplete_record_eof_and_cursor_replay() {
    let (mut v,mut h)=pair(false,false,false);
    v.emit().unwrap();
    let first=v.accept_prefix(0,1).unwrap();
    h.receive(&first).unwrap();
    assert!(h.eof().is_err());
    assert!(v.accept_prefix(0,1).is_err());
    assert!(v.result().is_err());
}
#[test]
#[ignore = "Stage 7 disconnected source; execution not admitted"]
fn final_emission_is_not_submission() {
    let (mut v,mut h)=pair(false,false,false);
    move_memory(&mut v,&mut h).unwrap();move_memory(&mut h,&mut v).unwrap();
    move_memory(&mut v,&mut h).unwrap();move_memory(&mut h,&mut v).unwrap();
    move_memory(&mut v,&mut h).unwrap();move_memory(&mut h,&mut v).unwrap();
    assert!(v.step==Step::FinalDrain);
    v.emit().unwrap();assert!(v.result().is_err());
    let n=v.emitted.len();
    let _undelivered=v.accept_prefix(0,n).unwrap();
    assert!(v.result().is_ok());assert!(h.eof().is_err());
    assert!(h.result().is_err());assert!(v.eof().is_ok());
}

#[test]
#[ignore = "Stage 7 disconnected source; execution not admitted"]
fn partial_record_budget_is_reserved_before_copy() {
    for budget in [0,4] {
        let (_,mut h)=pair(false,false,false);
        h.budget=budget;
        assert!(matches!(h.receive(&[22]),Err(Reject::Budget)));
        assert!(h.result().is_err());
    }
    let (_,mut h)=pair(false,false,false);h.records=0;
    assert!(matches!(h.receive(&[22]),Err(Reject::Budget)));
    let (_,mut h)=pair(false,false,false);h.budget=8;
    h.receive(&[22,3]).unwrap();assert_eq!(h.budget,6);assert_eq!(h.records,127);
    h.receive(&[3,0,3]).unwrap();assert_eq!(h.budget,0);
    h.receive(&[1]).unwrap();assert_eq!(h.rx.len(),6);assert_eq!(h.budget,0);
    assert!(h.eof().is_err());
    let (_,mut h)=pair(false,false,false);h.budget=7;
    assert!(matches!(h.receive(&[22,3,3,0,3]),Err(Reject::Budget)));
}
#[test]
#[ignore = "Stage 7 disconnected source; execution not admitted"]
fn real_record_split_and_exact_reservation() {
    let (mut v,mut h)=pair(false,false,false);
    v.emit().unwrap();let n=v.emitted.len();let bytes=v.accept_prefix(0,n).unwrap();
    let size=5+u16::from_be_bytes([bytes[3],bytes[4]]) as usize;
    h.budget=size;h.records=1;
    h.receive(&bytes[..4]).unwrap();assert_eq!(h.records,0);
    h.receive(&bytes[4..5]).unwrap();assert_eq!(h.budget,0);
    h.receive(&bytes[5..size]).unwrap();assert_eq!(h.budget,0);
    assert!(h.rx.is_empty());assert_eq!(h.phase,0);
}
#[test]
#[ignore = "Stage 7 disconnected source; execution not admitted"]
fn sticky_completion_does_not_need_cleanup_budget() {
    let (mut v,mut h)=pair(false,false,false);
    let (vd,hd)=run_memory(&mut v,&mut h).unwrap();
    v.budget=0;v.records=0;
    // Produce actual encrypted close_notify with the private peer only.
    h.c().unwrap().send_close_notify();
    let mut alert=Vec::new();h.c().unwrap().write_tls(&mut alert).unwrap();
    assert!(!alert.is_empty());
    assert!(matches!(v.receive(&alert),Err(Reject::Terminal)));
    assert_eq!(v.result().unwrap(),vd);assert_eq!(v.budget,0);
    assert!(v.eof().is_ok());assert_eq!(h.result().unwrap(),hd);
}
