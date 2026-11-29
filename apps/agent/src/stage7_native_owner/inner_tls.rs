//! Isolated Stage 7 inner TLS handshake and context binding. No socket
//! entry, arbitrary plaintext API, public Connection or session grant.
//! The existing disconnected er-crypto fixture is not promoted.
use super::{*,authority_binding::{ExpectedContext,BIND_LEN}};
mod binding;
use binding::Binding;
mod probe;
mod screen;
use probe::{Probe,MAX_PLAIN};
use ring::digest::{digest,SHA256};
use rustls::{
    client::{danger::{ServerCertVerifier,ServerCertVerified,HandshakeSignatureValid},Resumption},
    server::{danger::{ClientCertVerifier,ClientCertVerified},WebPkiClientVerifier,NoServerSessionStorage},
    pki_types::{CertificateDer,PrivateKeyDer,ServerName,UnixTime},
    CertificateError,ClientConfig,ClientConnection,Connection,DigitallySignedStruct,
    DistinguishedName,Error,HandshakeKind,ProtocolVersion,RootCertStore,ServerConfig,
    ServerConnection,SignatureScheme,
};
use std::{fmt,io::{self,Read,Write}};
use zeroize::{Zeroize,Zeroizing};

const ALPN:&[u8]=b"eloneal-trusted-screen-v3";
const RECORD_MAX:usize=16_645;
const HANDSHAKE_BYTES:usize=256*1024;
const HANDSHAKE_RECORDS:usize=128;
const CERT_MAX:usize=16*1024;

fn fingerprint(cert:&CertificateDer<'_>)->[u8;32]{
    let mut pin=[0;32];pin.copy_from_slice(digest(&SHA256,cert.as_ref()).as_ref());pin
}
fn cert_error()->Error{
    Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
}
fn exact_leaf(leaf:&CertificateDer<'_>,chain:&[CertificateDer<'_>],pin:&[u8;32])->bool{
    !leaf.is_empty() && leaf.len()<=CERT_MAX && chain.is_empty() &&
        *pin!=[0;32] && fingerprint(leaf)==*pin
}

#[derive(Debug)]
struct PinnedHost{standard:Arc<TimedServer>,pin:[u8;32]}
impl ServerCertVerifier for PinnedHost{
    fn verify_server_cert(&self,leaf:&CertificateDer<'_>,chain:&[CertificateDer<'_>],
        name:&ServerName<'_>,ocsp:&[u8],now:UnixTime)->std::result::Result<ServerCertVerified,Error>{
        if !exact_leaf(leaf,chain,&self.pin){return Err(cert_error());}
        self.standard.verify_server_cert(leaf,chain,name,ocsp,now)
    }
    fn verify_tls12_signature(&self,_:&[u8],_:&CertificateDer<'_>,_:&DigitallySignedStruct)
        ->std::result::Result<HandshakeSignatureValid,Error>{Err(cert_error())}
    fn verify_tls13_signature(&self,msg:&[u8],cert:&CertificateDer<'_>,sig:&DigitallySignedStruct)
        ->std::result::Result<HandshakeSignatureValid,Error>{
        if !exact_leaf(cert,&[],&self.pin){return Err(cert_error());}
        self.standard.verify_tls13_signature(msg,cert,sig)
    }
    fn supported_verify_schemes(&self)->Vec<SignatureScheme>{self.standard.supported_verify_schemes()}
}

struct PinnedViewer{
    standard:Arc<dyn ClientCertVerifier>,
    pin:[u8;32],
    time:Arc<Stage7Time>,
    fixed:CertWindow,
    peer:Mutex<Option<CertWindow>>,
}
impl fmt::Debug for PinnedViewer{
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{f.write_str("Stage7PinnedViewer")}
}
impl PinnedViewer{
    fn verified_window(&self)->Result<CertWindow>{
        let p=lock(&self.peer)?;
        self.fixed.intersect((*p).ok_or(Denied::State)?)
    }
    fn check(&self,require_peer:bool)->Result<Clock>{
        let p=lock(&self.peer)?;
        let at=self.time.observe()?;
        at.window(self.fixed)?;
        match *p{
            Some(w)=>at.window(w)?,
            None if require_peer=>return Err(Denied::State),
            None=>{},
        }
        Ok(at.clock())
    }
}
impl ClientCertVerifier for PinnedViewer{
    fn offer_client_auth(&self)->bool{true}
    fn client_auth_mandatory(&self)->bool{true}
    fn root_hint_subjects(&self)->&[DistinguishedName]{self.standard.root_hint_subjects()}
    fn verify_client_cert(&self,leaf:&CertificateDer<'_>,chain:&[CertificateDer<'_>],now:UnixTime)
        ->std::result::Result<ClientCertVerified,Error>{
        let mut p=lock(&self.peer).map_err(|_|cert_error())?;
        if p.is_some() || !exact_leaf(leaf,chain,&self.pin){return Err(cert_error());}
        let window=self.fixed.intersect(CertWindow::parse(leaf.as_ref()).map_err(|_|cert_error())?)
            .map_err(|_|cert_error())?;
        self.time.observe().and_then(|at|at.window(window)).map_err(|_|cert_error())?;
        let verified=self.standard.verify_client_cert(leaf,chain,now)?;
        self.time.observe().and_then(|at|at.window(window)).map_err(|_|cert_error())?;
        *p=Some(window);Ok(verified)
    }
    fn verify_tls12_signature(&self,_:&[u8],_:&CertificateDer<'_>,_:&DigitallySignedStruct)
        ->std::result::Result<HandshakeSignatureValid,Error>{Err(cert_error())}
    fn verify_tls13_signature(&self,msg:&[u8],cert:&CertificateDer<'_>,sig:&DigitallySignedStruct)
        ->std::result::Result<HandshakeSignatureValid,Error>{
        if !exact_leaf(cert,&[],&self.pin){return Err(cert_error());}
        self.check(true).map_err(|_|cert_error())?;
        let verified=self.standard.verify_tls13_signature(msg,cert,sig)?;
        self.check(true).map_err(|_|cert_error())?;
        Ok(verified)
    }
    fn supported_verify_schemes(&self)->Vec<SignatureScheme>{self.standard.supported_verify_schemes()}
}
enum Verifier{Host(Arc<TimedServer>),Viewer(Arc<PinnedViewer>)}
impl Verifier{
    fn verified_window(&self)->Result<CertWindow>{
        match self{Self::Host(v)=>v.verified_window(),Self::Viewer(v)=>v.verified_window()}
    }
    fn check(&self,peer:bool)->Result<Clock>{
        match self{Self::Host(v)=>v.check(peer),Self::Viewer(v)=>v.check(peer)}
    }
}

// Native-only credential carrier. Neither Clone nor Debug. Root is
// the independently provisioned endpoint CA, NOT Authority HTTPS root.
pub(crate) struct Credentials{
    root:CertificateDer<'static>,
    leaf:CertificateDer<'static>,
    key:PrivateKeyDer<'static>,
    deployment:[u8;32],
    local_id:[u8;9],
}
impl Credentials{
    // Called only from the existing native provisioned material.
    // Does not generate or persist another key or certificate.
    pub(crate) fn from_provisioned(root:CertificateDer<'static>,leaf:CertificateDer<'static>,
        key:PrivateKeyDer<'static>,deployment:[u8;32],local_id:[u8;9])->Self{
        Self{root,leaf,key,deployment,local_id}
    }
}

fn connection(c:Credentials,context:&ExpectedContext,time:Arc<Stage7Time>)
    ->Result<(Connection,Verifier)>{
    let (viewer,host,local,peer)=context.tls_roles();
    if !context.matches_local(&c.deployment,&c.local_id) ||
        !exact_leaf(&c.leaf,&[],&local) || local==peer || peer==[0;32] ||
        c.root.is_empty() || c.root.len()>CERT_MAX ||
        fingerprint(&c.root)==local || fingerprint(&c.root)==peer{
        return Err(Denied::State);
    }
    let fixed=CertWindow::parse(c.root.as_ref())?.intersect(CertWindow::parse(c.leaf.as_ref())?)?;
    time.observe()?.window(fixed)?;
    let provider=Arc::new(rustls::crypto::ring::default_provider());
    // Use the standard key consistency check before TLS setup.
    rustls::sign::CertifiedKey::from_der(vec![c.leaf.clone()],c.key.clone_key(),&provider)
        .and_then(|k|k.keys_match()).map_err(|_|Denied::Io)?;
    let tls_time=time.tls_provider();
    let (mut conn,verifier)=if viewer{
        let standard=TimedServer::new(time,vec![c.root],Some(&c.leaf))?;
        let pin=Arc::new(PinnedHost{standard:Arc::clone(&standard),pin:peer});
        let mut cfg=ClientConfig::builder_with_details(provider,Arc::clone(&tls_time))
            .with_protocol_versions(&[&rustls::version::TLS13]).map_err(|_|Denied::Io)?
            .dangerous().with_custom_certificate_verifier(pin)
            .with_client_auth_cert(vec![c.leaf],c.key).map_err(|_|Denied::Io)?;
        cfg.alpn_protocols=vec![ALPN.to_vec()];
        cfg.resumption=Resumption::disabled();cfg.enable_early_data=false;
        cfg.key_log=Arc::new(rustls::NoKeyLog{});
        cfg.enable_secret_extraction=false;
        let id=std::str::from_utf8(&host).map_err(|_|Denied::State)?;
        let name=ServerName::try_from(format!("er-{id}.invalid")).map_err(|_|Denied::State)?;
        (Connection::Client(ClientConnection::new(Arc::new(cfg),name).map_err(|_|Denied::Io)?),
            Verifier::Host(standard))
    }else{
        let mut roots=RootCertStore::empty();
        roots.add(c.root).map_err(|_|Denied::Io)?;
        let standard=WebPkiClientVerifier::builder_with_provider(Arc::new(roots),provider.clone())
            .build().map_err(|_|Denied::Io)?;
        let pin=Arc::new(PinnedViewer{standard,pin:peer,time,fixed,peer:Mutex::new(None)});
        let mut cfg=ServerConfig::builder_with_details(provider,tls_time)
            .with_protocol_versions(&[&rustls::version::TLS13]).map_err(|_|Denied::Io)?
            .with_client_cert_verifier(pin.clone())
            .with_single_cert(vec![c.leaf],c.key).map_err(|_|Denied::Io)?;
        cfg.alpn_protocols=vec![ALPN.to_vec()];
        cfg.session_storage=Arc::new(NoServerSessionStorage{});
        cfg.send_tls13_tickets=0;cfg.max_early_data_size=0;
        cfg.send_half_rtt_data=false;cfg.key_log=Arc::new(rustls::NoKeyLog{});
        cfg.enable_secret_extraction=false;
        (Connection::Server(ServerConnection::new(Arc::new(cfg)).map_err(|_|Denied::Io)?),
            Verifier::Viewer(pin))
    };
    conn.set_buffer_limit(Some(128*1024));
    Ok((conn,verifier))
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Flight{Release,Hold}
fn flight(viewer:bool,hello_sent:bool,handshaking:bool,kind:Option<HandshakeKind>,
    alpn:Option<&[u8]>,peer_ready:bool)->Result<Flight>{
    if matches!(kind,Some(HandshakeKind::FullWithHelloRetryRequest|HandshakeKind::Resumed)){
        return Err(Denied::State);
    }
    if viewer && !hello_sent{
        // Initial ClientHello only. No inbound record is accepted
        // until all of its emitted bytes are actually submitted.
        if handshaking && kind.is_none() && alpn.is_none() && !peer_ready{
            return Ok(Flight::Release);
        }
        return Err(Denied::State);
    }
    if viewer && handshaking{return Ok(Flight::Hold);}
    if kind!=Some(HandshakeKind::Full) || alpn!=Some(ALPN){
        return Err(Denied::State);
    }
    if !handshaking && !peer_ready{return Err(Denied::State);}
    Ok(Flight::Release)
}

struct Budget{left:usize,records:usize}
impl Budget{
    fn new()->Self{Self{left:HANDSHAKE_BYTES,records:HANDSHAKE_RECORDS}}
    fn charge(&mut self,n:usize)->Result<()>{
        self.left=self.left.checked_sub(n).ok_or(Denied::Io)?;Ok(())
    }
    fn header(&mut self)->Result<()>{
        self.records=self.records.checked_sub(1).ok_or(Denied::Io)?;
        self.charge(5)
    }
}
fn valid_record_header(h:&[u8],encrypted_only:bool)->bool{
    if h.len()!=5 || h[1]!=3{return false;}
    if encrypted_only{return h[0]==23 && h[2]==3;}
    matches!(h[0],20..=23) && (h[2]==3 || (h[0]==22 && h[2]==1))
}
struct Record{bytes:Box<[u8;RECORD_MAX]>,used:usize,target:usize}
impl Record{
    fn new()->Self{Self{bytes:Box::new([0;RECORD_MAX]),used:0,target:5}}
    fn clear(&mut self){self.bytes[..self.used].zeroize();self.used=0;self.target=5;}
    fn push(&mut self,bytes:&[u8],budget:&mut Budget,encrypted_only:bool)->Result<usize>{
        if bytes.is_empty() || self.used==self.target{return Err(Denied::State);}
        if self.used==0{budget.header()?;}
        let n=(self.target-self.used).min(bytes.len());
        self.bytes[self.used..self.used+n].copy_from_slice(&bytes[..n]);self.used+=n;
        if self.used==5 && self.target==5{
            // TLS 1.3 encrypted records have outer type 23 and
            // legacy version 0x0303. During handshake rustls still
            // handles legal compatibility CCS/ClientHello/alerts.
            // Reject impossible headers before body admission.
            let h=&self.bytes[..5];
            if !valid_record_header(h,encrypted_only){return Err(Denied::Io);}
            let size=usize::from(u16::from_be_bytes([self.bytes[3],self.bytes[4]]));
            if size==0 || size>RECORD_MAX-5{return Err(Denied::Io);}
            budget.charge(size)?;self.target=5+size;
        }
        Ok(n)
    }
    fn complete(&self)->bool{self.target>5 && self.used==self.target}
}
impl Drop for Record{fn drop(&mut self){self.bytes[..].zeroize();}}

struct Prefix{bytes:[u8;PREFIX_MAX],used:usize}
impl Prefix{fn new()->Self{Self{bytes:[0;PREFIX_MAX],used:0}}}
impl Write for Prefix{
    fn write(&mut self,bytes:&[u8])->io::Result<usize>{
        let n=bytes.len().min(PREFIX_MAX-self.used);
        if n==0 && !bytes.is_empty(){return Err(io::ErrorKind::WouldBlock.into());}
        self.bytes[self.used..self.used+n].copy_from_slice(&bytes[..n]);self.used+=n;Ok(n)
    }
    fn flush(&mut self)->io::Result<()>{Ok(())}
}
impl Drop for Prefix{fn drop(&mut self){self.bytes.zeroize();}}

// The serialized attached DataDriver owns the only staged prefix
// and acknowledges it solely on actual outer raw submission.
// No application plaintext or historical diagnostic output is exposed.
// Cannot be constructed by the driver from a bool or digest.
// One proof belongs to the exact same sticky pair cell.
pub(super) struct LocalProof{
    cell:Arc<Cell>,request:[u8;32],viewer:bool,correlation:[u8;32],
}
impl LocalProof{
    pub(super) fn for_cell(self,cell:&Arc<Cell>)->Result<([u8;32],bool,[u8;32])>{
        if !Arc::ptr_eq(&self.cell,cell){return Err(Denied::State);}
        Ok((self.request,self.viewer,self.correlation))
    }
}

pub(super) struct InnerHandshake{
    conn:Option<Connection>,verifier:Verifier,viewer:bool,pin:[u8;32],
    cell:Arc<Cell>,anchor:Clock,deadline:Deadline,
    hello_sent:bool,prefix:Option<Prefix>,rx:Record,budget:Budget,
    binding:Binding,
    probe:Option<Probe>,
    proof_taken:bool,
}
impl InnerHandshake{
    pub(super) fn new(c:Credentials,context:&ExpectedContext,attempt:&[u8;32],
        time:Arc<Stage7Time>,cell:Arc<Cell>,anchor:Clock,deadline:Deadline)->Result<Self>{
        let result=(||{
            let now=time.observe()?.clock();now.elapsed(anchor)?;
            if cell.cancelled() || !deadline.live(now){return Err(Denied::State);}
            let (viewer,_,_,pin)=context.tls_roles();
            let binding=Binding::new(viewer,context.binding_record(attempt)?);
            let (conn,verifier)=connection(c,context,time)?;
            Ok(Self{conn:Some(conn),verifier,viewer,pin,cell:Arc::clone(&cell),anchor,deadline,
                hello_sent:false,prefix:None,rx:Record::new(),budget:Budget::new(),binding,probe:None,proof_taken:false})
        })();
        if result.is_err(){cell.cancel();}
        result
    }
    fn fail(&mut self){
        self.cell.cancel();self.conn=None;self.prefix=None;self.rx.clear();self.binding.fail();
        if let Some(mut probe)=self.probe.take(){probe.fail();}
    }
    fn c(&self)->Result<&Connection>{self.conn.as_ref().ok_or(Denied::State)}
    pub(super) fn io_clock(&self,clock:&mut impl FnMut()->Result<Clock>)->Result<Clock>{
        let first=clock()?;
        let c=self.c()?;
        if matches!(c.handshake_kind(),Some(HandshakeKind::FullWithHelloRetryRequest|HandshakeKind::Resumed)) ||
            (!c.is_handshaking() && !self.peer_ready()?){
            return Err(Denied::State);
        }
        let now=self.verifier.check(!c.is_handshaking())?;
        now.elapsed(first)?;now.elapsed(self.anchor)?;
        if self.cell.cancelled() || !self.deadline.live(first) || !self.deadline.live(now){
            return Err(Denied::Cancelled);
        }
        Ok(now)
    }
    fn check(&self,clock:&mut impl FnMut()->Result<Clock>)->Result<()>{
        self.io_clock(clock).map(|_|())
    }
    fn peer_ready(&self)->Result<bool>{
        let c=self.c()?;
        Ok(!c.is_handshaking() && c.protocol_version()==Some(ProtocolVersion::TLSv1_3) &&
            c.handshake_kind()==Some(HandshakeKind::Full) && c.alpn_protocol()==Some(ALPN) &&
            c.peer_certificates().is_some_and(|v|v.len()==1 && exact_leaf(&v[0],&[],&self.pin)))
    }
    fn gate(&self)->Result<Flight>{
        let c=self.c()?;
        flight(self.viewer,self.hello_sent,c.is_handshaking(),c.handshake_kind(),
            c.alpn_protocol(),self.peer_ready()?)
    }

    // Return a staged ciphertext prefix only, never a plaintext writer.
    // A held Viewer flight remains entirely in rustls until verified
    // Host Finished and the negotiated exact ALPN are observed.
    pub(super) fn stage(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<Option<&[u8]>>{
        let result=(||{
            self.check(&mut clock)?;
            if self.prefix.is_some(){return Err(Denied::State);}
            // An incomplete record owns its admission/budget until
            // completion. Do not stage an output or change phase.
            if self.rx.used!=0 || !self.c()?.wants_write(){return Ok(false);}
            if let Some(probe)=&self.probe{
                if !probe.sending() || !self.peer_ready()?{return Err(Denied::State);}
            }else if self.binding.dormant(){
                if self.gate()?==Flight::Hold{return Ok(false);}
            }else if !self.binding.sending() || !self.peer_ready()?{
                return Err(Denied::State);
            }
            let mut prefix=Prefix::new();
            let n=self.conn.as_mut().ok_or(Denied::State)?.write_tls(&mut prefix).map_err(|_|Denied::Io)?;
            if n==0 || n!=prefix.used{return Err(Denied::Io);}
            self.budget.charge(n)?;
            self.check(&mut clock)?;
            self.prefix=Some(prefix);
            Ok(true)
        })();
        match result{
            Ok(true)=>{let p=self.prefix.as_ref().ok_or(Denied::State)?;Ok(Some(&p.bytes[..p.used]))}
            Ok(false)=>Ok(None),
            Err(e)=>{self.fail();Err(e)}
        }
    }
    pub(super) fn submitted(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<()>{
        let result=(||{
            self.check(&mut clock)?;
            if self.prefix.take().is_none(){return Err(Denied::State);}
            if !self.c()?.wants_write(){
                if let Some(probe)=self.probe.as_mut(){
                    probe.drained()?;
                }else if self.binding.dormant(){
                    if self.viewer && !self.hello_sent{self.hello_sent=true;}
                }else{
                    self.binding.drained()?;
                }
            }
            self.check(&mut clock)
        })();
        if result.is_err(){self.fail();}
        result
    }
    // Incremental record assembly; returns exactly consumed prefix.
    // Inbound application bytes are fatal during this handshake phase.
    pub(super) fn receive(&mut self,bytes:&[u8],mut clock:impl FnMut()->Result<Clock>)->Result<usize>{
        let result=(||{
            self.check(&mut clock)?;
            if !self.binding.dormant() || self.prefix.is_some() || (self.viewer && !self.hello_sent) ||
                self.peer_ready()? || (self.rx.used==0 && self.c()?.wants_write() && self.gate()?==Flight::Release){
                return Err(Denied::State);
            }
            let n=self.rx.push(bytes,&mut self.budget,false)?;
            if self.rx.complete(){
                let conn=self.conn.as_mut().ok_or(Denied::State)?;
                let mut input=&self.rx.bytes[..self.rx.used];
                while !input.is_empty(){
                    if conn.read_tls(&mut input).map_err(|_|Denied::Io)?==0{return Err(Denied::Io);}
                }
                let state=conn.process_new_packets().map_err(|_|Denied::Io)?;
                if state.peer_has_closed() || state.plaintext_bytes_to_read()!=0{
                    return Err(Denied::State);
                }
                self.rx.clear();
                // Reject HRR before any queued response can be staged.
                if matches!(self.c()?.handshake_kind(),Some(HandshakeKind::FullWithHelloRetryRequest|HandshakeKind::Resumed)){
                    return Err(Denied::State);
                }
            }
            self.check(&mut clock)?;
            Ok(n)
        })();
        if result.is_err(){self.fail();}
        result
    }
    pub(super) fn ready(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<bool>{
        let result=(||{
            self.check(&mut clock)?;
            Ok(self.binding.dormant() && self.peer_ready()? && (!self.viewer || self.hello_sent) &&
                self.prefix.is_none() && self.rx.used==0 && !self.c()?.wants_write())
        })();
        if result.is_err(){self.fail();}
        result
    }

    // Handshake -> binding, on the same TLS object. Reset only the
    // phase-local byte/record budget; the original D never changes.
    pub(super) fn begin_binding(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<()>{
        let result=(||{
            if !self.ready(&mut clock)?{return Err(Denied::State);}
            self.binding.begin()?;
            self.budget=Budget::new(); // same 256 KiB / 128 RX records
            if self.binding.sending(){self.queue_binding()?;}
            self.check(&mut clock)
        })();
        if result.is_err(){self.fail();}
        result
    }
    fn queue_binding(&mut self)->Result<()>{
        if !self.peer_ready()? || self.prefix.is_some() || self.rx.used!=0 ||
            self.c()?.wants_write(){return Err(Denied::State);}
        let local=self.binding.local()?;
        self.conn.as_mut().ok_or(Denied::State)?.writer()
            .write_all(&local[..]).map_err(|_|Denied::Io)?;
        if !self.c()?.wants_write(){return Err(Denied::State);}
        Ok(())
    }

    // Input is encrypted bytes, never caller-supplied plaintext.
    // Only one admitted complete TLS record enters rustls per step.
    pub(super) fn receive_binding(&mut self,bytes:&[u8],
        mut clock:impl FnMut()->Result<Clock>)->Result<usize>{
        let result=(||{
            self.check(&mut clock)?;
            if self.probe.is_some() || !self.peer_ready()? || !self.binding.receiving() || self.prefix.is_some() ||
                self.c()?.wants_write(){return Err(Denied::State);}
            let n=self.rx.push(bytes,&mut self.budget,true)?;
            if self.rx.complete(){
                let conn=self.conn.as_mut().ok_or(Denied::State)?;
                let mut input=&self.rx.bytes[..self.rx.used];
                while !input.is_empty(){
                    if conn.read_tls(&mut input).map_err(|_|Denied::Io)?==0{return Err(Denied::Io);}
                }
                let state=conn.process_new_packets().map_err(|_|Denied::Io)?;
                let left=state.plaintext_bytes_to_read();
                if state.peer_has_closed() || left>self.binding.remaining()? || conn.wants_write(){
                    return Err(Denied::State);
                }
                if left!=0{
                    let mut plaintext=Zeroizing::new([0u8;BIND_LEN]);
                    conn.reader().read_exact(&mut plaintext[..left]).map_err(|_|Denied::Io)?;
                    self.binding.accept(&plaintext[..left])?;
                }
                self.rx.clear();
                // Host emits its binding only after matching all 182
                // bytes. Any known remaining input must be rejected
                // by the serialized driver before this can be sent.
                if self.binding.sending(){self.queue_binding()?;}
            }
            self.check(&mut clock)?;
            Ok(n)
        })();
        if result.is_err(){self.fail();}
        result
    }
    pub(super) fn binding_ready(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<bool>{
        let result=(||{
            self.check(&mut clock)?;
            Ok(self.probe.is_none() && self.binding.complete() && self.peer_ready()? &&
                self.prefix.is_none() && self.rx.used==0 && !self.c()?.wants_write())
        })();
        if result.is_err(){self.fail();}
        result
    }

    pub(super) fn begin_probe(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<()>{
        let result=(||{
            if !self.binding_ready(&mut clock)? || self.probe.is_some(){return Err(Denied::State);}
            self.probe=Some(Probe::new(self.viewer)?);
            self.budget=Budget{left:160*1024,records:128};
            if self.viewer{self.queue_probe(&mut clock)?;}
            self.check(&mut clock)
        })();
        if result.is_err(){self.fail();}
        result
    }
    pub(super) fn next_screen(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<()>{
        let result=(||{
            if !self.probe_ready(&mut clock)? || self.proof_taken{return Err(Denied::State);}
            self.probe=Some(Probe::new(self.viewer)?);
            // Per-image bounds rather than a cumulative inner TLS allowance.
            self.budget=Budget{left:160*1024,records:128};
            if self.viewer{self.queue_probe(&mut clock)?;}
            self.check(&mut clock)
        })();
        if result.is_err(){self.fail();}
        result
    }
    fn queue_probe(&mut self,clock:&mut impl FnMut()->Result<Clock>)->Result<()>{
        if !self.peer_ready()? || self.prefix.is_some() || self.rx.used!=0 ||
            self.c()?.wants_write(){return Err(Denied::State);}
        self.check(clock)?;
        if self.probe.as_ref().ok_or(Denied::State)?.needs_screen(){
            let frame=screen::capture()?;
            self.check(clock)?;
            self.probe.as_mut().ok_or(Denied::State)?.set_screen(frame)?;
        }
        let (local,n)=self.probe.as_ref().ok_or(Denied::State)?.local()?;
        self.conn.as_mut().ok_or(Denied::State)?.writer()
            .write_all(&local[..n]).map_err(|_|Denied::Io)?;
        if !self.c()?.wants_write(){return Err(Denied::State);}
        Ok(())
    }
    pub(super) fn receive_probe(&mut self,bytes:&[u8],
        mut clock:impl FnMut()->Result<Clock>)->Result<usize>{
        let result=(||{
            self.check(&mut clock)?;
            if !self.peer_ready()? || self.prefix.is_some() || self.c()?.wants_write(){
                return Err(Denied::State);
            }
            // Admission before copying even the first ciphertext byte.
            self.probe.as_ref().ok_or(Denied::State)?.remaining()?;
            let n=self.rx.push(bytes,&mut self.budget,true)?;
            if self.rx.complete(){
                let conn=self.conn.as_mut().ok_or(Denied::State)?;
                let mut input=&self.rx.bytes[..self.rx.used];
                while !input.is_empty(){
                    if conn.read_tls(&mut input).map_err(|_|Denied::Io)?==0{return Err(Denied::Io);}
                }
                let state=conn.process_new_packets().map_err(|_|Denied::Io)?;
                let left=state.plaintext_bytes_to_read();
                let probe=self.probe.as_mut().ok_or(Denied::State)?;
                if state.peer_has_closed() || conn.wants_write() || left>probe.remaining()?{
                    return Err(Denied::State);
                }
                if left!=0{
                    let mut plain=Zeroizing::new(vec![0u8;left.min(MAX_PLAIN)]);
                    conn.reader().read_exact(&mut plain[..left]).map_err(|_|Denied::Io)?;
                    probe.accept(&plain[..left])?;
                }
                self.rx.clear();
                if self.probe.as_ref().ok_or(Denied::State)?.sending(){self.queue_probe(&mut clock)?;}
            }
            self.check(&mut clock)?;
            Ok(n)
        })();
        if result.is_err(){self.fail();}
        result
    }
    // Local milestone only. No published record or permission.
    pub(super) fn probe_ready(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<bool>{
        let result=(||{
            self.check(&mut clock)?;
            Ok(self.probe.as_ref().ok_or(Denied::State)?.complete() && self.peer_ready()? &&
                self.prefix.is_none() && self.rx.used==0 && !self.c()?.wants_write())
        })();
        if result.is_err(){self.fail();}
        result
    }
    pub(super) fn take_screen(&mut self,mut clock:impl FnMut()->Result<Clock>)->Result<Option<Zeroizing<Vec<u8>>>>{
        if !self.probe_ready(&mut clock)?{return Err(Denied::State);}
        self.probe.as_mut().ok_or(Denied::State)?.take_screen()
    }
    // The only minting path. No proof leaves the native owner except
    // through the dedicated historical publication boundary.
    pub(super) fn take_local_proof(&mut self,mut clock:impl FnMut()->Result<Clock>)
        ->Result<(LocalProof,CertWindow)>{
        let result=(||{
            if self.proof_taken || !self.probe_ready(&mut clock)?{
                return Err(Denied::State);
            }
            let (request,correlation)=self.binding.correlation()?;
            let window=self.verifier.verified_window()?;
            self.check(&mut clock)?;
            self.proof_taken=true;
            Ok((LocalProof{cell:Arc::clone(&self.cell),request,viewer:self.viewer,correlation},window))
        })();
        if result.is_err(){self.fail();}
        result
    }
}
impl Drop for InnerHandshake{fn drop(&mut self){self.fail();}}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn viewer_initial_and_held_authentication_flight(){
        assert_eq!(flight(true,false,true,None,None,false),Ok(Flight::Release));
        assert!(flight(true,false,false,Some(HandshakeKind::Full),Some(ALPN),true).is_err());
        assert_eq!(flight(true,true,true,Some(HandshakeKind::Full),Some(ALPN),false),Ok(Flight::Hold));
        assert!(flight(true,true,false,Some(HandshakeKind::Full),Some(ALPN),false).is_err());
        assert!(flight(true,true,false,Some(HandshakeKind::Full),Some(b"wrong"),true).is_err());
        assert_eq!(flight(true,true,false,Some(HandshakeKind::Full),Some(ALPN),true),Ok(Flight::Release));
    }
    #[test]
    fn hrr_resumption_and_wrong_host_profile_denied(){
        for kind in [HandshakeKind::FullWithHelloRetryRequest,HandshakeKind::Resumed]{
            for viewer in [false,true]{assert!(flight(viewer,true,true,Some(kind),Some(ALPN),false).is_err());}
        }
        assert!(flight(false,false,true,Some(HandshakeKind::Full),None,false).is_err());
        assert_eq!(flight(false,false,true,Some(HandshakeKind::Full),Some(ALPN),false),Ok(Flight::Release));
    }
    #[test]
    fn encrypted_application_phases_reject_cleartext_record_headers(){
        assert!(valid_record_header(&[22,3,1,0,1],false));
        assert!(valid_record_header(&[20,3,3,0,1],false));
        assert!(valid_record_header(&[23,3,3,0,1],true));
        for h in [[22,3,3,0,1],[20,3,3,0,1],[21,3,3,0,1],
                  [23,3,1,0,1],[23,3,4,0,1],[24,3,3,0,1]]{
            let mut record=Record::new();let mut budget=Budget::new();
            assert!(record.push(&h,&mut budget,true).is_err());
            assert_eq!(record.used,5);
            assert_eq!(record.target,5);
        }
        assert!(!valid_record_header(&[23,3,1,0,1],false));
    }
    #[test]
    fn reserve_record_body_before_copy_and_share_egress_budget(){
        let mut b=Budget{left:9,records:1};
        let mut r=Record::new();
        assert_eq!(r.push(&[22,3],&mut b,false),Ok(2));assert_eq!(b.left,4);
        assert_eq!(r.push(&[3,0,4,1,2],&mut b,false),Ok(3));assert_eq!(b.left,0);
        assert_eq!(r.used,5);assert!(!r.complete());
        assert_eq!(r.push(&[1,2,3,4],&mut b,false),Ok(4));assert!(r.complete());
        assert!(b.charge(1).is_err());
        r.clear();assert!(r.push(&[22],&mut b,false).is_err());
        let mut r=Record::new();let mut b=Budget{left:8,records:1};
        assert!(r.push(&[22,3,3,0,4],&mut b,false).is_err());
        assert_eq!(r.used,5);
    }
}
