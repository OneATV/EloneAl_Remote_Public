//! Private, default-disabled native socket driver. No runtime caller.
//! Literal preprovisioned destinations only; TLS identity validation
//! and original Authority/intent binding remain mandatory at its caller.
use super::*;
use std::{mem::{size_of, zeroed}, net::SocketAddr, ptr};
use windows_sys::Win32::{
    Foundation::HANDLE,
    Networking::WinSock::*,
};
use zeroize::Zeroize;

const WIRE_MAX: usize = 32 * 1024 + 14;
const WAIT_SLICE_MS: u32 = 20;
const INTEREST: u32 = FD_READ | FD_WRITE | FD_CONNECT | FD_CLOSE;

// Process-owned startup, performed during explicit isolated setup,
// never on an irreversible send path. No retries on startup failure.
pub(super) struct Startup;
impl Startup {
    pub(super) fn new() -> Result<Arc<Self>> {
        let mut info: WSADATA = unsafe { zeroed() };
        if unsafe { WSAStartup(0x0202, &mut info) } != 0 { return Err(Denied::Io); }
        if info.wVersion != 0x0202 {
            unsafe { WSACleanup() };
            return Err(Denied::Io);
        }
        Ok(Arc::new(Self))
    }
}
impl Drop for Startup {
    fn drop(&mut self) { unsafe { WSACleanup() }; }
}

// WSAEVENT is stored as an opaque integer so the wake reference can be
// shared by the generation-scoped cancellation cell. Its unique owner
// closes it only after the last Arc<Cell> reference has disappeared.
// WSASetEvent is safe concurrently with the sole owner waiting.
pub(super) struct Wake {
    raw: WSAEVENT,
    _startup: Arc<Startup>,
}
impl Wake {
    pub(super) fn new(startup: &Arc<Startup>) -> Result<Self> {
        let handle = unsafe { WSACreateEvent() };
        if handle == 0 { return Err(Denied::Io); }
        Ok(Self { raw: handle, _startup: Arc::clone(startup) })
    }
    fn handle(&self) -> WSAEVENT { self.raw }
    // Only the separate command event may be reset, under its slot lock.
    pub(super) fn reset_command(&self)->Result<()> {
        if unsafe { WSAResetEvent(self.handle()) } == 0 { return Err(Denied::Io); }
        Ok(())
    }
    pub(super) fn signal(&self) {
        // Sticky atomic CANCEL is authoritative. A failed event signal
        // cannot revive admission; the wait also has a <=20ms slice.
        unsafe { WSASetEvent(self.handle()) };
    }
}
impl Drop for Wake {
    fn drop(&mut self) { unsafe { WSACloseEvent(self.handle()) }; }
}

// Not Clone. One owner, synchronous nonoverlapped operations, no
// inherited handle or positive linger. An uncertain close is never
// retried against a potentially recycled socket descriptor.
struct Socket {
    raw: SOCKET,
    event: Option<Wake>,
    startup: Option<Arc<Startup>>,
    attempted_close: bool,
    closed: bool,
}

impl Socket {
    fn allocate(startup: &Arc<Startup>, address: SocketAddr) -> Result<Self> {
        let af = match address { SocketAddr::V4(_) => AF_INET, SocketAddr::V6(_) => AF_INET6 };
        let raw = unsafe { WSASocketW(i32::from(af), SOCK_STREAM, IPPROTO_TCP,
            ptr::null(), 0, WSA_FLAG_NO_HANDLE_INHERIT) };
        if raw == INVALID_SOCKET { return Err(Denied::Io); }
        Ok(Self {
            raw, event: None, startup: Some(Arc::clone(startup)),
            attempted_close: false, closed: false,
        })
    }

    // Transport retains the raw descriptor BEFORE configuration.
    // Failed setup must not discard uncertain-close evidence.
    fn configure(&mut self) -> Result<()> {
        if self.event.is_some() || self.attempted_close { return Err(Denied::State); }
        let startup = self.startup.as_ref().ok_or(Denied::State)?;
        let linger = LINGER { l_onoff: 0, l_linger: 0 };
        if unsafe { setsockopt(self.raw, SOL_SOCKET, SO_LINGER,
            (&linger as *const LINGER).cast(), size_of::<LINGER>() as i32) } != 0 {
            return Err(Denied::Io);
        }
        self.event = Some(Wake::new(startup)?);
        if unsafe { WSAEventSelect(self.raw, self.event.as_ref().ok_or(Denied::Io)?.handle(), INTEREST as i32) } != 0 {
            return Err(Denied::Io);
        }
        Ok(())
    }

    fn connect_once(&self, address: SocketAddr) -> Result<bool> {
        // No DNS, proxy, fallback or retry. Original DNS hostname
        // remains the independent TLS verification identity.
        let result = match address {
            SocketAddr::V4(a) => {
                let mut sa: SOCKADDR_IN = unsafe { zeroed() };
                sa.sin_family = AF_INET;
                sa.sin_port = a.port().to_be();
                sa.sin_addr.S_un.S_addr = u32::from_ne_bytes(a.ip().octets());
                unsafe { connect(self.raw, (&sa as *const SOCKADDR_IN).cast(), size_of::<SOCKADDR_IN>() as i32) }
            }
            SocketAddr::V6(a) => {
                if a.flowinfo() != 0 || a.scope_id() != 0 { return Err(Denied::State); }
                let mut sa: SOCKADDR_IN6 = unsafe { zeroed() };
                sa.sin6_family = AF_INET6;
                sa.sin6_port = a.port().to_be();
                sa.sin6_addr.u.Byte = a.ip().octets();
                unsafe { connect(self.raw, (&sa as *const SOCKADDR_IN6).cast(), size_of::<SOCKADDR_IN6>() as i32) }
            }
        };
        if result == 0 { Ok(true) }
        else if result == SOCKET_ERROR && unsafe { WSAGetLastError() } == WSAEWOULDBLOCK { Ok(false) }
        else { Err(Denied::Io) }
    }

    fn write(&self, bytes: &[u8]) -> Result<Submission> {
        if bytes.is_empty() || bytes.len() > PREFIX_MAX { return Err(Denied::State); }
        let n = unsafe { send(self.raw, bytes.as_ptr(), bytes.len() as i32, 0) };
        io_result(n, bytes.len(), if n == SOCKET_ERROR { unsafe { WSAGetLastError() } } else { 0 })
    }

    fn read(&self, bytes: &mut [u8]) -> Result<Submission> {
        if bytes.is_empty() || bytes.len() > PREFIX_MAX { return Err(Denied::State); }
        let n = unsafe { recv(self.raw, bytes.as_mut_ptr(), bytes.len() as i32, 0) };
        io_result(n, bytes.len(), if n == SOCKET_ERROR { unsafe { WSAGetLastError() } } else { 0 })
    }

    fn wait(&self, wake: &Wake, command:Option<&Wake>, millis: u32) -> Result<u32> {
        self.wait_events(wake,command,millis,false)
    }

    // Connected socket: poll readiness directly, rather than interpreting
    // a notification record as a successful read/write or a transport error.
    // Cancellation and command wakes are checked before the bounded poll;
    // the caller checks the owner again afterwards, before any actual I/O.
    fn wait_connected(&self,wake:&Wake,command:Option<&Wake>,millis:u32,writing:bool)->Result<u32>{
        if millis>WAIT_SLICE_MS{return Err(Denied::State);}
        let events:[HANDLE;2]=[wake.handle() as HANDLE,
            command.map(Wake::handle).unwrap_or_else(||wake.handle()) as HANDLE];
        let count=if command.is_some(){2}else{1};
        match unsafe{WSAWaitForMultipleEvents(count,events.as_ptr(),0,0,0)}{
            n if n==WSA_WAIT_EVENT_0 as u32=>return Err(Denied::Cancelled),
            n if command.is_some() && n==WSA_WAIT_EVENT_0 as u32+1=>return Ok(0),
            WSA_WAIT_TIMEOUT=>{},
            _=>return Err(Denied::Io),
        }
        let interest=POLLRDNORM|if writing{POLLWRNORM}else{0};
        let mut fd=WSAPOLLFD{fd:self.raw,events:interest,revents:0};
        let n=unsafe{WSAPoll(&mut fd,1,millis as i32)};
        poll_result(n,fd.revents,interest)
    }

    fn wait_events(&self,wake:&Wake,command:Option<&Wake>,millis:u32,time_eof:bool)->Result<u32>{
        if millis > WAIT_SLICE_MS { return Err(Denied::State); }
        let event = self.event.as_ref().ok_or(Denied::State)?.handle();
        // Cancellation first if both are signaled; never reset wake.
        // windows-sys 0.61.2 declares this wait's array as HANDLE,
        // unlike the WSAEVENT scalar used by the other Winsock calls.
        let events: [HANDLE; 3] = [wake.handle() as HANDLE, event as HANDLE,
            command.map(Wake::handle).unwrap_or(event) as HANDLE];
        let count=if command.is_some(){3}else{2};
        let observed = unsafe { WSAWaitForMultipleEvents(count, events.as_ptr(), 0, millis, 0) };
        match observed {
            n if n == WSA_WAIT_EVENT_0 as u32 => Err(Denied::Cancelled),
            n if n == WSA_WAIT_EVENT_0 as u32 + 1 => {
                let mut state: WSANETWORKEVENTS = unsafe { zeroed() };
                if unsafe { WSAEnumNetworkEvents(self.raw, event, &mut state) } != 0 {
                    return Err(Denied::Io);
                }
                if time_eof { time_event_result(state.lNetworkEvents as u32,&state.iErrorCode) }
                else { event_result(state.lNetworkEvents as u32,&state.iErrorCode) }
            }
            n if command.is_some() && n == WSA_WAIT_EVENT_0 as u32 + 2 => Ok(0),
            WSA_WAIT_TIMEOUT => Ok(0),
            _ => Err(Denied::Io),
        }
    }

    // Only the separate signed-time protocol permits a write
    // half-close and accepts a real recv(0) as the required EOF.
    fn time_shutdown_write(&self)->Result<()>{
        if unsafe{shutdown(self.raw,SD_SEND)}==0 {Ok(())}else{Err(Denied::Io)}
    }
    fn time_read(&self,bytes:&mut[u8])->Result<TimeRead>{
        if bytes.is_empty() || bytes.len()>PREFIX_MAX{return Err(Denied::State);}
        let n=unsafe{recv(self.raw,bytes.as_mut_ptr(),bytes.len() as i32,0)};
        let error=if n==SOCKET_ERROR{unsafe{WSAGetLastError()}}else{0};
        time_read_result(n,bytes.len(),error)
    }

    fn close_confirmed(&mut self) -> bool {
        if self.attempted_close { return self.closed; }
        self.attempted_close = true;
        self.closed = unsafe { closesocket(self.raw) } == 0;
        if self.closed {
            self.raw = INVALID_SOCKET;
            self.event.take();
        } else {
            // An ambiguous close cannot refund reservation or allow
            // WSACleanup to cancel unrelated Winsock owners. Retain
            // both event and startup until process termination.
            if let Some(e) = self.event.take() { std::mem::forget(e); }
            if let Some(s) = self.startup.take() { std::mem::forget(s); }
        }
        self.closed
    }
}
impl Drop for Socket {
    fn drop(&mut self) { self.close_confirmed(); }
}

fn io_result(n: i32, limit: usize, error: i32) -> Result<Submission> {
    if n == SOCKET_ERROR && error == WSAEWOULDBLOCK { return Ok(Submission::WouldBlock); }
    // zero recv is EOF; zero send is ambiguous/no progress. Both deny.
    if n <= 0 || n as usize > limit { return Err(Denied::Io); }
    Ok(Submission::Accepted(n as usize))
}

fn event_result(bits: u32, errors: &[i32; 10]) -> Result<u32> {
    if bits == 0 || bits & !INTEREST != 0 || bits & FD_CLOSE != 0 {
        return Err(Denied::Io);
    }
    for (bit, index) in [(FD_READ, FD_READ_BIT), (FD_WRITE, FD_WRITE_BIT), (FD_CONNECT, FD_CONNECT_BIT)] {
        if bits & bit != 0 && errors[index as usize] != 0 { return Err(Denied::Io); }
    }
    Ok(bits)
}

// Poll readiness is advisory only. The subsequent nonblocking I/O
// still decides whether bytes were accepted, blocked, or the peer closed.
fn poll_result(n:i32,events:i16,interest:i16)->Result<u32>{
    if n==0 && events==0{return Ok(0);}
    if n!=1 || events==0 || events & (POLLERR|POLLHUP|POLLNVAL)!=0 || events & !interest!=0{
        return Err(Denied::Io);
    }
    let mut bits=0;
    if events & POLLRDNORM!=0{bits|=FD_READ;}
    if events & POLLWRNORM!=0{bits|=FD_WRITE;}
    Ok(bits)
}

// Separate signed-time EOF semantics. A close event alone is never
// proof of EOF; drain actual recv results and reject reset/errors.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum TimeRead{Bytes(usize),WouldBlock,Eof}
fn time_read_result(n:i32,limit:usize,error:i32)->Result<TimeRead>{
    if n==0{return Ok(TimeRead::Eof);}
    match io_result(n,limit,error)?{
        Submission::Accepted(n)=>Ok(TimeRead::Bytes(n)),
        Submission::WouldBlock=>Ok(TimeRead::WouldBlock),
    }
}
fn time_event_result(bits:u32,errors:&[i32;10])->Result<u32>{
    if bits==0 || bits & !INTEREST !=0{return Err(Denied::Io);}
    for (bit,index) in [(FD_READ,FD_READ_BIT),(FD_WRITE,FD_WRITE_BIT),
        (FD_CONNECT,FD_CONNECT_BIT),(FD_CLOSE,FD_CLOSE_BIT)]{
        if bits & bit !=0 && errors[index as usize]!=0{return Err(Denied::Io);}
    }
    Ok(bits)
}

// Signed-time transport has no positive session reservation. It uses
// the existing private preflight cancellation cell, independently of
// the later control/pair slot. No caller or listener is activated here.
struct TimeGuard<'a>{
    cell:&'a Cell,sent:Clock,until:Deadline,
    registry:&'a Registry,generation:u64,session:u32,
}
impl TimeGuard<'_>{
    fn check(&self)->Result<Clock>{
        if self.cell.cancelled(){return Err(Denied::Cancelled);}
        let (_,now)=super::windows_state::monotonic_bracket()?;
        now.elapsed(self.sent)?;
        if !self.until.live(now){return Err(Denied::Clock);}
        self.registry.preflight_current(self.cell,self.generation,self.session,now)?;
        if self.cell.cancelled(){return Err(Denied::Cancelled);}
        Ok(now)
    }
    fn call<T>(&self,op:impl FnOnce()->Result<T>)->Result<T>{
        self.check()?;
        self.cell.begin()?;
        let result=(||{
            self.check()?;
            let v=op()?;
            self.check()?;
            self.cell.finish()?;
            self.check()?;
            Ok(v)
        })();
        if result.is_err(){self.cell.cancel();}
        result
    }
    fn wait(&self,socket:&Socket,wake:&Wake)->Result<u32>{
        let now=self.check()?;
        let a=self.until.instant.checked_duration_since(now.instant).ok_or(Denied::Clock)?;
        let b=self.until.biased.checked_sub(now.biased).ok_or(Denied::Clock)?/10_000;
        let millis=a.as_millis().min(u128::from(b)).min(u128::from(WAIT_SLICE_MS)) as u32;
        if millis==0{return Err(Denied::Clock);}
        // Local wake, not installed in the shared cell's one-time slot.
        // Cancellation is rechecked after a <=20ms wait; no new owner.
        let bits=socket.wait_events(wake,None,millis,true)?;
        self.check()?;
        Ok(bits)
    }
}

// Exactly one literal destination, one fixed request, one response.
// Caller must own one preflight attempt, enforce monitor invalidation,
// and retire on failure; no automatic retry or route substitution.
pub(super) fn acquire_signed_time(startup:&Arc<Startup>,
    profile:&super::trust_profile::VerifiedProfile,cell:&Cell,
    registry:&Registry,generation:u64,session:u32)
    ->Result<super::trusted_time::VerifiedTime>{
    use super::trusted_time::{Pending,RESPONSE};
    let result=(||{
        if cell.cancelled(){return Err(Denied::Cancelled);}
        let (sent,_)=super::windows_state::monotonic_bracket()?;
        let pending=Pending::new(profile,sent)?;
        let guard=TimeGuard{cell,sent,until:pending.deadline().intersect(registry.run_until),registry,generation,session};
        let address=profile.time_address();
        let wake=guard.call(||Wake::new(startup))?;
        let mut socket=guard.call(||Socket::allocate(startup,address))?;
        guard.call(||socket.configure())?;
        if !guard.call(||socket.connect_once(address))?{
            loop{
                let bits=guard.wait(&socket,&wake)?;
                if bits & FD_CLOSE !=0{return Err(Denied::Io);}
                if bits & FD_CONNECT !=0{break;}
            }
        }
        let request=pending.request();
        let mut cursor=0;
        while cursor<request.len(){
            match guard.call(||socket.write(&request[cursor..]))?{
                Submission::Accepted(n)=>cursor+=n,
                Submission::WouldBlock=>{
                    if guard.wait(&socket,&wake)? & FD_CLOSE !=0{return Err(Denied::Io);}
                }
            }
        }
        guard.call(||socket.time_shutdown_write())?;
        let mut response=[0u8;RESPONSE];
        let mut used=0;
        let mut extra=[0u8;1];
        loop{
            let next=if used<RESPONSE{&mut response[used..]}else{&mut extra[..]};
            match guard.call(||socket.time_read(next))?{
                TimeRead::Bytes(n)=>{
                    if used==RESPONSE{return Err(Denied::Io);}
                    used+=n;
                }
                TimeRead::WouldBlock=>{guard.wait(&socket,&wake)?;}
                TimeRead::Eof=>{
                    if used!=RESPONSE{return Err(Denied::Io);}
                    break;
                }
            }
        }
        // Receipt includes EOF and confirmed local socket retirement.
        // If close is ambiguous, retain startup/event per Socket policy.
        guard.call(||if socket.close_confirmed(){Ok(())}else{Err(Denied::Io)})?;
        let received=guard.check()?;
        let verified=pending.verify(&response,received)?;
        guard.check()?;
        Ok(verified)
    })();
    if result.is_err(){cell.cancel();}
    result
}

// Fixed staged wire bytes, never re-encode a partly sent frame.
// No caller-supplied cursor, retry or new frame while pending.
struct Staged {
    bytes: Box<[u8; WIRE_MAX]>,
    len: usize,
    cursor: usize,
}
impl Staged {
    fn new() -> Self { Self { bytes: Box::new([0; WIRE_MAX]), len: 0, cursor: 0 } }
    fn load(&mut self, wire: &[u8]) -> Result<()> {
        if self.len != 0 || wire.is_empty() || wire.len() > WIRE_MAX { return Err(Denied::State); }
        self.bytes[..wire.len()].copy_from_slice(wire);
        self.len = wire.len();
        Ok(())
    }
    fn prefix(&self) -> &[u8] {
        &self.bytes[self.cursor..self.len.min(self.cursor + PREFIX_MAX)]
    }
    fn advance(&mut self, result: Submission) -> Result<()> {
        match result {
            Submission::WouldBlock => Ok(()),
            Submission::Accepted(n) if n > 0 && n <= self.prefix().len() => {
                self.bytes[self.cursor..self.cursor+n].zeroize();
                self.cursor += n;
                if self.cursor == self.len { self.clear(); }
                Ok(())
            }
            _ => Err(Denied::Io),
        }
    }
    fn clear(&mut self) {
        self.bytes[..].zeroize();
        self.cursor = 0;
        self.len = 0;
    }
}
impl Drop for Staged { fn drop(&mut self) { self.clear(); } }

#[derive(Clone, Copy, PartialEq, Eq)]
enum State { New, Connecting, Connected, Published, Terminal }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SendProgress { Pending, WouldBlock, Complete }

// Synchronous owner, no detached transport worker, no public entry.
// All concrete I/O flows through the existing generation CAS.
// The trusted clock callback must verify actual UTC, original intent
// and routing; this adapter does not synthesize those prerequisites.
pub(super) struct Transport {
    owner: Option<Owner>,
    socket: Option<Socket>,
    staged: Staged,
    state: State,
    uncertain: bool,
}

impl Transport {
    pub(super) fn connected(&self) -> bool { self.state == State::Connected }
    pub(super) fn has_pending_wire(&self) -> bool { self.staged.len != 0 }

    pub(super) fn check_live(&mut self, now: Clock) -> Result<()> {
        let result = self.owner.as_mut().ok_or(Denied::State).and_then(|o| o.check(now));
        if result.is_err() { self.fail(); }
        result
    }

    pub(super) fn new(owner: Owner) -> Self {
        Self { owner: Some(owner), socket: None, staged: Staged::new(), state: State::New, uncertain: false }
    }

    pub(super) fn fail(&mut self) {
        if let Some(o) = self.owner.as_mut() { o.retire(); }
        self.state = State::Terminal;
        self.staged.clear();
        if let Some(s) = self.socket.as_mut() {
            if !s.close_confirmed() { self.uncertain = true; }
        }
    }

    pub(super) fn connect(&mut self, startup: &Arc<Startup>, address: SocketAddr,
        mut clock: impl FnMut() -> Result<Clock>) -> Result<()> {
        let result = (|| {
            if self.state != State::New || address.port() == 0 ||
                address.ip().is_unspecified() || address.ip().is_multicast() { return Err(Denied::State); }
            let o = self.owner.as_mut().ok_or(Denied::State)?;
            let cell = Arc::clone(&o.handle.cell);
            let socket = &mut self.socket;
            // Install wake exactly once before network setup; a raced
            // cancellation is rechecked and the event remains sticky.
            let wake = Wake::new(startup)?;
            cell.wake.set(wake).map_err(|_| Denied::State)?;
            if cell.cancelled() { cell.wake.get().ok_or(Denied::State)?.signal(); return Err(Denied::Cancelled); }
            o.admit(&mut clock, || {
                *socket = Some(Socket::allocate(startup, address)?);
                Ok(())
            })?;
            o.admit(&mut clock, || socket.as_mut().ok_or(Denied::State)?.configure())?;
            let connected = o.admit(&mut clock, || socket.as_ref().ok_or(Denied::State)?.connect_once(address))?;
            self.state = if connected { State::Connected } else { State::Connecting };
            Ok(())
        })();
        if result.is_err() { self.fail(); }
        result
    }

    pub(super) fn wait(&mut self, clock: impl FnMut() -> Result<Clock>) -> Result<u32> {
        self.wait_command(None,clock)
    }

    pub(super) fn wait_command(&mut self,command:Option<&Wake>,
        mut clock: impl FnMut() -> Result<Clock>) -> Result<u32> {
        let result = (|| {
            if !matches!(self.state, State::Connecting | State::Connected) { return Err(Denied::State); }
            let o = self.owner.as_mut().ok_or(Denied::State)?;
            let now = clock()?;
            o.check(now)?;
            let remaining = o.deadline.instant.checked_duration_since(now.instant).ok_or(Denied::Clock)?;
            let biased_ms = o.deadline.biased.checked_sub(now.biased).ok_or(Denied::Clock)? / 10_000;
            let millis = remaining.as_millis().min(u128::from(biased_ms)).min(u128::from(WAIT_SLICE_MS)) as u32;
            if millis == 0 { return Err(Denied::Clock); }
            let cell = Arc::clone(&o.handle.cell);
            let socket = self.socket.as_ref().ok_or(Denied::State)?;
            // Bounded wait is not an irreversible I/O admission. No
            // registry lock or withdrawal lock across the wait.
            let wake=cell.wake.get().ok_or(Denied::State)?;
            let bits=if self.state==State::Connected{
                socket.wait_connected(wake,command,millis,self.staged.len!=0)?
            }else{
                socket.wait(wake,command,millis)?
            };
            o.check(clock()?)?;
            if self.state == State::Connecting && bits & FD_CONNECT != 0 {
                o.admit(&mut clock, || Ok(()))?; // adoption gate after actual FD_CONNECT
                self.state = State::Connected;
            }
            Ok(bits)
        })();
        if result.is_err() { self.fail(); }
        result
    }

    // Redeem only inside the real data socket owner. The caller still
    // has to stage immediately under the unchanged attachment deadline.
    pub(super) fn redeem_ticket(&mut self,ticket:crate::link::TransportTicket,
        request:&[u8;32],role:bool,now:Clock)->Result<zeroize::Zeroizing<[u8;32]>>{
        let result=(||{
            if self.state!=State::Connected{return Err(Denied::State);}
            let owner=self.owner.as_mut().ok_or(Denied::State)?;
            if owner.lane!=Lane::Pair{return Err(Denied::State);}
            owner.check(now)?;
            ticket.take_for(owner.handle.generation,request,role,&owner.handle.cell,now)
                .map(zeroize::Zeroizing::new)
        })();
        if result.is_err(){self.fail();}
        result
    }

    pub(super) fn stage(&mut self, wire: &[u8]) -> Result<()> {
        let result = if self.state == State::Connected { self.staged.load(wire) } else { Err(Denied::State) };
        if result.is_err() { self.fail(); }
        result
    }

    // Complete means accepted wire bytes, not peer reception.
    // Partial progress and WouldBlock have distinct scheduling paths.
    pub(super) fn send_step(&mut self, guard: Option<&Arc<Cell>>,
        mut clock: impl FnMut() -> Result<Clock>) -> Result<SendProgress> {
        let result = (|| {
            if self.state != State::Connected || self.staged.len == 0 { return Err(Denied::State); }
            let socket = self.socket.as_ref().ok_or(Denied::State)?;
            let o = self.owner.as_mut().ok_or(Denied::State)?;
            let n = o.submit_guarded_prefix(self.staged.prefix(), guard, &mut clock, |b| socket.write(b))?;
            self.staged.advance(n)?;
            Ok(match n {
                Submission::WouldBlock => SendProgress::WouldBlock,
                Submission::Accepted(_) if self.staged.len == 0 => SendProgress::Complete,
                Submission::Accepted(_) => SendProgress::Pending,
            })
        })();
        if result.is_err() {
            if let Some(cell) = guard { cell.cancel(); }
            self.fail();
        }
        result
    }

    pub(super) fn recv_step(&mut self, bytes: &mut [u8], mut clock: impl FnMut() -> Result<Clock>) -> Result<Submission> {
        bytes.zeroize();
        let result = (|| {
            if self.state != State::Connected { return Err(Denied::State); }
            let socket = self.socket.as_ref().ok_or(Denied::State)?;
            self.owner.as_mut().ok_or(Denied::State)?.admit(&mut clock, || socket.read(bytes))
        })();
        match result {
            Ok(Submission::Accepted(n)) => bytes[n..].zeroize(),
            Ok(Submission::WouldBlock) => bytes.zeroize(),
            Err(_) => { bytes.zeroize(); self.fail(); }
        }
        result
    }

    pub(super) fn publish(&mut self,proof:super::inner_tls::LocalProof,
        writer:&super::history::HistoryWriter,before:impl FnMut()->Result<Clock>,
        after:impl FnOnce()->Result<Clock>)->Result<()>{
        let result=(||{
            if self.state!=State::Connected || self.staged.len!=0{return Err(Denied::State);}
            self.owner.as_mut().ok_or(Denied::State)?.publish_proof(proof,writer,before,after)?;
            self.state=State::Published;
            Ok(())
        })();
        if result.is_err(){self.fail();}
        result
    }

    // The synchronous owner has no additional worker to join.
    // Actual close must be confirmed before refunding reservation.
    pub(super) fn retire(mut self) -> Result<()> {
        self.fail();
        if self.uncertain { return Err(Denied::Io); }
        self.owner.take().ok_or(Denied::State)?.release_after_retirement()
    }
}
impl Drop for Transport {
    fn drop(&mut self) { self.fail(); }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staged_cursor_preserves_unsent_bytes() {
        let mut s = Staged::new();
        let wire = [7; PREFIX_MAX + 5];
        s.load(&wire).unwrap();
        assert_eq!(s.prefix().len(), PREFIX_MAX);
        s.advance(Submission::Accepted(1000)).unwrap();
        assert_eq!(s.prefix(), &wire[1000..]);
        s.advance(Submission::WouldBlock).unwrap();
        assert_eq!(s.cursor, 1000);
        assert!(s.load(b"overwrite").is_err());
        assert!(s.advance(Submission::Accepted(30)).is_err());
        s.advance(Submission::Accepted(29)).unwrap();
        assert_eq!(s.len, 0);
        assert!(s.bytes.iter().all(|b| *b == 0));
    }

    #[test]
    fn socket_result_never_retries_eof_or_unknown_error() {
        assert_eq!(io_result(-1, 5, WSAEWOULDBLOCK), Ok(Submission::WouldBlock));
        assert_eq!(io_result(3, 5, 0), Ok(Submission::Accepted(3)));
        for n in [-2, -1, 0, 6] { assert_eq!(io_result(n, 5, 0), Err(Denied::Io)); }
    }

    #[test]
    fn connect_read_write_event_validation() {
        let mut errors = [0;10];
        assert_eq!(event_result(FD_CONNECT|FD_WRITE, &errors), Ok(FD_CONNECT|FD_WRITE));
        errors[FD_CONNECT_BIT as usize] = WSAECONNREFUSED;
        assert!(event_result(FD_CONNECT, &errors).is_err());
        assert_eq!(event_result(FD_READ, &errors), Ok(FD_READ));
        assert!(event_result(FD_CLOSE|FD_READ, &errors).is_err());
        assert!(event_result(0, &errors).is_err());
    }

    #[test]
    fn connected_poll_readiness_is_not_a_submission(){
        let both=POLLRDNORM|POLLWRNORM;
        assert_eq!(poll_result(0,0,both),Ok(0));
        assert_eq!(poll_result(1,POLLRDNORM,both),Ok(FD_READ));
        assert_eq!(poll_result(1,both,both),Ok(FD_READ|FD_WRITE));
        for flags in [0,POLLHUP,POLLERR,POLLNVAL,POLLRDNORM|POLLHUP]{
            assert!(poll_result(1,flags,both).is_err());
        }
        assert!(poll_result(-1,0,both).is_err());
        assert!(poll_result(1,POLLWRNORM,POLLRDNORM).is_err());
    }

    #[test]
    fn signed_time_eof_is_distinct_from_other_transport() {
        assert_eq!(time_read_result(0,1,0),Ok(TimeRead::Eof));
        assert_eq!(time_read_result(1,1,0),Ok(TimeRead::Bytes(1)));
        assert_eq!(time_read_result(-1,1,WSAEWOULDBLOCK),Ok(TimeRead::WouldBlock));
        assert!(time_read_result(-1,1,WSAECONNRESET).is_err());
        assert!(time_read_result(2,1,0).is_err());
        assert!(io_result(0,1,0).is_err());
    }

    #[test]
    fn signed_time_close_event_requires_clean_status() {
        let mut errors=[0;10];
        assert_eq!(time_event_result(FD_CLOSE|FD_READ,&errors),Ok(FD_CLOSE|FD_READ));
        assert!(event_result(FD_CLOSE|FD_READ,&errors).is_err());
        errors[FD_CLOSE_BIT as usize]=WSAECONNRESET;
        assert!(time_event_result(FD_CLOSE,&errors).is_err());
        assert!(time_event_result(0,&errors).is_err());
    }

    #[test]
    fn staged_limits_and_clear() {
        let mut s = Staged::new();
        assert!(s.load(&[]).is_err());
        assert!(s.load(&[0; WIRE_MAX+1]).is_err());
        s.load(b"secret").unwrap();
        assert!(s.advance(Submission::Accepted(0)).is_err());
        s.clear();
        assert!(s.bytes.iter().all(|b| *b == 0));
    }
}
