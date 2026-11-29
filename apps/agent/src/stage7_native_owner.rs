//! Isolated Stage 7 native owner candidate. No socket, TLS, UI or Authority
//! caller. The Windows driver must supply actual clock/monitor observations;
//! these primitives do not themselves establish an authorization.
use std::sync::{
    atomic::{AtomicU8, Ordering::SeqCst},
    Arc, Mutex, MutexGuard, OnceLock,
};
use std::time::{Duration, Instant};

mod windows_state;
mod winsock;
mod websocket;
mod outer_tls;
mod authority_binding;
mod control_driver;
mod data_driver;
mod attach_exchange;
mod timed_tls;
mod inner_tls;
mod history;
mod coordinator;
mod local_ingress;
mod trusted_time;
mod trust_profile;
mod desktop_status;
mod native_consent;
pub(crate) use desktop_status::inspect;
pub(crate) use local_ingress::PromptView as Stage7PromptView;
pub(crate) use authority_binding::ExpectedContext as Stage7ExpectedContext;
pub(crate) use inner_tls::Credentials as Stage7Credentials;
pub(crate) use timed_tls::TimedServer;
pub(crate) use authority_binding::AttachPermit;
pub(crate) use windows_state::{Stage7Time,CertWindow,DesktopRun};

const CANCEL: u8 = 0x80;
const OPEN: u8 = 0;
const IN_CALL: u8 = 1;
const PENDING: u8 = 2;
const PUBLISHED: u8 = 3;
const TERMINAL: u8 = 4;
const PREFIX_MAX: usize = 1024;
const SAMPLE_MAX: Duration = Duration::from_millis(250);
const CLOCK_SKEW_MAX: Duration = Duration::from_millis(100);
const RUN_MAX: Duration = Duration::from_secs(120);
const RESERVE_MIN: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Denied {
    State,
    Clock,
    Cancelled,
    Io,
}

pub(crate) type Result<T> = std::result::Result<T, Denied>;

fn lock<T>(m: &Mutex<T>) -> Result<MutexGuard<'_, T>> {
    m.lock().map_err(|_| Denied::State)
}

// Both observations are sampled by a trusted local driver. biased is
// QueryInterruptTimePrecise in 100-ns units (not FILETIME or UTC).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Clock {
    pub(crate) instant: Instant,
    pub(crate) biased: u64,
}

impl Clock {
    pub(crate) fn elapsed(self, old: Self) -> Result<Duration> {
        if self.biased == 0 || old.biased == 0 { return Err(Denied::Clock); }
        let a = self.instant.checked_duration_since(old.instant).ok_or(Denied::Clock)?;
        let ticks = self.biased.checked_sub(old.biased).ok_or(Denied::Clock)?;
        let b = Duration::from_nanos(ticks.checked_mul(100).ok_or(Denied::Clock)?);
        if a.abs_diff(b) > CLOCK_SKEW_MAX {
            return Err(Denied::Clock);
        }
        Ok(a.max(b))
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Deadline {
    instant: Instant,
    biased: u64,
}

impl Deadline {
    pub(crate) fn anchored(sent: Clock, duration: Duration) -> Result<Self> {
        if sent.biased == 0 || duration.is_zero() || duration > RUN_MAX {
            return Err(Denied::Clock);
        }
        // Round DOWN, never extend the biased deadline by rounding.
        let ticks = u64::try_from(duration.as_nanos() / 100).map_err(|_| Denied::Clock)?;
        if ticks == 0 {
            return Err(Denied::Clock);
        }
        Ok(Self {
            instant: sent.instant.checked_add(duration).ok_or(Denied::Clock)?,
            biased: sent.biased.checked_add(ticks).ok_or(Denied::Clock)?,
        })
    }

    pub(crate) fn intersect(self, other: Self) -> Self {
        Self {
            instant: self.instant.min(other.instant),
            biased: self.biased.min(other.biased),
        }
    }

    pub(crate) fn live(self, now: Clock) -> bool {
        now.instant < self.instant && now.biased < self.biased
    }
}

pub(crate) struct Cell {
    word: AtomicU8,
    wake: OnceLock<winsock::Wake>,
    dependent: OnceLock<Arc<Cell>>,
}

impl Cell {
    pub(crate) fn new() -> Self {
        Self { word: AtomicU8::new(OPEN), wake: OnceLock::new(), dependent: OnceLock::new() }
    }

    // Cancellation ingress is independent of the withdrawal mutex.
    // The caller wakes the eventual socket driver AFTER this fetch_or.
    pub(crate) fn cancel(&self) {
        self.word.fetch_or(CANCEL, SeqCst);
        // Only the control cell has one dependent pair. No reverse
        // edge, recursive cancellation, or wait for the local mutex.
        if let Some(pair) = self.dependent.get() { pair.cancel_local(); }
        if let Some(wake) = self.wake.get() { wake.signal(); }
    }

    fn cancel_local(&self) {
        self.word.fetch_or(CANCEL, SeqCst);
        if let Some(wake) = self.wake.get() { wake.signal(); }
    }

    pub(crate) fn link_pair(&self, pair: Arc<Cell>) -> bool {
        if std::ptr::eq(self, pair.as_ref()) || pair.dependent.get().is_some() ||
            self.cancelled() || pair.cancelled() { return false; }
        if self.dependent.set(Arc::clone(&pair)).is_err() { return false; }
        // Either cancellation saw the installed edge, or this check
        // observes cancellation during installation. Never reopen it.
        if self.cancelled() { pair.cancel_local(); }
        !pair.cancelled()
    }

    fn owns_pair(&self, pair: &Arc<Cell>) -> bool {
        !self.cancelled() && self.dependent.get().is_some_and(|p| Arc::ptr_eq(p, pair))
    }

    fn terminal(&self) {
        self.cancel();
        self.word.store(CANCEL | TERMINAL, SeqCst);
    }

    pub(crate) fn begin(&self) -> Result<()> {
        self.word.compare_exchange(OPEN, IN_CALL, SeqCst, SeqCst)
            .map(|_| ()).map_err(|_| Denied::Cancelled)
    }

    pub(crate) fn finish(&self) -> Result<()> {
        self.word.compare_exchange(IN_CALL, OPEN, SeqCst, SeqCst)
            .map(|_| ()).map_err(|_| Denied::Cancelled)
    }

    fn pending(&self)->Result<()>{
        self.word.compare_exchange(OPEN,PENDING,SeqCst,SeqCst)
            .map(|_|()).map_err(|_|Denied::Cancelled)
    }
    fn publish(&self)->Result<()>{
        self.word.compare_exchange(PENDING,PUBLISHED,SeqCst,SeqCst)
            .map(|_|()).map_err(|_|Denied::Cancelled)
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.word.load(SeqCst) & CANCEL != 0
    }
}

// Copyable identity is not authority; only the actual registry cell
// can authorize a new admission. A stale cancel handle cannot affect
// a replacement generation.
#[derive(Clone)]
struct CancelHandle {
    generation: u64,
    cell: Arc<Cell>,
}

impl CancelHandle {
    fn cancel(&self) {
        self.cell.cancel();
    }
}

// Validated WTS observation. The driver captures generation and start
// clocks BEFORE querying WTS, and calls publish only on success.
// A query that raced observed invalidation must not revive the sample.
#[derive(Clone, Copy)]
struct SessionSample {
    monitor_generation: u64,
    started: Clock,
    session: u32,
    logon: i64,
}

struct RegistryState {
    monitor_generation: u64,
    next_owner: u64,
    sample: Option<SessionSample>,
    active: Option<CancelHandle>,
    control: Option<CancelHandle>,
    control_started: bool,
    preflight: Option<Arc<Cell>>,
    disabled: bool,
    monitor_started: bool,
}

impl RegistryState {
    fn cancel_all(&self) {
        if let Some(cell)=&self.preflight{cell.cancel();}
        if let Some(control) = &self.control { control.cancel(); }
        if let Some(active) = &self.active { active.cancel(); }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lane { Control, Pair }

struct Registry {
    state: Mutex<RegistryState>,
    run_until: Deadline,
    signed_time: bool,
}

impl Registry {
    fn new(run_until: Deadline) -> Self {
        Self {
            state: Mutex::new(RegistryState {
                monitor_generation: 1,
                next_owner: 0,
                sample: None,
                active: None,
                control: None,
                control_started: false,
                preflight:None,
                disabled: false,
                monitor_started: false,
            }),
            run_until,
            signed_time:false,
        }
    }
    fn signed(run_until:Deadline,cell:Arc<Cell>)->Result<Self>{
        if cell.cancelled(){return Err(Denied::Cancelled);}
        let mut registry=Self::new(run_until);
        registry.signed_time=true;
        registry.state.get_mut().map_err(|_|Denied::State)?.preflight=Some(cell);
        Ok(registry)
    }
    fn preflight_current(&self,cell:&Cell,generation:u64,session:u32,now:Clock)->Result<()>{
        let s=lock(&self.state)?;
        if !self.signed_time || cell.cancelled() || !self.run_until.live(now) ||
            !s.preflight.as_ref().is_some_and(|c|std::ptr::eq(c.as_ref(),cell)){
            return Err(Denied::Cancelled);
        }
        Self::current(&s,generation,session,now)
    }

    fn monitor_generation(&self) -> Result<u64> {
        let s = lock(&self.state)?;
        if s.disabled || (self.signed_time &&
            s.preflight.as_ref().is_none_or(|cell|cell.cancelled())) {
            return Err(Denied::Cancelled);
        }
        Ok(s.monitor_generation)
    }

    fn invalidate(&self, disable: bool) -> Result<()> {
        // Even a poisoned registry must deliver sticky cancellation.
        // Recover solely for denial, never for admission or refund.
        let (mut s,poisoned)=match self.state.lock(){
            Ok(s)=>(s,false),
            Err(p)=>(p.into_inner(),true),
        };
        s.sample = None;
        s.cancel_all();
        match s.monitor_generation.checked_add(1) {
            Some(next) => s.monitor_generation = next,
            None => s.disabled = true,
        }
        s.disabled |= disable || poisoned || self.signed_time;
        if poisoned {Err(Denied::State)}else{Ok(())}
    }

    // Only the process-owned monitor may publish. No Windows query
    // takes place while holding this registry lock.
    fn publish_sample(&self, sample: SessionSample, now: Clock) -> Result<()> {
        let mut s = lock(&self.state)?;
        if s.disabled || sample.monitor_generation != s.monitor_generation {
            // A late result from an invalidated generation cannot
            // cancel or refresh a replacement generation.
            return Err(Denied::State);
        }
        if sample.session == 0 || sample.session == u32::MAX || sample.logon <= 0 ||
            !self.run_until.live(now) ||
            !now.elapsed(sample.started).is_ok_and(|age| age <= SAMPLE_MAX) {
            s.cancel_all();
            s.sample = None;
            match s.monitor_generation.checked_add(1) {
                Some(next) => s.monitor_generation = next,
                None => s.disabled = true,
            }
            if self.signed_time || !self.run_until.live(now) { s.disabled = true; }
            return Err(Denied::Clock);
        }
        if let Some(old) = s.sample {
            if old.session != sample.session || old.logon != sample.logon ||
                sample.started.elapsed(old.started).is_err() {
                // An unexpected session switch or clock regression is
                // terminal for this finite run, not a silent refresh.
                s.cancel_all();
                s.sample = None;
                s.disabled = true;
                return Err(Denied::State);
            }
        }
        s.sample = Some(sample);
        Ok(())
    }

    fn current(s: &RegistryState, generation: u64, session: u32, now: Clock) -> Result<()> {
        let sample = s.sample.ok_or(Denied::State)?;
        if s.disabled || s.preflight.as_ref().is_some_and(|cell|cell.cancelled()) ||
            s.monitor_generation != generation ||
            sample.monitor_generation != generation || sample.session != session ||
            now.elapsed(sample.started)? > SAMPLE_MAX {
            return Err(Denied::State);
        }
        Ok(())
    }

    // One nonreusable reservation. No private keys, sockets or real
    // Authority observation are accepted by this isolated primitive.
    // Future caller must derive deadline from the consumed verified
    // original lease, routing and intent; never from received data.
    #[cfg(test)]
    fn reserve(self: &Arc<Self>, monitor: u64, session: u32, now: Clock, deadline: Deadline) -> Result<Owner> {
        self.reserve_with_cell(monitor,session,now,deadline,Arc::new(Cell::new()))
    }

    // Transfer the original Authority cancellation cell. A cancellation
    // delivered before transfer must remain terminal.
    #[cfg(test)]
    fn reserve_with_cell(self: &Arc<Self>, monitor:u64, session:u32, now:Clock, deadline:Deadline, cell:Arc<Cell>) -> Result<Owner> {
        self.reserve_lane(monitor, session, now, deadline, cell, Lane::Pair, false)
    }

    fn reserve_control(self: &Arc<Self>, monitor:u64, session:u32, now:Clock) -> Result<Owner> {
        self.reserve_lane(monitor, session, now, self.run_until, Arc::new(Cell::new()), Lane::Control, false)
    }

    fn reserve_bound_pair(self: &Arc<Self>, monitor:u64, session:u32, now:Clock,
        deadline:Deadline, cell:Arc<Cell>) -> Result<Owner> {
        self.reserve_lane(monitor, session, now, deadline, cell, Lane::Pair, true)
    }

    fn reserve_lane(self: &Arc<Self>, monitor:u64, session:u32, now:Clock, deadline:Deadline,
        cell:Arc<Cell>, lane:Lane, require_control:bool) -> Result<Owner> {
        let mut s = lock(&self.state)?;
        Self::current(&s, monitor, session, now)?;
        let deadline = deadline.intersect(self.run_until);
        let minimum = Deadline::anchored(now, RESERVE_MIN)?;
        let busy = match lane {
            Lane::Control => s.control_started || s.control.is_some() || s.active.is_some(),
            Lane::Pair => s.active.is_some() ||
                (require_control && !s.control.as_ref().is_some_and(|c| c.cell.owns_pair(&cell))),
        };
        if busy || cell.word.load(SeqCst)!=OPEN || !deadline.live(now) ||
            deadline.instant < minimum.instant || deadline.biased < minimum.biased {
            return Err(Denied::State);
        }
        let Some(generation) = s.next_owner.checked_add(1) else {
            s.disabled = true;
            s.cancel_all();
            return Err(Denied::State);
        };
        s.next_owner = generation;
        let handle = CancelHandle { generation, cell };
        match lane {
            Lane::Control => { s.control_started = true; s.control = Some(handle.clone()); }
            Lane::Pair => s.active = Some(handle.clone()),
        }
        Ok(Owner {
            registry: Arc::clone(self), handle, monitor, session, deadline, lane,
            anchor: now, last: now, terminal: false,
        })
    }
}

// The sole synchronous owner is not Clone. &mut self prevents a second
// admission/retirement while the first is active. The separate registry
// lock is released before the syscall; no IO under that lock.
struct Owner {
    registry: Arc<Registry>,
    handle: CancelHandle,
    monitor: u64,
    session: u32,
    deadline: Deadline,
    lane: Lane,
    anchor: Clock,
    last: Clock,
    terminal: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Submission {
    Accepted(usize),
    WouldBlock,
}

impl Owner {
    #[cfg(test)]
    fn cancel_handle(&self) -> CancelHandle {
        self.handle.clone()
    }

    fn retire(&mut self) {
        self.terminal = true;
        self.handle.cell.terminal();
    }

    fn check(&mut self, now: Clock) -> Result<()> {
        if !matches!(self.handle.cell.word.load(SeqCst),OPEN|IN_CALL){
            return Err(Denied::Cancelled);
        }
        self.check_current(now)
    }

    // Publication may revalidate Pending, but never use that state
    // for another socket admission. Cancellation is ordered by CAS.
    fn check_current(&mut self, now: Clock) -> Result<()> {
        if self.terminal || self.handle.cell.cancelled() {
            return Err(Denied::Cancelled);
        }
        now.elapsed(self.anchor)?;
        now.elapsed(self.last)?;
        if !self.deadline.live(now) {
            return Err(Denied::Clock);
        }
        {
            let s = lock(&self.registry.state)?;
            Registry::current(&s, self.monitor, self.session, now)?;
            let active = match self.lane { Lane::Control => &s.control, Lane::Pair => &s.active }
                .as_ref().ok_or(Denied::State)?;
            if active.generation != self.handle.generation ||
                !Arc::ptr_eq(&active.cell, &self.handle.cell) {
                return Err(Denied::State);
            }
        }
        self.last = now;
        Ok(())
    }

    // Private driver boundary, not a public generic network API.
    // clock must sample actual dual time and validate the independent
    // UTC/intent/routing prerequisites at BOTH observations in the
    // future concrete driver. submit is one nonblocking call only.
    // No result from a late/uncertain call may be reused. In particular,
    // the driver must retire its socket/staged buffer on any Err.
    #[cfg(test)]
    fn submit_prefix(
        &mut self,
        prefix: &[u8],
        clock: impl FnMut() -> Result<Clock>,
        submit: impl FnOnce(&[u8]) -> Result<Submission>,
    ) -> Result<Submission> {
        self.submit_guarded_prefix(prefix, None, clock, submit)
    }

    fn submit_guarded_prefix(
        &mut self,
        prefix: &[u8],
        guard: Option<&Arc<Cell>>,
        mut clock: impl FnMut() -> Result<Clock>,
        submit: impl FnOnce(&[u8]) -> Result<Submission>,
    ) -> Result<Submission> {
        if prefix.is_empty() || prefix.len() > PREFIX_MAX {
            if let Some(cell) = guard { cell.cancel(); }
            self.retire();
            return Err(Denied::State);
        }
        self.admit_guarded(guard, &mut clock, || {
            let outcome = submit(prefix)?;
            if let Submission::Accepted(n) = outcome {
                if n == 0 || n > prefix.len() { return Err(Denied::Io); }
            }
            Ok(outcome)
        })
    }

    // Sole private bounded operation boundary. Nonblocking connect,
    // receive and late adoption use the same cancellation arbitration.
    // No closure may retain a socket or spawn another I/O owner.
    fn admit<T>(&mut self, clock: impl FnMut() -> Result<Clock>,
        operation: impl FnOnce() -> Result<T>) -> Result<T> {
        self.admit_guarded(None, clock, operation)
    }

    fn admit_guarded<T>(&mut self, guard: Option<&Arc<Cell>>,
        mut clock: impl FnMut() -> Result<Clock>,
        operation: impl FnOnce() -> Result<T>) -> Result<T> {
        let result = (|| {
            self.check(clock()?)?;
            if let Some(cell) = guard {
                if self.lane != Lane::Control || !self.handle.cell.owns_pair(cell) {
                    return Err(Denied::State);
                }
            }
            self.handle.cell.begin()?;
            if let Some(cell) = guard { cell.begin()?; }
            let outcome = operation()?;
            // Keep both cells in-call until the actual post-observation.
            self.check(clock()?)?;
            if let Some(cell) = guard { cell.finish()?; }
            self.handle.cell.finish()?;
            Ok(outcome)
        })();
        if result.is_err() {
            if let Some(cell) = guard { cell.cancel(); }
            self.retire();
        }
        result
    }
}

impl Owner {
    // This slice has no socket or worker. Only an explicit consuming
    // retirement can release its reservation. The future concrete
    // driver must own this call and require confirmed raw close and
    // actual worker exit first; never call it merely on cancellation.
    fn release_after_retirement(mut self) -> Result<()> {
        self.retire();
        let mut s = lock(&self.registry.state)?;
        let slot = match self.lane { Lane::Control => &mut s.control, Lane::Pair => &mut s.active };
        if !slot.as_ref().is_some_and(|a|
            a.generation == self.handle.generation && Arc::ptr_eq(&a.cell, &self.handle.cell)) {
            return Err(Denied::State);
        }
        *slot = None;
        Ok(())
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        // Unexpected unwind/drop retains the reservation fail closed.
        self.retire();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start() -> (Arc<Registry>, Clock, Owner) {
        let now = Clock { instant: Instant::now(), biased: 1_000_000 };
        let registry = Arc::new(Registry::new(Deadline::anchored(now, RUN_MAX).unwrap()));
        let monitor = registry.monitor_generation().unwrap();
        registry.publish_sample(SessionSample { monitor_generation: monitor, started: now, session: 1, logon: 1 }, now).unwrap();
        let owner = registry.reserve(monitor, 1, now, Deadline::anchored(now, Duration::from_secs(4)).unwrap()).unwrap();
        (registry, now, owner)
    }

    fn advance(t: Clock, ms: u64) -> Clock {
        Clock { instant: t.instant + Duration::from_millis(ms), biased: t.biased + ms * 10_000 }
    }

    #[test]
    fn poisoned_registry_still_delivers_sticky_invalidation(){
        let (registry,_,owner)=start();
        let cell=Arc::clone(&owner.handle.cell);
        let _=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
            let _guard=registry.state.lock().unwrap();
            panic!("synthetic registry poison");
        }));
        assert!(!cell.cancelled());
        assert_eq!(registry.invalidate(true),Err(Denied::State));
        assert!(cell.cancelled());
        assert!(registry.monitor_generation().is_err());
    }

    #[test]
    fn control_and_pair_slots_share_invalidation_not_pair_stop() {
        let now = Clock { instant: Instant::now(), biased: 1_000_000 };
        let deadline = Deadline::anchored(now, Duration::from_secs(4)).unwrap();
        let r = Arc::new(Registry::new(deadline));
        let m = r.monitor_generation().unwrap();
        r.publish_sample(SessionSample { monitor_generation:m, started:now, session:1, logon:1 },now).unwrap();
        let mut control = r.reserve_control(m,1,now).unwrap();
        let pair = Arc::new(Cell::new());
        assert!(r.reserve_bound_pair(m,1,now,deadline,Arc::clone(&pair)).is_err());
        assert!(control.handle.cell.link_pair(Arc::clone(&pair)));
        let mut owner = r.reserve_bound_pair(m,1,now,deadline,Arc::clone(&pair)).unwrap();
        owner.retire();
        assert!(!control.handle.cell.cancelled());
        assert!(control.check(now).is_ok());
        owner.release_after_retirement().unwrap();
        assert!(r.reserve_control(m,1,now).is_err());
        assert!(r.reserve_bound_pair(m,1,now,deadline,Arc::new(Cell::new())).is_err());
        r.invalidate(true).unwrap();
        assert!(control.handle.cell.cancelled());
        assert!(control.check(now).is_err());
    }

    #[test]
    fn guarded_attach_keeps_pair_in_call_through_post_check() {
        let now = Clock { instant: Instant::now(), biased: 1_000_000 };
        let deadline = Deadline::anchored(now, Duration::from_secs(4)).unwrap();
        let r = Arc::new(Registry::new(deadline));
        let m = r.monitor_generation().unwrap();
        r.publish_sample(SessionSample { monitor_generation:m, started:now, session:1, logon:1 },now).unwrap();
        let mut control = r.reserve_control(m,1,now).unwrap();
        let pair = Arc::new(Cell::new());
        assert!(control.handle.cell.link_pair(Arc::clone(&pair)));
        let mut samples=0;
        assert_eq!(control.submit_guarded_prefix(b"a",Some(&pair),||{
            samples+=1;
            if samples==2 { assert_eq!(pair.word.load(SeqCst),IN_CALL); }
            Ok(now)
        }, |_| Ok(Submission::Accepted(1))),Ok(Submission::Accepted(1)));
        assert_eq!(pair.word.load(SeqCst),OPEN);
        assert_eq!(control.submit_guarded_prefix(b"a",Some(&pair),||Ok(now),|_|{
            pair.cancel();
            Ok(Submission::Accepted(1))
        }),Err(Denied::Cancelled));
        assert!(control.submit_guarded_prefix(b"a",Some(&pair),||Ok(now),|_|panic!("cancelled pair sent")).is_err());
    }

    #[test]
    fn control_cancellation_reaches_pair_before_reservation() {
        let control = Cell::new();
        let pair = Arc::new(Cell::new());
        assert!(control.link_pair(Arc::clone(&pair)));
        control.cancel();
        assert!(pair.cancelled());
        assert!(pair.begin().is_err());
        let cancelled = Cell::new();
        cancelled.cancel();
        assert!(!cancelled.link_pair(Arc::new(Cell::new())));
    }

    #[test]
    fn cancellation_before_admission_and_after_cas() {
        let (_, now, mut owner) = start();
        let cancel = owner.cancel_handle();
        cancel.cancel();
        assert_eq!(owner.submit_prefix(b"x", || Ok(now), |_| panic!("cancelled call")), Err(Denied::Cancelled));
        let (_, now, mut owner) = start();
        let cancel = owner.cancel_handle();
        assert_eq!(owner.submit_prefix(b"x", || Ok(now), |_| {
            cancel.cancel();
            Ok(Submission::Accepted(1))
        }), Err(Denied::Cancelled));
        assert!(owner.submit_prefix(b"x", || Ok(now), |_| panic!("reused owner")).is_err());
    }

    #[test]
    fn partial_and_would_block_are_distinct() {
        let (_, now, mut owner) = start();
        assert_eq!(owner.submit_prefix(b"abc", || Ok(now), |_| Ok(Submission::Accepted(2))), Ok(Submission::Accepted(2)));
        assert_eq!(owner.submit_prefix(b"c", || Ok(now), |_| Ok(Submission::WouldBlock)), Ok(Submission::WouldBlock));
        assert_eq!(owner.submit_prefix(b"c", || Ok(now), |_| Ok(Submission::Accepted(1))), Ok(Submission::Accepted(1)));
    }

    #[test]
    fn oversize_and_impossible_count_retire() {
        let (_, now, mut owner) = start();
        assert!(owner.submit_prefix(&[0; PREFIX_MAX + 1], || Ok(now), |_| panic!("oversize")).is_err());
        let (_, now, mut owner) = start();
        assert_eq!(owner.submit_prefix(b"x", || Ok(now), |_| Ok(Submission::Accepted(2))), Err(Denied::Io));
    }

    #[test]
    fn deadline_equality_and_clock_disagreement() {
        let (_, now, mut owner) = start();
        owner.deadline = Deadline::anchored(now, Duration::from_millis(50)).unwrap();
        let mut samples = [now, advance(now, 50)].into_iter();
        assert_eq!(owner.submit_prefix(b"x", || Ok(samples.next().unwrap()), |_| Ok(Submission::Accepted(1))), Err(Denied::Clock));
        let (_, now, mut owner) = start();
        let bad = Clock { biased: now.biased + 2_000_000, ..now };
        assert_eq!(owner.submit_prefix(b"x", || Ok(bad), |_| panic!("clock mismatch")), Err(Denied::Clock));
    }

    #[test]
    fn signed_preflight_is_exact_and_sticky(){
        let now=Clock{instant:Instant::now(),biased:1_000_000};
        let cell=Arc::new(Cell::new());
        let r=Registry::signed(Deadline::anchored(now,RUN_MAX).unwrap(),Arc::clone(&cell)).unwrap();
        let g=r.monitor_generation().unwrap();
        r.publish_sample(SessionSample{monitor_generation:g,started:now,session:1,logon:1},now).unwrap();
        assert!(r.preflight_current(&cell,g,1,now).is_ok());
        assert!(r.preflight_current(&Cell::new(),g,1,now).is_err());
        assert!(r.preflight_current(&cell,g,1,advance(now,251)).is_err());
        cell.cancel();
        assert!(r.monitor_generation().is_err());
        assert!(Registry::current(&lock(&r.state).unwrap(),g,1,now).is_err());
        r.invalidate(false).unwrap();
        assert!(cell.cancelled());
        assert!(r.monitor_generation().is_err());
    }

    #[test]
    fn monitor_generation_and_stale_cancel() {
        let (registry, now, mut owner) = start();
        let stale = owner.cancel_handle();
        let old = registry.monitor_generation().unwrap();
        registry.invalidate(false).unwrap();
        assert!(registry.publish_sample(SessionSample { monitor_generation: old, started: now, session: 1, logon: 1 }, now).is_err());
        assert!(owner.submit_prefix(b"x", || Ok(now), |_| panic!("invalidated")).is_err());
        let next = registry.monitor_generation().unwrap();
        registry.publish_sample(SessionSample { monitor_generation: next, started: now, session: 1, logon: 1 }, now).unwrap();
        let d = Deadline::anchored(now, Duration::from_secs(4)).unwrap();
        assert!(registry.reserve(next, 1, now, d).is_err());
        owner.release_after_retirement().unwrap();
        let mut replacement = registry.reserve(next, 1, now, d).unwrap();
        stale.cancel();
        assert_eq!(replacement.submit_prefix(b"x", || Ok(now), |_| Ok(Submission::Accepted(1))), Ok(Submission::Accepted(1)));
    }

    #[test]
    fn failed_current_monitor_sample_cancels_but_old_sample_does_not() {
        let (registry, now, mut owner) = start();
        let old = registry.monitor_generation().unwrap();
        assert!(registry.publish_sample(SessionSample {
            monitor_generation: old, started: now, session: 1, logon: 1
        }, advance(now, 251)).is_err());
        assert!(owner.submit_prefix(b"x", || Ok(now), |_| panic!("invalid sample")).is_err());
        owner.release_after_retirement().unwrap();
        let next = registry.monitor_generation().unwrap();
        let fresh = advance(now, 252);
        registry.publish_sample(SessionSample {
            monitor_generation: next, started: fresh, session: 1, logon: 1
        }, fresh).unwrap();
        let mut replacement = registry.reserve(next, 1, fresh,
            Deadline::anchored(fresh, Duration::from_secs(4)).unwrap()).unwrap();
        assert!(registry.publish_sample(SessionSample {
            monitor_generation: old, started: now, session: 1, logon: 1
        }, fresh).is_err());
        assert_eq!(replacement.submit_prefix(b"x", || Ok(fresh), |_| Ok(Submission::Accepted(1))), Ok(Submission::Accepted(1)));
    }

    #[test]
    fn unexpected_drop_retains_reservation_and_minimum_is_enforced() {
        let (registry, now, owner) = start();
        let monitor = registry.monitor_generation().unwrap();
        drop(owner);
        assert!(registry.reserve(monitor, 1, now, Deadline::anchored(now, Duration::from_secs(4)).unwrap()).is_err());
        let (registry, now, owner) = start();
        owner.release_after_retirement().unwrap();
        let monitor = registry.monitor_generation().unwrap();
        assert!(registry.reserve(monitor, 1, now, Deadline::anchored(now, Duration::from_millis(1999)).unwrap()).is_err());
        assert!(registry.reserve(monitor, 1, now, Deadline::anchored(now, RESERVE_MIN).unwrap()).is_ok());
    }

    #[test]
    fn changed_logon_identity_invalidates_even_same_session_id() {
        let (registry, now, mut owner) = start();
        let generation = registry.monitor_generation().unwrap();
        assert!(registry.publish_sample(SessionSample {
            monitor_generation: generation, started: now, session: 1, logon: 2
        }, now).is_err());
        assert!(owner.submit_prefix(b"x", || Ok(now), |_| panic!("old logon")).is_err());
        assert!(registry.monitor_generation().is_err());
    }

    #[test]
    fn stale_monitor_and_sticky_disable() {
        let (registry, now, mut owner) = start();
        assert!(owner.submit_prefix(b"x", || Ok(advance(now, 251)), |_| panic!("stale sample")).is_err());
        owner.release_after_retirement().unwrap();
        registry.invalidate(true).unwrap();
        assert!(registry.monitor_generation().is_err());
        assert!(registry.reserve(2, 1, now, Deadline::anchored(now, Duration::from_secs(1)).unwrap()).is_err());
    }
}
