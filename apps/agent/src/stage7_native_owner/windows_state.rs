//! Private Windows clock and WTS sampling candidate. No socket ownership,
//! no TLS bootstrap, no independent clock source acquisition here.
use super::*;
#[path = "utc.rs"]
mod utc;
#[path = "notifications.rs"]
mod notifications;
#[path = "bootstrap.rs"]
mod bootstrap;
pub(crate) use utc::{Stage7Time,CertWindow};
pub(crate) use bootstrap::{DesktopRun,prepare_device};
use notifications::NotificationWorker;
use std::{
    ffi::c_void,
    mem::size_of,
    ptr,
    thread::{self, JoinHandle},
};
use windows_sys::Win32::{
    System::{
        RemoteDesktop::{
            ProcessIdToSessionId, WTSFreeMemory, WTSGetActiveConsoleSessionId,
            WTSQuerySessionInformationW, WTSINFOEXW, WTSActive, WTSSessionInfoEx,
            WTS_CURRENT_SERVER_HANDLE, WTS_SESSIONSTATE_UNLOCK,
        },
        WindowsProgramming::QueryInterruptTimePrecise,
    },
};

const ACQUIRE_MAX: Duration = Duration::from_millis(5);
const MONITOR_PERIOD: Duration = Duration::from_millis(50);
#[cfg(test)]
const CALIBRATION_AGE: Duration = Duration::from_secs(60);
#[cfg(test)]
const UTC_BOUND: u64 = 10_000_000; // one second, FILETIME ticks
#[cfg(test)]
const UTC_STEP: u64 = 1_000_000; // 100 ms
const DRIFT_DIVISOR: u64 = 9_999; // conservative inverse of assumed <=100 ppm

fn biased() -> u64 {
    let mut ticks = 0;
    // Windows precise biased interrupt clock, includes suspended time.
    unsafe { QueryInterruptTimePrecise(&mut ticks) };
    ticks
}

#[derive(Clone, Copy)]
struct SystemSample {
    before: Clock,
    after: Clock,
    #[cfg(test)]
    utc: u64,
}

// Signed reference samples only monotonic clocks, never OS UTC.
fn sample_monotonic() -> Result<SystemSample> {
    let before=Clock{instant:Instant::now(),biased:biased()};
    let after=Clock{biased:biased(),instant:Instant::now()};
    if before.biased==0 || after.elapsed(before)?>ACQUIRE_MAX{return Err(Denied::Clock);}
    Ok(SystemSample{before,after,#[cfg(test)] utc:0})
}
// Native time bootstrap uses the early edge for send/deadline and
// late edge for receipt, charging the full observation bracket.
pub(super) fn monotonic_bracket() -> Result<(Clock,Clock)> {
    let sample=sample_monotonic()?;
    Ok((sample.before,sample.after))
}
fn ticks_floor(d: Duration) -> Result<u64> {
    u64::try_from(d.as_nanos() / 100).map_err(|_| Denied::Clock)
}
fn ticks_ceil(d: Duration) -> Result<u64> {
    u64::try_from(d.as_nanos().checked_add(99).ok_or(Denied::Clock)? / 100)
        .map_err(|_| Denied::Clock)
}

// Explicit independent reference interval at the calibration's before
// sample, including reference acquisition uncertainty. The future
// administrator-owned calibration loader must establish provenance,
// generation and drift assumption. No default or self-calibration.
#[cfg(test)]
struct Calibration {
    generation: u64,
    anchor: SystemSample,
    lower: u64,
    upper: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UtcInterval { lower: u64, upper: u64 }

impl UtcInterval {
    // Full uncertainty interval must fit inside certificate validity.
    fn within(self, not_before: u64, not_after: u64) -> bool {
        not_before <= self.lower && self.lower <= self.upper && self.upper <= not_after
    }
}

#[cfg(test)]
struct ClockVerifier {
    calibration: Calibration,
    previous: SystemSample,
    run_until: Deadline,
    failed: bool,
}

#[cfg(test)]
fn interval(c: &Calibration, now: SystemSample) -> Result<UtcInterval> {
    now.after.elapsed(now.before)?;
    c.anchor.after.elapsed(c.anchor.before)?;
    if c.generation == 0 || c.lower == 0 || c.upper < c.lower ||
        now.after.elapsed(now.before)? > ACQUIRE_MAX ||
        c.anchor.after.elapsed(c.anchor.before)? > ACQUIRE_MAX {
        return Err(Denied::Clock);
    }
    // Earliest/latest elapsed bounds include both acquisition windows,
    // both monotonic clocks and the declared drift budget. Use the
    // smaller lower and larger upper observation; never narrow on
    // disagreement merely to pass certificate validity.
    now.before.elapsed(c.anchor.after)?;
    now.after.elapsed(c.anchor.before)?;
    if c.anchor.utc.abs_diff(c.lower)>UTC_BOUND || c.anchor.utc.abs_diff(c.upper)>UTC_BOUND ||
        c.anchor.utc < c.lower.saturating_sub(UTC_STEP) ||
        c.anchor.utc > c.upper.checked_add(UTC_STEP).ok_or(Denied::Clock)? {
        return Err(Denied::Clock);
    }
    let lo_a = ticks_floor(now.before.instant.checked_duration_since(c.anchor.after.instant).ok_or(Denied::Clock)?)?;
    let lo_b = now.before.biased.checked_sub(c.anchor.after.biased).ok_or(Denied::Clock)?;
    let hi_a = ticks_ceil(now.after.instant.checked_duration_since(c.anchor.before.instant).ok_or(Denied::Clock)?)?;
    let hi_b = now.after.biased.checked_sub(c.anchor.before.biased).ok_or(Denied::Clock)?;
    let hi = hi_a.max(hi_b);
    let drift = hi.checked_add(DRIFT_DIVISOR - 1).ok_or(Denied::Clock)? / DRIFT_DIVISOR;
    let lo = lo_a.min(lo_b).saturating_sub(drift);
    let lower = c.lower.checked_add(lo).ok_or(Denied::Clock)?;
    let upper = c.upper.checked_add(hi).and_then(|v| v.checked_add(drift)).ok_or(Denied::Clock)?;
    if lower > upper || now.utc.abs_diff(lower) > UTC_BOUND || now.utc.abs_diff(upper) > UTC_BOUND ||
        now.utc < lower.saturating_sub(UTC_STEP) || now.utc > upper.checked_add(UTC_STEP).ok_or(Denied::Clock)? {
        return Err(Denied::Clock);
    }
    Ok(UtcInterval { lower, upper })
}

#[cfg(test)]
impl ClockVerifier {
    fn new(calibration: Calibration, now: SystemSample, run_until: Deadline) -> Result<Self> {
        if now.after.elapsed(calibration.anchor.before)? > CALIBRATION_AGE ||
            !run_until.live(now.after) {
            return Err(Denied::Clock);
        }
        let max_run = Deadline::anchored(now.after, RUN_MAX)?;
        if run_until.instant > max_run.instant || run_until.biased > max_run.biased {
            return Err(Denied::Clock);
        }
        let mut verifier = Self { previous: calibration.anchor, calibration, run_until, failed: false };
        verifier.verify(verifier.calibration.generation, now)?;
        Ok(verifier)
    }

    // Check calibration age again at each reservation, not just when
    // constructing the finite-run verifier. Never reset its anchor.
    fn verify_reservation(&mut self, generation: u64, now: SystemSample) -> Result<(Clock, UtcInterval)> {
        if !now.after.elapsed(self.calibration.anchor.before).is_ok_and(|age| age <= CALIBRATION_AGE) {
            self.failed = true;
            return Err(Denied::Clock);
        }
        self.verify(generation, now)
    }

    fn verify(&mut self, generation: u64, now: SystemSample) -> Result<(Clock, UtcInterval)> {
        let result = (|| {
            if self.failed || generation != self.calibration.generation || !self.run_until.live(now.after) {
                return Err(Denied::Clock);
            }
            let elapsed = now.after.elapsed(self.previous.after)?;
            now.before.elapsed(self.previous.before)?;
            let actual = now.utc.checked_sub(self.previous.utc).ok_or(Denied::Clock)?;
            let expected = ticks_ceil(elapsed)?;
            if actual.abs_diff(expected) > UTC_STEP {
                return Err(Denied::Clock);
            }
            let utc = interval(&self.calibration, now)?;
            self.previous = now;
            Ok((now.after, utc))
        })();
        if result.is_err() { self.failed = true; }
        result
    }
}

struct WtsBuffer(*mut u16);
impl Drop for WtsBuffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WTSFreeMemory(self.0.cast::<c_void>()) };
        }
    }
}

// This candidate targets modern Windows (precise interrupt time API).
// Do not interpret Windows 7's inverted lock flags as modern semantics.
fn valid_session(expected: u32, console: u32, session: u32, state: i32, flags: i32, logon: i64) -> bool {
    expected != 0 && expected != u32::MAX && console == expected &&
        session == expected && state == WTSActive &&
        flags == WTS_SESSIONSTATE_UNLOCK as i32 && logon > 0
}

fn query_own_session() -> Result<(u32, i64)> {
    let mut own = u32::MAX;
    if unsafe { ProcessIdToSessionId(std::process::id(), &mut own) } == 0 ||
        own == 0 || own == u32::MAX ||
        unsafe { WTSGetActiveConsoleSessionId() } != own {
        return Err(Denied::State);
    }
    let mut buffer = WtsBuffer(ptr::null_mut());
    let mut returned = 0u32;
    let ok = unsafe {
        WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, own, WTSSessionInfoEx,
            &mut buffer.0, &mut returned)
    };
    if ok == 0 || buffer.0.is_null() || (returned as usize) != size_of::<WTSINFOEXW>() {
        return Err(Denied::State);
    }
    // The OS returned a complete level-1 value. Use unaligned read
    // rather than manufacture a reference to externally allocated data.
    let info = unsafe { ptr::read_unaligned(buffer.0.cast::<WTSINFOEXW>()) };
    if info.Level != 1 { return Err(Denied::State); }
    let data = unsafe { info.Data.WTSInfoExLevel1 };
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    if !valid_session(own, console, data.SessionId, data.SessionState, data.SessionFlags, data.LogonTime) {
        return Err(Denied::State);
    }
    Ok((own, data.LogonTime))
}

// Same monitor generation on both sides of the query. Failed stale
// queries cannot invalidate a replacement. No blocking WTS call
// under either owner or registry lock.
fn failed_sample(registry: &Registry, generation: u64) -> Result<()> {
    let mut s = lock(&registry.state)?;
    if s.monitor_generation != generation { return Ok(()); }
    s.cancel_all();
    s.sample = None;
    // For a finite run any failed OS observation is terminal.
    s.disabled=true;
    match s.monitor_generation.checked_add(1) {
        Some(next) => s.monitor_generation = next,
        None => {},
    }
    Ok(())
}

fn sample_session(registry: &Registry) -> Result<()> {
    let generation = registry.monitor_generation()?;
    let outcome = (|| {
        let started = sample_monotonic()?.before;
        let (session, logon) = query_own_session()?;
        let now = sample_monotonic()?.after;
        registry.publish_sample(SessionSample {
            monitor_generation: generation, started, session, logon,
        }, now)
    })();
    if outcome.is_err() { failed_sample(registry, generation)?; }
    outcome
}

// Process-owned monitor, at most one worker, no socket or keys. Stop
// invalidates first and unparks; joining is separate and can block
// if Windows does not return from WTS. Do not join from session Stop.
// Even a panic in the WTS sampling worker cannot leave a live
// preflight/control/pair generation behind.
struct MonitorExit(Arc<Registry>);
impl Drop for MonitorExit{
    fn drop(&mut self){let _=self.0.invalidate(true);}
}

struct SessionMonitor {
    registry: Arc<Registry>,
    thread: Option<JoinHandle<()>>,
    notifications: Option<NotificationWorker>,
}

impl SessionMonitor {
    fn start(registry: Arc<Registry>) -> Result<Self> {
        {
            let mut s = lock(&registry.state)?;
            if s.monitor_started || s.disabled { return Err(Denied::State); }
            s.monitor_started = true;
        }
        // Register actual OS notifications before the first WTS sample
        // or possible native reservation. Never recover a failed run.
        let notifications=match NotificationWorker::start(Arc::clone(&registry)){
            Ok(worker)=>worker,
            Err(e)=>{let _=registry.invalidate(true);return Err(e);}
        };
        let r = Arc::clone(&registry);
        let worker = thread::Builder::new().name("stage7-wts-monitor".into()).spawn(move || {
            let _exit=MonitorExit(Arc::clone(&r));
            loop {
                if r.monitor_generation().is_err() { break; }
                if !sample_monotonic().is_ok_and(|n| r.run_until.live(n.after)) {
                    let _ = r.invalidate(true);
                    break;
                }
                let _ = sample_session(&r);
                thread::park_timeout(MONITOR_PERIOD);
            }
            let _ = r.invalidate(true);
        });
        match worker {
            Ok(thread) => Ok(Self { registry, thread: Some(thread), notifications:Some(notifications) }),
            Err(_) => { let _ = registry.invalidate(true); drop(notifications); Err(Denied::State) }
        }
    }

    fn request_stop(&self) {
        let _ = self.registry.invalidate(true);
        if let Some(t) = &self.thread { t.thread().unpark(); }
        if let Some(n)=&self.notifications{n.request_stop();}
    }

    // Join both workers even if one failed. Never refund the process
    // run or detach an OS worker on normal retirement.
    fn join_workers(&mut self)->Result<()>{
        let sample_result=self.thread.take().map_or(Ok(()),|t|
            t.join().map_err(|_|Denied::State));
        let notification_result=self.notifications.take().map_or(Ok(()),|n|n.join());
        sample_result.and(notification_result)
    }
    fn join(mut self) -> Result<()> {
        self.request_stop();
        self.join_workers()
    }
}
impl Drop for SessionMonitor {
    fn drop(&mut self) {
        self.request_stop();
        let _=self.join_workers();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(at: Instant, ms: u64, utc: u64) -> SystemSample {
        let clock = Clock { instant: at + Duration::from_millis(ms), biased: 1_000_000 + ms * 10_000 };
        SystemSample { before: clock, after: clock, utc }
    }
    fn calibration(at: Instant) -> Calibration {
        Calibration { generation: 7, anchor: sample(at, 0, 100_000_000),
            lower: 99_990_000, upper: 100_010_000 }
    }
    #[test]
    fn only_current_unlocked_console_is_eligible() {
        let unlock = WTS_SESSIONSTATE_UNLOCK as i32;
        assert!(valid_session(1,1,1,WTSActive,unlock,1));
        assert!(!valid_session(1,2,1,WTSActive,unlock,1));
        assert!(!valid_session(0,0,0,WTSActive,unlock,1));
        assert!(!valid_session(1,1,1,WTSActive,0,1));
        assert!(!valid_session(1,1,1,WTSActive,-1,1));
        assert!(!valid_session(1,1,1,1,unlock,1));
        assert!(!valid_session(1,1,1,WTSActive,unlock,0));
    }
    #[test]
    fn reference_interval_covers_drift_and_certificate_edges() {
        let at = Instant::now();
        let c = calibration(at);
        let now = sample(at,1000,110_000_000);
        let utc = interval(&c,now).unwrap();
        assert!(utc.lower < 109_990_000 && utc.upper > 110_010_000);
        assert!(utc.within(utc.lower,utc.upper));
        assert!(!utc.within(utc.lower+1,utc.upper));
        assert!(!utc.within(utc.lower,utc.upper-1));
    }
    #[test]
    fn clock_step_and_generation_mismatch_deny() {
        let at = Instant::now();
        let now = sample(at,1000,110_000_000);
        let deadline = Deadline::anchored(now.after,Duration::from_secs(10)).unwrap();
        let mut v = ClockVerifier::new(calibration(at),now,deadline).unwrap();
        assert!(v.verify(7,sample(at,1100,111_000_000)).is_ok());
        assert!(v.verify(8,sample(at,1200,112_000_000)).is_err());
        assert!(v.verify(7,sample(at,1200,112_000_000)).is_err());
        let mut v = ClockVerifier::new(calibration(at),now,deadline).unwrap();
        assert!(v.verify(7,sample(at,1200,115_000_000)).is_err());
        assert!(v.verify(7,sample(at,1200,112_000_000)).is_err());
    }
    #[test]
    fn stale_calibration_and_wide_uncertainty_deny() {
        let at=Instant::now();
        let now=sample(at,61_000,710_000_000);
        let deadline=Deadline::anchored(now.after,Duration::from_secs(5)).unwrap();
        assert!(ClockVerifier::new(calibration(at),now,deadline).is_err());
        let mut c=calibration(at);
        c.upper+=20_000_000;
        assert!(interval(&c,sample(at,1000,110_000_000)).is_err());
    }
    #[test]
    fn reservation_rechecks_calibration_age_and_initial_step() {
        let at = Instant::now();
        let now = sample(at,1000,110_000_000);
        let deadline = Deadline::anchored(now.after,RUN_MAX).unwrap();
        let mut v = ClockVerifier::new(calibration(at),now,deadline).unwrap();
        assert!(v.verify_reservation(7,sample(at,60_000,700_000_000)).is_ok());
        assert!(v.verify_reservation(7,sample(at,60_001,700_010_000)).is_err());
        assert!(v.verify(7,sample(at,60_002,700_020_000)).is_err());
        let mut c=calibration(at);
        c.anchor.utc+=2_000_000;
        assert!(ClockVerifier::new(c,now,deadline).is_err());
    }

    #[test]
    fn stale_query_failure_cannot_cancel_new_sample() {
        let at=Instant::now();
        let now=sample(at,0,100_000_000).after;
        let r=Registry::new(Deadline::anchored(now,RUN_MAX).unwrap());
        let old=r.monitor_generation().unwrap();
        r.invalidate(false).unwrap();
        let next=r.monitor_generation().unwrap();
        r.publish_sample(SessionSample{monitor_generation:next,started:now,session:1,logon:1},now).unwrap();
        failed_sample(&r,old).unwrap();
        assert_eq!(r.monitor_generation().unwrap(),next);
        assert!(lock(&r.state).unwrap().sample.is_some());
        failed_sample(&r,next).unwrap();
        assert!(lock(&r.state).unwrap().sample.is_none());
    }
}
