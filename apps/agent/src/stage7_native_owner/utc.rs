//! Source-only direct Authority time check. Independent administrative
//! evidence is a prerequisite; Date never bootstraps its own TLS.
use super::*;
use super::super::{trusted_time::VerifiedTime,trust_profile::VerifiedProfile};
use rustls::{pki_types::UnixTime,time_provider::TimeProvider};
use time::{Date, Month};
use x509_parser::parse_x509_certificate;

const SECOND: u64 = 10_000_000;
const E_MAX: u64 = SECOND / 10;
const R_MAX: u64 = SECOND / 2;
const WIDTH_MAX: u64 = 2 * SECOND;
const UNIX_OFFSET: u64 = 116_444_736_000_000_000;

fn filetime(unix: i64) -> Result<u64> {
    u64::try_from(i128::from(unix)*i128::from(SECOND)+i128::from(UNIX_OFFSET))
        .map_err(|_|Denied::Clock)
}

fn digits(b: &[u8]) -> Result<u32> {
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) { return Err(Denied::Clock); }
    b.iter().try_fold(0u32, |v,c| v.checked_mul(10)
        .and_then(|n|n.checked_add(u32::from(*c-b'0'))).ok_or(Denied::Clock))
}

fn date_ticks(value: &str) -> Result<u64> {
    let b=value.as_bytes();
    if b.len()!=29 || !b.is_ascii() || &b[3..5]!=b", " ||
        b[7]!=b' ' || b[11]!=b' ' || b[16]!=b' ' ||
        b[19]!=b':' || b[22]!=b':' || &b[25..]!=b" GMT" {
        return Err(Denied::Clock);
    }
    let weekdays=[b"Mon",b"Tue",b"Wed",b"Thu",b"Fri",b"Sat",b"Sun"];
    let months=[b"Jan",b"Feb",b"Mar",b"Apr",b"May",b"Jun",
        b"Jul",b"Aug",b"Sep",b"Oct",b"Nov",b"Dec"];
    let m=months.iter().position(|v|v.as_slice()==&b[8..11]).ok_or(Denied::Clock)?;
    let year=i32::try_from(digits(&b[12..16])?).map_err(|_|Denied::Clock)?;
    if year<1970 { return Err(Denied::Clock); }
    let date=Date::from_calendar_date(year,Month::try_from((m+1) as u8)
        .map_err(|_|Denied::Clock)?,digits(&b[5..7])? as u8).map_err(|_|Denied::Clock)?;
    if weekdays[date.weekday().number_days_from_monday() as usize].as_slice()!=&b[..3] {
        return Err(Denied::Clock);
    }
    let dt=date.with_hms(digits(&b[17..19])? as u8,digits(&b[20..22])? as u8,
        digits(&b[23..25])? as u8).map_err(|_|Denied::Clock)?;
    filetime(dt.assume_utc().unix_timestamp())
}

fn drift(ticks:u64)->Result<u64>{
    ticks.checked_add(DRIFT_DIVISOR-1).map(|v|v/DRIFT_DIVISOR).ok_or(Denied::Clock)
}
fn bounded(i:UtcInterval)->Result<UtcInterval>{
    if i.lower==0 || i.upper.checked_sub(i.lower).is_none_or(|w|w>WIDTH_MAX){
        return Err(Denied::Clock);
    }
    Ok(i)
}
#[cfg(test)]
fn combine(a:UtcInterval,b:UtcInterval,wall:u64)->Result<UtcInterval>{
    // Do not narrow away uncertainty merely to accept a certificate.
    if a.lower>b.upper || b.lower>a.upper{return Err(Denied::Clock);}
    let i=bounded(UtcInterval{lower:a.lower.min(b.lower),upper:a.upper.max(b.upper)})?;
    if wall<b.lower.saturating_sub(UTC_STEP) ||
        wall>b.upper.checked_add(UTC_STEP).ok_or(Denied::Clock)?{
        return Err(Denied::Clock);
    }
    Ok(i)
}
fn date_interval(date:u64,error:u64,rtt:u64)->Result<UtcInterval>{
    if error>E_MAX || rtt>R_MAX{return Err(Denied::Clock);}
    bounded(UtcInterval{
        lower:date.checked_sub(error).ok_or(Denied::Clock)?,
        upper:date.checked_add(SECOND).and_then(|v|v.checked_add(error))
            .and_then(|v|v.checked_add(rtt)).ok_or(Denied::Clock)?,
    })
}
struct DateAnchor{receipt:SystemSample,utc:UtcInterval}
impl DateAnchor{
    fn at(&self,now:SystemSample)->Result<UtcInterval>{
        now.before.elapsed(self.receipt.after)?;
        now.after.elapsed(self.receipt.before)?;
        let lo_a=ticks_floor(now.before.instant.checked_duration_since(self.receipt.after.instant)
            .ok_or(Denied::Clock)?)?;
        let lo_b=now.before.biased.checked_sub(self.receipt.after.biased).ok_or(Denied::Clock)?;
        let hi_a=ticks_ceil(now.after.instant.checked_duration_since(self.receipt.before.instant)
            .ok_or(Denied::Clock)?)?;
        let hi_b=now.after.biased.checked_sub(self.receipt.before.biased).ok_or(Denied::Clock)?;
        let hi=hi_a.max(hi_b);let d=drift(hi)?;
        bounded(UtcInterval{
            lower:self.utc.lower.checked_add(lo_a.min(lo_b).saturating_sub(d)).ok_or(Denied::Clock)?,
            upper:self.utc.upper.checked_add(hi).and_then(|v|v.checked_add(d)).ok_or(Denied::Clock)?,
        })
    }
}
// Historical R3 uncertainty arithmetic, retained only for tests.
#[cfg(test)]
struct AuthorityEvidence{pub(super) observed:Clock,pub(super) error:u64}
#[cfg(test)]
impl AuthorityEvidence{
    fn error_at(&self,now:Clock)->Result<u64>{
        let elapsed=ticks_ceil(now.elapsed(self.observed)?)?;
        self.error.checked_add(drift(elapsed)?).filter(|e|*e<=E_MAX).ok_or(Denied::Clock)
    }
}
// The only runtime reference is the signed bootstrap. No R3 constructor
// or local wall-clock fallback survives in the candidate.
struct State{verified:VerifiedTime,previous:Clock,date:Option<DateAnchor>,failed:bool}
pub(crate) struct Stage7Time{
    registry:Arc<Registry>,state:Mutex<State>,
}
fn signed_interval(verified:&VerifiedTime,sample:SystemSample)->Result<UtcInterval>{
    let lower=verified.at(sample.before)?.lower/100;
    let upper=verified.at(sample.after)?.upper.checked_add(99).ok_or(Denied::Clock)?/100;
    bounded(UtcInterval{lower:UNIX_OFFSET.checked_add(lower).ok_or(Denied::Clock)?,
        upper:UNIX_OFFSET.checked_add(upper).ok_or(Denied::Clock)?})
}
fn union(a:UtcInterval,b:UtcInterval)->Result<UtcInterval>{
    if a.lower>b.upper || b.lower>a.upper{return Err(Denied::Clock);}
    bounded(UtcInterval{lower:a.lower.min(b.lower),upper:a.upper.max(b.upper)})
}
impl State{
    fn independent(&mut self,run:Deadline,reservation:bool)->Result<(SystemSample,UtcInterval)>{
        if self.failed{return Err(Denied::Clock);}
        let sample=sample_monotonic()?;
        sample.before.elapsed(self.previous)?;
        if !run.live(sample.after){return Err(Denied::Clock);}
        if reservation{self.verified.admit_run(sample.after,run)?;}
        let utc=signed_interval(&self.verified,sample)?;
        self.previous=sample.after;
        Ok((sample,utc))
    }
}
// X.509 validity edges are integral seconds. Floor the lower edge
// for WebPKI; separately require the entire interval within each DER.
fn unix_time(utc:UtcInterval)->Result<UnixTime>{
    let utc=bounded(utc)?;
    let seconds=utc.lower.checked_sub(UNIX_OFFSET).ok_or(Denied::Clock)?/SECOND;
    Ok(UnixTime::since_unix_epoch(Duration::from_secs(seconds)))
}
struct TlsTime(Arc<Stage7Time>);
impl std::fmt::Debug for TlsTime{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("Stage7TlsTime")}
}
impl TimeProvider for TlsTime{
    fn current_time(&self)->Option<UnixTime>{
        self.0.observe().and_then(|v|v.unix_time()).ok()
    }
}
// Closed intersection of actual DER certificate validity bounds.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct CertWindow{lower:u64,upper:u64}
impl CertWindow{
    pub(crate) fn parse(der:&[u8])->Result<Self>{
        if der.is_empty() || der.len()>16_384{return Err(Denied::Clock);}
        let (rest,cert)=parse_x509_certificate(der).map_err(|_|Denied::Clock)?;
        if !rest.is_empty(){return Err(Denied::Clock);}
        let v=cert.validity();
        let lower=filetime(v.not_before.timestamp())?;
        let upper=filetime(v.not_after.timestamp())?;
        if lower>=upper{return Err(Denied::Clock);}
        Ok(Self{lower,upper})
    }
    pub(crate) fn intersect(self,other:Self)->Result<Self>{
        let lower=self.lower.max(other.lower);let upper=self.upper.min(other.upper);
        if lower>=upper{return Err(Denied::Clock);}
        Ok(Self{lower,upper})
    }
}

pub(crate) struct TimeObservation<'a>{
    owner:&'a Stage7Time,sample:SystemSample,utc:UtcInterval,
}
impl TimeObservation<'_>{
    pub(crate) fn clock(&self)->Clock{self.sample.after}
    pub(crate) fn unix_time(&self)->Result<UnixTime>{unix_time(self.utc)}
    // Additional entire-interval validity only, NOT signature/chain/pin verification.
    pub(crate) fn certificate(&self,der:&[u8])->Result<()>{
        self.window(CertWindow::parse(der)?)
    }
    pub(crate) fn window(&self,window:CertWindow)->Result<()>{
        if !self.utc.within(window.lower,window.upper){return Err(Denied::Clock);}
        Ok(())
    }
}
impl Stage7Time{
    pub(in crate::stage7_native_owner) fn matches_registry(&self,registry:&Arc<Registry>)->bool{
        Arc::ptr_eq(&self.registry,registry)
    }

    // TLS/protocol failure can retire the whole run, but is not
    // itself evidence that the independent clock failed. Actual
    // time verification failure is separately sticky in with_state.
    pub(crate) fn deny_run(&self){
        let _=self.registry.invalidate(true);
    }

    // One signed exchange is the only absolute time anchor.
    // Correct server synchronization remains an operational prerequisite.
    pub(super) fn from_signed(
        registry:Arc<Registry>,profile:&VerifiedProfile,verified:VerifiedTime,
    )->Result<Self>{
        if !registry.signed_time || !verified.matches_profile(profile){return Err(Denied::State);}
        let sample=sample_monotonic()?;
        verified.admit_run(sample.after,registry.run_until)?;
        signed_interval(&verified,sample)?;
        Ok(Self{registry,state:Mutex::new(State{
            verified,previous:sample.after,date:None,failed:false})})
    }
    pub(crate) fn tls_provider(self:&Arc<Self>)->Arc<dyn TimeProvider>{
        Arc::new(TlsTime(Arc::clone(self)))
    }
    // Lock order is time state -> registry. No network call, wait or
    // certificate parsing in this lock. Failure latches the run before
    // another observer can obtain a positive time sample.
    fn with_state<T>(&self,operation:impl FnOnce(&mut State)->Result<T>)->Result<T>{
        let mut state=match lock(&self.state){
            Ok(state)=>state,
            Err(e)=>{let _=self.registry.invalidate(true);return Err(e);}
        };
        if state.failed{return Err(Denied::Clock);}
        let result=operation(&mut state);
        if result.is_err(){
            state.failed=true;
            let _=self.registry.invalidate(true);
        }
        result
    }
    fn observed(&self,state:&mut State)->Result<(SystemSample,UtcInterval)>{
        let (sample,independent)=state.independent(self.registry.run_until,false)?;
        let utc=match &state.date{
            Some(date)=>union(independent,date.at(sample)?)?,
            None=>bounded(independent)?,
        };
        Ok((sample,utc))
    }
    pub(in crate::stage7_native_owner) fn reservation_clock(&self)->Result<Clock>{
        self.registry.monitor_generation()?;
        self.with_state(|state|{
            let (sample,independent)=state.independent(self.registry.run_until,true)?;
            let now=sample.after;
            if let Some(date)=&state.date{union(independent,date.at(sample)?)?;}
            else{bounded(independent)?;}
            Ok(now)
        })
    }

    pub(crate) fn observe(&self)->Result<TimeObservation<'_>>{
        // Registry cancellation is not independent clock failure.
        // Do not poison the verifier solely because a Stop/OS
        // invalidation won after an already successful publication CAS.
        self.registry.monitor_generation()?;
        self.with_state(|state|{
            let (sample,utc)=self.observed(state)?;
            Ok(TimeObservation{owner:self,sample,utc})
        })
    }
    // Historical post-CAS observation only. No live admission is
    // derived from this path; it intentionally ignores registry CANCEL.
    pub(in crate::stage7_native_owner) fn publication_clock(&self,window:CertWindow)->Result<Clock>{
        self.with_state(|state|{
            // A consumed Stage 7 Authority lease must have passed a
            // direct Date observation. Never use preflight alone here.
            if state.date.is_none(){return Err(Denied::Clock);}
            let (sample,utc)=self.observed(state)?;
            let at=TimeObservation{owner:self,sample,utc};
            at.window(window)?;
            Ok(at.clock())
        })
    }

    pub(crate) fn accept_date(&self,sent:&TimeObservation<'_>,receipt:&TimeObservation<'_>,
        value:&str)->Result<TimeObservation<'_>>{
        self.registry.monitor_generation()?;
        self.with_state(|state|{
            if !std::ptr::eq(self,sent.owner) || !std::ptr::eq(self,receipt.owner){
                return Err(Denied::Clock);
            }
            let elapsed=ticks_ceil(receipt.sample.after.elapsed(sent.sample.before)?)?;
            let rtt=elapsed.checked_add(drift(elapsed)?).ok_or(Denied::Clock)?;
            // Date is a consistency check using the unchanged operational
            // server error bound; it never renews the signed reference.
            let utc=date_interval(date_ticks(value)?,E_MAX,rtt)?;
            union(receipt.utc,utc)?;
            let anchor=DateAnchor{receipt:receipt.sample,utc};
            let (sample,independent)=self.observed(state)?;
            let combined=union(independent,anchor.at(sample)?)?;
            state.date=Some(anchor);
            Ok(TimeObservation{owner:self,sample,utc:combined})
        })
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn tls_seconds_use_verified_utc_and_reject_pre_epoch(){
        let start=UNIX_OFFSET+42*SECOND;
        assert_eq!(unix_time(UtcInterval{lower:start+1,upper:start+SECOND}).unwrap().as_secs(),42);
        assert!(unix_time(UtcInterval{lower:UNIX_OFFSET-1,upper:UNIX_OFFSET}).is_err());
        assert!(unix_time(UtcInterval{lower:start,upper:start+WIDTH_MAX+1}).is_err());
    }
    #[test]
    fn virtual_date_union_has_no_wall_time(){
        let a=UtcInterval{lower:UNIX_OFFSET,upper:UNIX_OFFSET+SECOND};
        let b=UtcInterval{lower:UNIX_OFFSET+SECOND/2,upper:UNIX_OFFSET+SECOND+1};
        assert_eq!(union(a,b).unwrap(),UtcInterval{lower:a.lower,upper:b.upper});
        assert!(union(a,UtcInterval{lower:a.upper+1,upper:a.upper+2}).is_err());
    }
    #[test]
    fn canonical_calendar_weekday_and_gmt(){
        assert_eq!(date_ticks("Thu, 01 Jan 1970 00:00:00 GMT"),Ok(UNIX_OFFSET));
        assert_eq!(date_ticks("Fri, 02 Jan 1970 00:00:00 GMT"),Ok(UNIX_OFFSET+86400*SECOND));
        for bad in ["Fri, 01 Jan 1970 00:00:00 GMT","Thu, 1 Jan 1970 00:00:00 GMT",
            "Thu, 01 Jan 1970 00:00:60 GMT","Thu, 01 Jan 1970 00:00:00 UTC",
            "Thu, 31 Feb 1970 00:00:00 GMT","Thu, 01 jan 1970 00:00:00 GMT",
            "Thu, 01 Jan 1970 00:00:00 GMT "]{
            assert!(date_ticks(bad).is_err(),"{bad}");
        }
    }
    #[test]
    fn exact_error_rtt_and_quantization_bounds(){
        let d=UNIX_OFFSET+SECOND;
        let i=date_interval(d,E_MAX,R_MAX).unwrap();
        assert_eq!(i.lower,d-E_MAX);assert_eq!(i.upper,d+SECOND+E_MAX+R_MAX);
        assert_eq!(i.upper-i.lower,17*SECOND/10);
        assert!(date_interval(d,E_MAX+1,R_MAX).is_err());
        assert!(date_interval(d,E_MAX,R_MAX+1).is_err());
    }
    #[test]
    fn inconsistent_or_wide_envelope_denied(){
        let d=UNIX_OFFSET;
        let a=UtcInterval{lower:d,upper:d+SECOND};
        let b=UtcInterval{lower:d+SECOND/2,upper:d+SECOND+SECOND/2};
        let i=combine(a,b,d+SECOND*3/4).unwrap();
        assert_eq!(i.lower,d);assert_eq!(i.upper,b.upper);
        assert!(combine(a,UtcInterval{lower:d+SECOND+1,upper:d+2*SECOND},d+SECOND).is_err());
        assert!(combine(a,UtcInterval{lower:d,upper:d+2*SECOND+1},d+SECOND).is_err());
        assert!(combine(a,b,d-SECOND).is_err());
    }
    #[test]
    fn certificate_interval_is_intersection_not_union(){
        let a=CertWindow{lower:100,upper:200};
        let b=CertWindow{lower:150,upper:250};
        assert_eq!(a.intersect(b),Ok(CertWindow{lower:150,upper:200}));
        assert!(a.intersect(CertWindow{lower:200,upper:300}).is_err());
        assert!(a.intersect(CertWindow{lower:201,upper:300}).is_err());
        assert!(CertWindow::parse(&[]).is_err());
        assert!(CertWindow::parse(&[0x30,0]).is_err());
        assert!(CertWindow::parse(&[0;16_385]).is_err());
        let window=a.intersect(b).unwrap();
        assert!(UtcInterval{lower:150,upper:200}.within(window.lower,window.upper));
        assert!(!UtcInterval{lower:149,upper:200}.within(window.lower,window.upper));
        assert!(!UtcInterval{lower:150,upper:201}.within(window.lower,window.upper));
    }

    #[test]
    fn aged_server_error_budget_cannot_be_reset_by_date(){
        let at=Instant::now();
        let clock=|ms|Clock{instant:at+Duration::from_millis(ms),biased:1_000_000+ms*10_000};
        let evidence=AuthorityEvidence{observed:clock(0),error:E_MAX-1000};
        assert_eq!(evidence.error_at(clock(0)),Ok(E_MAX-1000));
        assert!(evidence.error_at(clock(2000)).is_err());
    }

    #[test]
    fn date_advances_without_new_anchor(){
        let at=Instant::now();
        let clock=|ms|Clock{instant:at+Duration::from_millis(ms),biased:1_000_000+ms*10_000};
        let sample=|ms|SystemSample{before:clock(ms),after:clock(ms),utc:UNIX_OFFSET+ms*10_000};
        let a=DateAnchor{receipt:sample(0),utc:UtcInterval{lower:UNIX_OFFSET,upper:UNIX_OFFSET+SECOND}};
        let next=a.at(sample(1000)).unwrap();
        assert!(next.lower<UNIX_OFFSET+SECOND && next.upper>UNIX_OFFSET+2*SECOND);
    }
}
