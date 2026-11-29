//! Private signed-time initialization. No executable/UI entry.
//! Existing identity approval comes from the embedded closed-pilot
//! profile. One verified signed observation anchors UTC.
use super::*;
use super::super::{control_driver::{ControlDriver,DriverEvent,configured_port},
    coordinator::{self,RunOutcome},local_ingress::LocalIngress,
    trust_profile::VerifiedProfile,native_consent::Presenter,winsock::{Startup,acquire_signed_time}};
use crate::identity::tls_desktop;
#[cfg(test)]
use ring::digest::{digest,SHA256};
#[cfg(test)]
use rustls::pki_types::CertificateDer;

const FIRST_SAMPLE:Duration=Duration::from_secs(1);
const WAIT:Duration=Duration::from_millis(20);

// Historical R3 root-snapshot test helper; production signed bootstrap
// derives roots exclusively from the immutable embedded profile.
#[cfg(test)]
fn approved_roots(roots:&[CertificateDer<'static>],pins:&[[u8;32]])->Result<()>{
    if roots.is_empty() || roots.len()>512 || roots.len()!=pins.len(){
        return Err(Denied::State);
    }
    let mut total=0usize;
    for (i,(root,pin)) in roots.iter().zip(pins).enumerate(){
        total=total.checked_add(root.len()).ok_or(Denied::State)?;
        if root.is_empty() || root.len()>16*1024 || total>2*1024*1024 ||
            *pin==[0;32] || pins[..i].contains(pin) ||
            digest(&SHA256,root.as_ref()).as_ref()!=pin.as_slice(){
            return Err(Denied::State);
        }
        CertWindow::parse(root.as_ref())?;
    }
    Ok(())
}

enum State{Cold,Claimed(Arc<Cell>,Option<Arc<Registry>>)}
struct Gate(Mutex<State>);
impl Gate{
    const fn new()->Self{Self(Mutex::new(State::Cold))}
    fn claim(&self)->Result<Arc<Cell>>{
        let mut s=lock(&self.0)?;
        if !matches!(*s,State::Cold){return Err(Denied::State);}
        let cell=Arc::new(Cell::new());
        *s=State::Claimed(Arc::clone(&cell),None);Ok(cell)
    }
    fn bind(&self,cell:&Arc<Cell>,registry:&Arc<Registry>)->Result<()>{
        let mut s=lock(&self.0)?;
        match &mut *s{
            State::Claimed(c,r) if Arc::ptr_eq(c,cell) && !c.cancelled() && r.is_none()=>{
                *r=Some(Arc::clone(registry));Ok(())
            }
            _=>{let _=registry.invalidate(true);Err(Denied::Cancelled)}
        }
    }
    // Cancellation belongs to this run only. Keep the claim until
    // the DesktopRun owner has joined its worker.
    fn retire(&self,expected:&Arc<Cell>){
        let s=self.0.lock().unwrap_or_else(|p|p.into_inner());
        if let State::Claimed(cell,registry)=&*s{
            if Arc::ptr_eq(cell,expected){
                cell.cancel();
                if let Some(r)=registry{let _=r.invalidate(true);}
            }
        }
    }
    fn release(&self,expected:&Arc<Cell>){
        self.retire(expected);
        if let Ok(mut s)=self.0.lock(){
            if matches!(&*s,State::Claimed(cell,_) if Arc::ptr_eq(cell,expected)){
                *s=State::Cold;
            }
        }
    }
}
static PROCESS:Gate=Gate::new();
struct Retire<'a>(&'a Gate,Arc<Cell>);
impl Drop for Retire<'_>{fn drop(&mut self){self.0.retire(&self.1);}}

struct Outcome{
    probe:Result<RunOutcome>,
    monitor_retirement:Result<()>,
    phase:&'static str,
}

// Disable only the exact run; no stale worker can cancel a later run.
fn disable(input:&LocalIngress,cell:&Arc<Cell>){
    PROCESS.retire(cell);
    input.stop();
}

// Each explicit start performs fresh descriptor and certificate checks.
fn run(input:&LocalIngress,cell:Arc<Cell>)->Result<Outcome>{
    let _retire=Retire(&PROCESS,Arc::clone(&cell));
    if input.control().stopped(){return Err(Denied::Cancelled);}
    let begin=sample_monotonic()?.before;
    let registry=Arc::new(Registry::signed(Deadline::anchored(begin,RUN_MAX)?,Arc::clone(&cell))?);
    PROCESS.bind(&cell,&registry)?;
    let profile=VerifiedProfile::inspect_embedded()?;
    let relay_host=profile.relay_origin().strip_prefix("https://").ok_or(Denied::State)?.to_owned();
    let relay_address=profile.relay_address();
    if relay_address.port()!=configured_port(&relay_host)?{
        return Err(Denied::State);
    }
    let relay_roots=profile.relay_roots().to_vec();
    // Monitor registered before any network preflight. Query failure
    // or delivered notification invalidates this generation permanently.
    let monitor=SessionMonitor::start(Arc::clone(&registry))?;
    let mut phase="windows_session";
    let probe=(||{
        let wait_until=Deadline::anchored(sample_monotonic()?.after,FIRST_SAMPLE)?.intersect(registry.run_until);
        let (generation,session)=loop{
            let now=sample_monotonic()?.after;
            if input.control().stopped() || cell.cancelled() || !wait_until.live(now){
                return Err(Denied::Cancelled);
            }
            {
                let s=lock(&registry.state)?;
                if let Some(sample)=s.sample{
                    Registry::current(&s,sample.monitor_generation,sample.session,now)?;
                    break (sample.monitor_generation,sample.session);
                }
            }
            thread::park_timeout(WAIT);
        };
        registry.preflight_current(&cell,generation,session,sample_monotonic()?.after)?;
        // Identity is obtained from the live registry after trusted time bootstrap.
        phase="winsock";
        let startup=Startup::new()?;
        phase="signed_time";
        let verified=acquire_signed_time(&startup,&profile,&cell,&registry,generation,session)?;
        registry.preflight_current(&cell,generation,session,sample_monotonic()?.after)?;
        phase="trusted_clock";
        let time=Arc::new(Stage7Time::from_signed(Arc::clone(&registry),&profile,verified)?);
        let clock=||->Result<Clock>{
            let now=time.observe()?.clock();
            if cell.cancelled() || input.control().stopped(){return Err(Denied::Cancelled);}
            let s=lock(&registry.state)?;
            Registry::current(&s,generation,session,now)?;
            Ok(now)
        };
        clock()?;
        phase="local_certificate";
        let (local_id,material,registration)=prepare_profile_device(&profile,Arc::clone(&time)).map_err(|_|Denied::State)?;
        clock()?;
        phase="relay_identity";
        material.stage7_matches_relay(&relay_host,&local_id).map_err(|_|Denied::State)?;
        // prepare_profile_device already verified independent discovery.
        clock()?;
        phase="clock_reservation";
        time.reservation_clock()?;
        phase="control_connect";
        let mut control=ControlDriver::connect(&registry,generation,session,&startup,
            input.control(),&relay_host,&local_id,relay_address,relay_roots,
            Arc::clone(&time),registration,clock)?;
        phase="control_consent";
        let mut presenter=Presenter::new();
        let accepted=(||{
            loop{
                let now=clock()?;
                input.observe_prompt(control.prompt(now))?;
                presenter.step(input)?;
                if control.can_dispatch(){
                    if let Some((action,entered))=input.take()?{
                        control.ordinary(Some((&action,entered)),clock)?;
                    }
                }
                match control.drive_once(clock)?{
                    DriverEvent::Accepted(consent)=>{
                        input.seal_positive()?;
                        return Ok(consent);
                    }
                    DriverEvent::Authenticated=>input.mark_authenticated(&local_id)?,
                    DriverEvent::Progress|DriverEvent::Idle=>{},
                    _=>return Err(Denied::State),
                }
            }
        })();
        drop(presenter);
        match accepted{
            Ok(consent)=>{
                phase="pair";
                coordinator::run_accepted(control,consent,&material,input)
            },
            Err(e)=>{
                if let Some(failed)=control.failed_phase(){phase=failed;}
                let _=control.retire();Err(e)
            }
        }
    })();
    // Invalidate before joining. No rearm, no detached monitor
    // on normal return. Preserve probe outcome separate from cleanup.
    disable(input,&cell);
    let monitor_retirement=monitor.join();
    Ok(Outcome{probe,monitor_retirement,phase})
}

// One live run per process, with a fresh cancellation cell and ingress
// on each start. Never release the process slot before joining the worker.
pub(crate) struct DesktopRun{
    cell:Arc<Cell>,
    input:Arc<LocalIngress>,
    worker:Option<JoinHandle<Result<Outcome>>>,
}
impl DesktopRun{
    pub(crate) fn start()->Result<Self>{
        // Claim synchronously before creating a worker. A competing
        // start cannot create a second owner or retire the first.
        let cell=PROCESS.claim()?;
        let input=Arc::new(LocalIngress::new());
        if let Err(e)=input.bind_preflight(Arc::clone(&cell)){
            disable(&input,&cell);
            PROCESS.release(&cell);
            return Err(e);
        }
        let worker_input=Arc::clone(&input);
        let worker_cell=Arc::clone(&cell);
        let worker=thread::Builder::new().name("stage7-native-owner".into()).spawn(move||{
            struct StopOnExit(Arc<LocalIngress>,Arc<Cell>);
            impl Drop for StopOnExit{fn drop(&mut self){disable(&self.0,&self.1);}}
            let _stop=StopOnExit(Arc::clone(&worker_input),Arc::clone(&worker_cell));
            run(&worker_input,worker_cell)
        });
        match worker{
            Ok(worker)=>Ok(Self{cell,input,worker:Some(worker)}),
            Err(_)=>{disable(&input,&cell);PROCESS.release(&cell);Err(Denied::State)}
        }
    }
    pub(crate) fn request(&self,id:&str)->Result<()>{self.input.request_peer(id)}
    pub(crate) fn stop(&self){self.input.stop();}
    pub(crate) fn screen_after(&self,after:u64)->Result<serde_json::Value>{self.input.screen_after(after)}
    pub(crate) fn finished(&self)->bool{self.worker.as_ref().is_none_or(|w|w.is_finished())}
    pub(crate) fn status(&self)->Result<&'static str>{
        if self.finished(){Ok("finished")}else{self.input.display_state()}
    }
    // Result projection is historical only. Cleanup is separately
    // reported, and no token, request secret or live grant crosses IPC.
    pub(crate) fn collect(self)->Result<serde_json::Value>{
        if !self.finished(){return Err(Denied::State);}
        let outcome=self.join()?;
        let monitor_ok=outcome.monitor_retirement.is_ok();
        let phase=outcome.phase;
        match outcome.probe{
            Ok(r)=>{
                let record=r.historical.ok().flatten();
                // Only the domain-separated digest of the validated
                // binding is exported, never its preimage or attempt.
                let correlation=record.as_ref().map(|record|
                    record.correlation.iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join(""));
                let mut result=serde_json::json!({
                "state":"finished",
                "historical_probe":record.is_some(),
                "correlation":correlation,
                "operation_ok":r.operation.is_ok(),
                "failure":r.operation.as_ref().err().map(|e|format!("pair:{e:?}")),
                "monitor_cleanup_ok":monitor_ok,
                "control_cleanup_ok":r.control_retirement.is_ok(),
                "data_cleanup_ok":r.data_retirement.as_ref().map(|x|x.is_ok()),
                "authority_stop_ok":r.authority_stop.as_ref().map(|x|x.is_ok())
            });
                if record.is_some() && r.operation.is_ok(){
                    if let Some(frame)=r.screen{
                        result["screen_jpeg"]=serde_json::Value::String(base64::Engine::encode(
                            &base64::engine::general_purpose::STANDARD,frame.as_slice()));
                    }
                }
                Ok(result)},
            // No coordinator result: monitor retirement alone does
            // not establish successful transport or Authority cleanup.
            Err(e)=>Ok(serde_json::json!({"state":"finished","historical_probe":false,"correlation":null,
                "failure":format!("{phase}:{e:?}"),
                "operation_ok":false,"monitor_cleanup_ok":monitor_ok,
                "control_cleanup_ok":null,"data_cleanup_ok":null,"authority_stop_ok":null})),
        }
    }
    fn join(mut self)->Result<Outcome>{
        self.stop();
        let result=self.worker.take().ok_or(Denied::State)?.join().map_err(|_|Denied::State)?;
        PROCESS.release(&self.cell);
        result
    }
}
impl Drop for DesktopRun{
    fn drop(&mut self){
        self.stop();
        if let Some(worker)=self.worker.take(){
            if worker.join().is_ok(){PROCESS.release(&self.cell);}
        }
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn root_snapshot_rejects_empty_duplicate_mismatch_and_invalid_der(){
        let der=CertificateDer::from(vec![0x30,0]);
        let p:[u8;32]=digest(&SHA256,der.as_ref()).as_ref().try_into().unwrap();
        assert!(approved_roots(&[],&[]).is_err());
        assert!(approved_roots(&[der.clone()],&[]).is_err());
        assert!(approved_roots(&[der.clone()],&[[0;32]]).is_err());
        assert!(approved_roots(&[der.clone()],&[p]).is_err());
        assert!(approved_roots(&[der.clone(),der],&[p,p]).is_err());
    }

    #[test]
    fn gate_releases_only_after_owner_retirement_and_ignores_stale_cell(){
        let gate=Gate::new();let cell=gate.claim().unwrap();
        assert!(gate.claim().is_err());
        gate.retire(&cell);assert!(cell.cancelled());
        assert!(gate.claim().is_err());
        gate.release(&cell);
        let next=gate.claim().unwrap();
        assert!(!Arc::ptr_eq(&cell,&next));
        gate.retire(&cell);gate.release(&cell);
        assert!(!next.cancelled());assert!(gate.claim().is_err());
        gate.release(&next);assert!(next.cancelled());
        assert!(gate.claim().is_ok());
    }
    #[test]
    fn stop_before_registry_binding_denies_late_adoption(){
        let gate=Gate::new();let cell=gate.claim().unwrap();gate.retire(&cell);
        let now=Clock{instant:Instant::now(),biased:1_000_000};
        let r=Arc::new(Registry::new(Deadline::anchored(now,RUN_MAX).unwrap()));
        assert!(gate.bind(&cell,&r).is_err());assert!(r.monitor_generation().is_err());
    }
    #[test]
    fn stop_after_binding_retires_exact_registry(){
        let gate=Gate::new();let cell=gate.claim().unwrap();
        let now=Clock{instant:Instant::now(),biased:1_000_000};
        let r=Arc::new(Registry::new(Deadline::anchored(now,RUN_MAX).unwrap()));
        gate.bind(&cell,&r).unwrap();assert!(gate.bind(&cell,&r).is_err());
        gate.retire(&cell);assert!(cell.cancelled());assert!(r.monitor_generation().is_err());
    }
}

fn prepare_profile_device(profile:&VerifiedProfile,time:Arc<Stage7Time>)
    ->std::result::Result<(String,tls_desktop::TrustedMaterial,ring::signature::Ed25519KeyPair),String>{
    tls_desktop::prepare_stage7(profile.relay_origin(),profile.authority_origin(),profile.deployment(),
        profile.relay_roots().to_vec(),profile.discovery_roots().to_vec(),profile.authority_root().clone(),
        profile.endpoint_root().clone(),time).map_err(|e|e.to_string())
}

// A bounded first-run registration worker; not a consent or remote session.
pub(crate) fn prepare_device()->std::result::Result<String,String>{
    fn stage(name:&str,e:Denied)->String{format!("{name}: {e:?}")}
    let cell=PROCESS.claim().map_err(|e|stage("Владение процессом",e))?;
    struct Release(Arc<Cell>);
    impl Drop for Release{fn drop(&mut self){PROCESS.release(&self.0);}}
    let _release=Release(Arc::clone(&cell));
    let begin=sample_monotonic().map_err(|e|stage("Монотонные часы",e))?.before;
    let registry=Arc::new(Registry::signed(Deadline::anchored(begin,RUN_MAX).map_err(|e|stage("Срок запуска",e))?,Arc::clone(&cell)).map_err(|e|stage("Локальный реестр",e))?);
    PROCESS.bind(&cell,&registry).map_err(|e|stage("Локальный реестр",e))?;
    let profile=VerifiedProfile::inspect_embedded().map_err(|e|stage("Профиль сервера",e))?;
    let monitor=SessionMonitor::start(Arc::clone(&registry)).map_err(|e|stage("Сеанс Windows",e))?;
    let result=(||->std::result::Result<String,String>{
        let (generation,session)=(||{
        let until=Deadline::anchored(sample_monotonic()?.after,FIRST_SAMPLE)?.intersect(registry.run_until);
        let (generation,session)=loop{
            let now=sample_monotonic()?.after;
            if cell.cancelled() || !until.live(now){return Err(Denied::Cancelled);}
            {
                let s=lock(&registry.state)?;
                if let Some(sample)=s.sample{
                    Registry::current(&s,sample.monitor_generation,sample.session,now)?;
                    break (sample.monitor_generation,sample.session);
                }
            }
            thread::park_timeout(WAIT);
        };
        registry.preflight_current(&cell,generation,session,sample_monotonic()?.after)?;
        Ok::<_,Denied>((generation,session))
        })().map_err(|e|stage("Сеанс Windows",e))?;
        let startup=Startup::new().map_err(|e|stage("Winsock",e))?;
        let verified=acquire_signed_time(&startup,&profile,&cell,&registry,generation,session)
            .map_err(|e|stage("Подписанное время (43873)",e))?;
        let time=Arc::new(Stage7Time::from_signed(Arc::clone(&registry),&profile,verified)
            .map_err(|e|stage("Проверка времени",e))?);
        let (id,_,_)=prepare_profile_device(&profile,time)?;
        registry.preflight_current(&cell,generation,session,sample_monotonic().map_err(|e|stage("Монотонные часы",e))?.after).map_err(|e|stage("Завершение регистрации",e))?;
        Ok(id)
    })();
    PROCESS.retire(&cell);
    monitor.join().map_err(|e|stage("Завершение мониторинга",e))?;
    result
}
