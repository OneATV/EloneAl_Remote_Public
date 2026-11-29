//! Source-only one-pair orchestration after actual native accepted
//! intent. No main/IPC/enablement caller or evidence loader. No
//! registration, screen, input, application stream, reconnect or retry.
use super::{*,authority_binding::BoundOwner,control_driver::{ControlDriver,DriverEvent},
    data_driver::DataDriver,history::{self,HistoricalRecord}};
use crate::{consent_control::Stage7Consent,identity::tls_desktop::TrustedMaterial};
use std::thread;

const WAIT:Duration=Duration::from_millis(20);
const RENEW:Duration=Duration::from_millis(250);

// Snapshot is a negative veto only. The worker publishes only from
// the actual authenticated owner, never from a peer or the UI.
struct Route{
    until:Mutex<Deadline>,
    cell:Arc<Cell>,
}
impl Route{
    fn snapshot(&self,now:Clock)->Result<Deadline>{
        let until=*lock(&self.until)?;
        if self.cell.cancelled() || !until.live(now){
            self.cell.cancel();return Err(Denied::Cancelled);
        }
        Ok(until)
    }
    fn update(&self,now:Clock,until:Deadline)->Result<()>{
        let mut previous=lock(&self.until)?;
        // No gap in routing eligibility can be covered by a later ACK.
        if self.cell.cancelled() || !previous.live(now) || !until.live(now){
            self.cell.cancel();return Err(Denied::Cancelled);
        }
        *previous=until;Ok(())
    }
}
struct CancelOnExit(Arc<Cell>);
impl Drop for CancelOnExit{fn drop(&mut self){self.0.cancel();}}

fn intent_until(anchor:Clock,until:Instant)->Result<Deadline>{
    let duration=until.checked_duration_since(anchor.instant).ok_or(Denied::Clock)?;
    let mut d=Deadline::anchored(anchor,duration)?;
    // The existing native intent carries an Instant deadline. Project
    // from original control anchor with the complete allowed skew
    // subtracted on the biased side, never from a later reservation.
    let skew=u64::try_from(CLOCK_SKEW_MAX.as_nanos()/100).map_err(|_|Denied::Clock)?;
    d.biased=d.biased.checked_sub(skew).filter(|b|*b>anchor.biased).ok_or(Denied::Clock)?;
    Ok(d)
}

// Historical evidence and retirement failures are separate. An
// already published local record cannot be turned into a live grant
// or discarded merely because a subsequent Stop/close failed.
pub(super) struct RunOutcome{
    pub(super) historical:Result<Option<HistoricalRecord>>,
    pub(super) screen:Option<zeroize::Zeroizing<Vec<u8>>>,
    pub(super) operation:Result<()>,
    pub(super) data_retirement:Option<Result<()>>,
    pub(super) authority_stop:Option<Result<()>>,
    pub(super) control_retirement:Result<()>,
}

// Once the accepted guard has crossed its real control boundary,
// the control socket moves into a scoped worker. It alone drives
// polls/attach; the current thread owns Authority and data. The
// coordinator never moves a socket while an operation is in flight.
// Trusted material and independent time must come from the future
// pre-enable native loader; this private function cannot enable it.
pub(super) fn run_accepted<'a>(mut control:ControlDriver<'a>,consent:Stage7Consent<'a>,
    material:&TrustedMaterial,input:&super::local_ingress::LocalIngress)->Result<RunOutcome>{
    let cell=consent.cancellation();
    let _cancel=CancelOnExit(Arc::clone(&cell));
    let e=control.endpoint();
    let (host,address,roots,time,registry,startup,monitor,session)=
        (e.host.clone(),e.address,e.roots.clone(),Arc::clone(&e.time),
            Arc::clone(&e.registry),Arc::clone(&e.startup),e.monitor,e.session);
    material.stage7_matches_relay(&host,&e.local).map_err(|_|Denied::State)?;
    let now=time.observe()?.clock();
    let (routing,anchor)=control.pair_bounds(&cell,now)?;
    let intent=intent_until(anchor,consent.deadline())?.intersect(routing);
    if !intent.live(now) || !consent.live(now.instant){return Err(Denied::Cancelled);}
    let route=Arc::new(Route{until:Mutex::new(routing),cell:Arc::clone(&cell)});
    let exchange=control.attach_exchange();
    let (_writer,reader)=history::channel();
    thread::scope(|scope|{
        let worker_time=Arc::clone(&time);
        let worker_route=Arc::clone(&route);
        let worker_cell=Arc::clone(&cell);
        let worker=thread::Builder::new().name("stage7-control".into()).spawn_scoped(scope,move||{
            let _cancel=CancelOnExit(Arc::clone(&worker_cell));
            let result=(||{
                loop{
                    if worker_cell.cancelled(){return Ok(());}
                    let now=worker_time.observe()?.clock();
                    worker_route.update(now,control.pair_bounds(&worker_cell,now)?.0)?;
                    match control.drive_once(||Ok(worker_time.observe()?.clock()))?{
                        DriverEvent::Progress|DriverEvent::Idle=>{},
                        _=>return Err(Denied::State),
                    }
                }
            })();
            worker_cell.cancel();
            let retired=control.retire();
            result.and(retired)
        }).map_err(|_|Denied::State)?;
        // If any caller unwinds, cancel before scope joins its worker.
        let _scope_cancel=CancelOnExit(Arc::clone(&cell));
        let screen=None;
        let mut data_retirement=None;
        let mut authority_stop=None;
        // Keep the guard INSIDE Stage7Authority for the full pair.
        // All route/deadline/clock callbacks are local observations,
        // not remotely supplied booleans.
        let outcome=(||{
            let route_clock=||->Result<Clock>{
                let now=time.observe()?.clock();
                route.snapshot(now)?;
                if !intent.live(now){return Err(Denied::Clock);}
                // Before data reservation the Authority owner has no
                // raw socket owner to perform this OS-generation veto.
                let state=lock(&registry.state)?;
                Registry::current(&state,monitor,session,now)?;
                if !state.control.as_ref().is_some_and(|c|c.cell.owns_pair(&cell)){
                    return Err(Denied::Cancelled);
                }
                Ok(now)
            };
            let (mut authority,expected,credentials)=material.prepare_stage7(
                consent,Arc::clone(&time),||route_clock().is_ok()).map_err(|_|Denied::State)?;
            let result=(||{
                let lease=loop{
                    if let Some(lease)=authority.advance(||route_clock().is_ok()).map_err(|_|Denied::State)?{
                        break lease;
                    }
                    // No tight renew loop; the original challenge
                    // bound is checked by the Authority owner.
                    let sent=route_clock()?;
                    let until=Deadline::anchored(sent,RENEW)?;
                    loop{
                        let now=route_clock()?;
                        if !authority.local_live(now.instant){return Err(Denied::Cancelled);}
                        if !until.live(now){break;}
                        thread::park_timeout(WAIT);
                    }
                };
                let mut clock=||->Result<Clock>{
                    let now=route_clock()?;
                    if !authority.local_live(now.instant){return Err(Denied::Cancelled);}
                    Ok(now)
                };
                let calibrated=time.reservation_clock()?;
                let now=clock()?;
                now.elapsed(calibrated)?;
                let mut bound=BoundOwner::reserve(&registry,monitor,session,now,expected,lease,
                    route.snapshot(now)?,intent)?;
                // Before TCP adoption every failure must explicitly
                // retire/refund this socketless reservation.
                let ticket=(||{
                    exchange.request(bound.attach_permit(clock()?)?,clock()?)?;
                    loop{
                        let now=clock()?;
                        bound.owner.check(now)?;
                        if let Some(ticket)=exchange.take_ticket(now)?{return Ok(ticket);}
                        thread::park_timeout(WAIT);
                    }
                })();
                let ticket=match ticket{
                    Ok(ticket)=>ticket,
                    Err(e)=>{bound.owner.release_after_retirement()?;return Err(e);}
                };
                let mut data=DataDriver::connect(bound,ticket,&startup,&host,address,roots,
                    Arc::clone(&time),&mut clock)?;
                let result=(||{
                    while !data.attach_step(&mut clock)?{}
                    data.begin_inner(credentials,&mut clock)?;
                    while !data.handshake_step(&mut clock)?{}
                    data.begin_binding(&mut clock)?;
                    while !data.binding_step(&mut clock)?{}
                    data.begin_probe(&mut clock)?;
                    while !data.probe_step(&mut clock)?{}
                    // Viewer requests each subsequent image only after
                    // the previous authenticated exchange has completed.
                    // Capture/encoding, data and presentation are bounded
                    // by the existing live native pair and withdrawal.
                    loop{
                        if let Some(received)=data.take_screen(&mut clock)?{
                            clock()?;
                            input.offer_screen(&cell,received)?;
                        }
                        data.next_screen(&mut clock)?;
                        while !data.probe_step(&mut clock)?{}
                    }
                })();
                data_retirement=Some(data.retire());
                result
            })();
            // Cleanup-only Authority Stop; no further Join/Renew,
            // no restoration. Failure is not a positive observation.
            cell.cancel();
            authority_stop=Some(authority.stop().map_err(|_|Denied::Io));
            result
        })();
        cell.cancel();
        exchange.close();
        let joined=worker.join().map_err(|_|Denied::State).and_then(|r|r);
        // Do not invent or revoke a committed historical observation
        // based on a later cleanup failure. Report each boundary.
        let historical=reader.take();
        Ok(RunOutcome{historical,screen,operation:outcome,data_retirement,
            authority_stop,control_retirement:joined})
    })
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn intent_bias_bound_uses_original_anchor_not_reservation(){
        let anchor=Clock{instant:Instant::now(),biased:1_000_000};
        let d=intent_until(anchor,anchor.instant+Duration::from_secs(8)).unwrap();
        assert_eq!(d.biased,80_000_000);
        assert!(!d.live(Clock{instant:anchor.instant+Duration::from_secs(7),biased:d.biased}));
        assert!(intent_until(anchor,anchor.instant).is_err());
    }
    #[test]
    fn routing_update_cannot_cover_an_expired_gap(){
        let start=Clock{instant:Instant::now(),biased:1_000_000};
        let old=Deadline::anchored(start,Duration::from_secs(8)).unwrap();
        let now=Clock{instant:old.instant,biased:old.biased};
        let fresh=Deadline::anchored(now,Duration::from_secs(8)).unwrap();
        let r=Route{until:Mutex::new(old),cell:Arc::new(Cell::new())};
        assert!(r.update(now,fresh).is_err());
        assert!(r.cell.cancelled());
        assert!(r.snapshot(now).is_err());
    }
    #[test]
    fn routing_snapshot_never_restores_cancelled_cell(){
        let now=Clock{instant:Instant::now(),biased:1_000_000};
        let d=Deadline::anchored(now,Duration::from_secs(8)).unwrap();
        let r=Route{until:Mutex::new(d),cell:Arc::new(Cell::new())};
        assert!(r.snapshot(now).is_ok());
        r.cell.cancel();assert!(r.update(now,d).is_err());assert!(r.snapshot(now).is_err());
    }
}
