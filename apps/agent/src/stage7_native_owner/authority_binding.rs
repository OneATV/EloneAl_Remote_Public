//! Native reservation boundary for the actual consumed Authority lease.
//! No live caller. Expected local intent and routing bounds still must
//! be derived from the concrete validated v2 control owner.
use super::*;
use crate::identity::Stage7Lease;

pub(super) const BIND_LEN:usize=182;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExpectedContext {
    deployment:[u8;32],
    pub(super) request:[u8;32],
    viewer:[u8;9],
    host:[u8;9],
    viewer_pin:[u8;32],
    host_pin:[u8;32],
    pub(super) viewer_role:bool,
}

impl ExpectedContext {
    pub(crate) fn from_verified_parts(deployment:[u8;32],request:[u8;32],
        viewer:[u8;9],host:[u8;9],viewer_pin:[u8;32],host_pin:[u8;32],viewer_role:bool)->Result<Self>{
        let context=Self{deployment,request,viewer,host,viewer_pin,host_pin,viewer_role};
        if !context.valid(){return Err(Denied::State);}
        Ok(context)
    }
    // Derive role, exact DNS and both pins only from the consumed
    // Authority context. No network-provided role or certificate name.
    pub(super) fn tls_roles(&self)->(bool,[u8;9],[u8;32],[u8;32]){
        if self.viewer_role{(true,self.host,self.viewer_pin,self.host_pin)}
        else{(false,self.host,self.host_pin,self.viewer_pin)}
    }

    pub(super) fn matches_local(&self,deployment:&[u8;32],id:&[u8;9])->bool{
        self.deployment==*deployment &&
            (if self.viewer_role{self.viewer}else{self.host})==*id
    }

    fn valid(&self)->bool {
        let valid=|id:&[u8;9]| id[0]!=b'0' && id.iter().all(u8::is_ascii_digit);
        self.deployment!=[0;32] && self.request!=[0;32] &&
            valid(&self.viewer) && valid(&self.host) && self.viewer!=self.host &&
            self.viewer_pin!=[0;32] && self.host_pin!=[0;32] &&
            self.viewer_pin!=self.host_pin
    }

    // Canonical Viewer record; the opposite role differs only at
    // byte 1. Build from the exact already-matched native context,
    // not from a decoded peer record. No new Authority observation.
    pub(super) fn binding_record(&self,attempt:&[u8;32])->Result<[u8;BIND_LEN]>{
        if !self.valid() || *attempt==[0;32]{return Err(Denied::State);}
        let mut b=[0;BIND_LEN];
        b[..4].copy_from_slice(&[2,1,2,1]);
        b[4..36].copy_from_slice(&self.request);
        b[36..68].copy_from_slice(&self.deployment);
        b[68..77].copy_from_slice(&self.viewer);
        b[77..86].copy_from_slice(&self.host);
        b[86..118].copy_from_slice(&self.viewer_pin);
        b[118..150].copy_from_slice(&self.host_pin);
        b[150..].copy_from_slice(attempt);
        Ok(b)
    }

    fn matches(self, c:&[u8;147], viewer_role:bool)->bool {
        self.valid() && self.viewer_role==viewer_role &&
            c[0]==0 && c[1..33]==self.deployment && c[33..65]==self.request &&
            c[65..74]==self.viewer && c[74..83]==self.host &&
            c[83..115]==self.viewer_pin && c[115..147]==self.host_pin
    }
}

pub(super) struct BoundOwner {
    pub(super) owner: Owner,
    pub(super) context: ExpectedContext,
    pub(super) attempt: [u8;32],
    attach_issued: bool,
}

// One local dispatch permit from the actual reserved Authority owner.
// Carries no lease bytes, common attempt or credentials to control.
pub(crate) struct AttachPermit {
    request: [u8;32],
    viewer_role: bool,
    cell: Arc<Cell>,
    generation: u64,
    anchor: Clock,
    until: Deadline,
    redeemed: bool,
}

impl AttachPermit {
    #[cfg(test)]
    pub(crate) fn synthetic(request: [u8;32], viewer_role: bool, generation: u64,
        cell: Arc<Cell>, now: Clock) -> Self {
        Self { request, viewer_role, generation, cell, anchor: now,
            until: Deadline::anchored(now, Duration::from_secs(6)).unwrap(),
            redeemed: false }
    }

    pub(crate) fn live(&self,now:Clock)->bool {
        !self.redeemed && !self.cell.cancelled() &&
            now.elapsed(self.anchor).is_ok() && self.until.live(now)
    }

    pub(crate) fn matches(&self, request: &[u8;32], viewer_role: bool,
        cell: &Arc<Cell>, now: Clock) -> bool {
        self.request == *request && self.viewer_role == viewer_role &&
            Arc::ptr_eq(&self.cell, cell) && self.live(now)
    }

    pub(crate) fn deadline(&self) -> Deadline { self.until }

    pub(crate) fn matches_owner(&self,generation:u64,request:&[u8;32],
        role:bool,cell:&Arc<Cell>,now:Clock)->bool {
        generation==self.generation && self.matches(request,role,cell,now)
    }

    pub(super) fn pair_cell(&self)->Arc<Cell> { Arc::clone(&self.cell) }

    pub(crate) fn redeem(&mut self, generation: u64, request: &[u8;32],
        role: bool, cell: &Arc<Cell>, now: Clock) -> bool {
        if self.redeemed || generation != self.generation ||
            !self.matches(request, role, cell, now) { return false; }
        self.redeemed = true;
        true
    }
}

impl Drop for AttachPermit {
    fn drop(&mut self) {
        if !self.redeemed { self.cell.cancel(); }
    }
}

fn reserve_deadline(now:Clock, sent:Clock, original:Deadline, routing:Deadline, intent:Deadline)->Result<Deadline>{
    now.elapsed(sent)?;
    if !original.live(now) || !routing.live(now) || !intent.live(now) {
        return Err(Denied::Clock);
    }
    // Original lease, original routing and original intent may only
    // shorten the diagnostic pair's local six-second upper limit.
    Ok(original.intersect(routing).intersect(intent)
        .intersect(Deadline::anchored(now,Duration::from_secs(6))?))
}

impl BoundOwner {
    pub(super) fn attach_permit(&mut self, now: Clock) -> Result<AttachPermit> {
        if self.attach_issued || self.owner.check(now).is_err() {
            self.owner.retire();
            return Err(Denied::State);
        }
        self.attach_issued = true;
        Ok(AttachPermit {
            request: self.context.request, viewer_role: self.context.viewer_role,
            cell: Arc::clone(&self.owner.handle.cell),
            generation: self.owner.handle.generation, anchor: now,
            until: self.owner.deadline, redeemed: false,
        })
    }

    // Consuming this owner transfers the reservation to exactly one
    // data transport. Validate the unspent token before opening TCP;
    // actual redemption happens at the completed WebSocket upgrade.
    pub(super) fn into_data(mut self,ticket:&crate::link::TransportTicket,now:Clock)
        ->Result<(Owner,ExpectedContext,[u8;32])>{
        if !self.attach_issued || self.owner.check(now).is_err() ||
            !ticket.matches_owner(self.owner.handle.generation,&self.context.request,
                self.context.viewer_role,&self.owner.handle.cell,now){
            self.owner.release_after_retirement()?;
            return Err(Denied::State);
        }
        Ok((self.owner,self.context,self.attempt))
    }

    pub(super) fn reserve(registry:&Arc<Registry>, monitor:u64, session:u32, now:Clock,
        expected:ExpectedContext, lease:Stage7Lease, routing:Deadline, intent:Deadline)->Result<Self> {
        let (context,role,attempt,sent,biased,until,biased_until,cell)=lease.consume();
        let result=(||{
            if attempt==[0;32] || !expected.matches(&context,role) {
                return Err(Denied::State);
            }
            let sent=Clock{instant:sent,biased};
            let original=Deadline{instant:until,biased:biased_until};
            let deadline=reserve_deadline(now,sent,original,routing,intent)?;
            let owner=registry.reserve_bound_pair(monitor,session,now,deadline,Arc::clone(&cell))?;
            Ok(Self{owner,context:expected,attempt,attach_issued:false})
        })();
        if result.is_err(){cell.cancel();}
        result
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    fn clock(at:Instant,ms:u64)->Clock {
        Clock{instant:at+Duration::from_millis(ms),biased:1_000_000+ms*10_000}
    }
    #[test]
    fn reservation_uses_minimum_and_does_not_refresh_original(){
        let at=Instant::now();
        let sent=clock(at,0);
        let now=clock(at,7000);
        let original=Deadline::anchored(sent,Duration::from_secs(10)).unwrap();
        let routing=Deadline::anchored(clock(at,5000),Duration::from_secs(8)).unwrap();
        let intent=Deadline::anchored(sent,Duration::from_secs(60)).unwrap();
        let d=reserve_deadline(now,sent,original,routing,intent).unwrap();
        assert_eq!(d.instant,original.instant);
        assert_eq!(d.biased,original.biased);
        assert!(reserve_deadline(clock(at,10000),sent,original,routing,intent).is_err());
    }
    #[test]
    fn cancelled_authority_cell_cannot_enter_or_reopen_owner(){
        let now=clock(Instant::now(),0);
        let deadline=Deadline::anchored(now,Duration::from_secs(6)).unwrap();
        let registry=Arc::new(Registry::new(deadline));
        let monitor=registry.monitor_generation().unwrap();
        registry.publish_sample(SessionSample{monitor_generation:monitor,started:now,session:1,logon:1},now).unwrap();
        let cancelled=Arc::new(Cell::new());
        cancelled.cancel();
        assert!(registry.reserve_with_cell(monitor,1,now,deadline,cancelled).is_err());
        let shared=Arc::new(Cell::new());
        let mut owner=registry.reserve_with_cell(monitor,1,now,deadline,Arc::clone(&shared)).unwrap();
        shared.cancel();
        assert!(owner.submit_prefix(b"x",||Ok(now),|_|panic!("cancelled authority sent")).is_err());
        owner.release_after_retirement().unwrap();
        assert!(registry.reserve_with_cell(monitor,1,now,deadline,shared).is_err());
    }

    #[test]
    fn attach_permit_is_exact_generation_and_abandonment_cancels(){
        let now=clock(Instant::now(),0);
        let deadline=Deadline::anchored(now,Duration::from_secs(6)).unwrap();
        let registry=Arc::new(Registry::new(deadline));
        let monitor=registry.monitor_generation().unwrap();
        registry.publish_sample(SessionSample{monitor_generation:monitor,started:now,session:1,logon:1},now).unwrap();
        let owner=registry.reserve(monitor,1,now,deadline).unwrap();
        let cell=Arc::clone(&owner.handle.cell);
        let expected=ExpectedContext{deployment:[1;32],request:[2;32],
            viewer:*b"123456789",host:*b"987654321",viewer_pin:[3;32],host_pin:[4;32],viewer_role:true};
        let mut bound=BoundOwner{owner,context:expected,attempt:[5;32],attach_issued:false};
        let permit=bound.attach_permit(now).unwrap();
        assert!(permit.matches(&expected.request,true,&cell,now));
        assert!(!permit.matches(&expected.request,false,&cell,now));
        assert!(!permit.matches(&expected.request,true,&Arc::new(Cell::new()),now));
        drop(permit);
        assert!(cell.cancelled());
        assert!(bound.attach_permit(now).is_err());
    }

    #[test]
    fn canonical_binding_v2_offsets_and_nonzero_attempt(){
        let mut context=ExpectedContext{deployment:[8;32],request:[7;32],
            viewer:*b"123456789",host:*b"987654321",
            viewer_pin:[9;32],host_pin:[10;32],viewer_role:true};
        let b=context.binding_record(&[11;32]).unwrap();
        assert_eq!(b[..4],[2,1,2,1]);
        assert_eq!(b[4..36],[7;32]);assert_eq!(b[36..68],[8;32]);
        assert_eq!(&b[68..77],b"123456789");assert_eq!(&b[77..86],b"987654321");
        assert_eq!(b[86..118],[9;32]);assert_eq!(b[118..150],[10;32]);
        assert_eq!(b[150..],[11;32]);
        context.viewer_role=false;
        assert_eq!(context.binding_record(&[11;32]).unwrap(),b);
        assert!(context.binding_record(&[0;32]).is_err());
        context.host_pin=context.viewer_pin;
        assert!(context.binding_record(&[11;32]).is_err());
    }

    #[test]
    fn context_checks_every_participant_and_pin(){
        let expected=ExpectedContext{deployment:[1;32],request:[2;32],
            viewer:*b"123456789",host:*b"987654321",viewer_pin:[3;32],host_pin:[4;32],viewer_role:true};
        let mut c=[0;147];
        c[1..33].copy_from_slice(&expected.deployment);c[33..65].copy_from_slice(&expected.request);
        c[65..74].copy_from_slice(&expected.viewer);c[74..83].copy_from_slice(&expected.host);
        c[83..115].copy_from_slice(&expected.viewer_pin);c[115..147].copy_from_slice(&expected.host_pin);
        assert!(expected.matches(&c,true));
        assert!(!expected.matches(&c,false));
        for i in 0..147 {
            c[i]^=1;assert!(!expected.matches(&c,true));c[i]^=1;
        }
    }
}
