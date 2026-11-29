//! Source-only cancellation bridge. No runtime entry point.
//! The short ingress lock never waits for the local withdrawal lock or I/O.
use super::{ConsentControl, MAX_WITHDRAWN};
use crate::stage7_native_owner::Cell;
use std::{
    collections::HashSet,
    sync::{Arc, Mutex, MutexGuard},
    time::Instant,
};

#[derive(Default)]
struct State {
    disabled: bool,
    withdrawn: HashSet<String>,
    control: Option<Arc<Cell>>,
    // One attempt per native control owner. Never clear or replace.
    slot: Option<(String, Arc<Cell>)>,
}

impl State {
    fn disable(&mut self) {
        self.disabled = true;
        if let Some(control) = &self.control { control.cancel(); }
        if let Some((_, cell)) = &self.slot {
            cell.cancel();
        }
    }
}

#[derive(Default)]
pub(super) struct Ingress(Mutex<State>);

impl Ingress {
    fn lock(&self) -> MutexGuard<'_, State> {
        match self.0.lock() {
            Ok(state) => state,
            Err(poison) => {
                let mut state = poison.into_inner();
                state.disable();
                state
            }
        }
    }

    pub(super) fn disable(&self) {
        self.lock().disable();
    }

    pub(super) fn withdraw(&self, request: &str) {
        let mut state = self.lock();
        if let Some((id, cell)) = &state.slot {
            if id == request {
                cell.cancel();
            }
        }
        if state.disabled || request_bytes(request).is_none() {
            return;
        }
        // Remember an ingress arriving BEFORE registration as well as
        // one arriving after it, without waiting for the local mutex.
        if state.withdrawn.len() >= MAX_WITHDRAWN {
            state.disable();
            return;
        }
        state.withdrawn.insert(request.to_owned());
    }

    pub(super) fn blocks_legacy(&self) -> bool {
        let state = self.lock();
        state.control.is_some() || state.slot.is_some()
    }

    fn bind_control(&self, cell: Arc<Cell>) -> bool {
        let mut state = self.lock();
        if state.disabled || state.control.is_some() || state.slot.is_some() || cell.cancelled() {
            return false;
        }
        state.control = Some(cell);
        true
    }

    fn current_control(&self, cell:&Arc<Cell>)->bool {
        let state=self.lock();
        !state.disabled && !cell.cancelled() &&
            state.control.as_ref().is_some_and(|c| Arc::ptr_eq(c,cell))
    }

    fn register(&self, request: &str) -> Option<Arc<Cell>> {
        let mut state = self.lock();
        if state.disabled || state.slot.is_some() || state.withdrawn.contains(request) {
            return None;
        }
        let cell = Arc::new(Cell::new());
        let control=state.control.as_ref()?;
        if !control.link_pair(Arc::clone(&cell)) { return None; }
        state.slot = Some((request.to_owned(), Arc::clone(&cell)));
        Some(cell)
    }
}

fn request_bytes(request: &str) -> Option<[u8; 32]> {
    fn nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    }
    if request.len() != 64 {
        return None;
    }
    let mut raw = [0; 32];
    for (byte, pair) in raw.iter_mut().zip(request.as_bytes().chunks_exact(2)) {
        *byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    (raw != [0; 32]).then_some(raw)
}

fn participant(id: &str) -> Option<[u8; 9]> {
    let raw: [u8; 9] = id.as_bytes().try_into().ok()?;
    (raw[0] != b'0' && raw.iter().all(u8::is_ascii_digit)).then_some(raw)
}

// Not Clone. Its only intended production constructor is the native
// control owner's consumed IntentGate evidence. Holding this is not a
// paired Authority lease, certificate validation or output permission.
pub(crate) struct Stage7Consent<'a> {
    control: &'a ConsentControl,
    request: String,
    raw_request: [u8; 32],
    viewer: [u8; 9],
    host: [u8; 9],
    viewer_role: bool,
    until: Instant,
    cell: Arc<Cell>,
}

impl ConsentControl {
    pub(crate) fn bind_stage7_control(&self, cell: Arc<Cell>) -> bool {
        let local = match self.local.lock() {
            Ok(local) => local,
            Err(_) => { self.latch_stopped(); return false; }
        };
        if self.stopped() || local.legacy_started || local.deadline.is_some() ||
            local.in_flight.is_some() || local.paired.is_some() {
            return false;
        }
        self.stage7.bind_control(cell)
    }

    pub(crate) fn refresh_stage7(&self, cell:&Arc<Cell>, sent:Instant, now:Instant)->bool {
        let mut local=match self.local.lock() {
            Ok(local)=>local,
            Err(_)=>{self.latch_stopped();return false;}
        };
        if local.legacy_started || !self.stage7.current_control(cell) {
            self.latch_stopped();
            local.paired=None;
            return false;
        }
        self.refresh_locked(&mut local,sent,now)
    }

    pub(crate) fn register_stage7(
        &self,
        intent: crate::link::Stage7Intent,
        local_id: &str,
    ) -> Option<Stage7Consent<'_>> {
        let (request, viewer, host, until) = intent.into_parts();
        self.register_parts(request, &viewer, &host, local_id, until)
    }

    // Private implementation; no crate-level raw context constructor.
    fn register_parts(
        &self,
        request: String,
        viewer: &str,
        host: &str,
        local_id: &str,
        intent_until: Instant,
    ) -> Option<Stage7Consent<'_>> {
        let raw_request = request_bytes(&request)?;
        let viewer = participant(viewer)?;
        let host = participant(host)?;
        let local_id = participant(local_id)?;
        if viewer == host || (local_id != viewer && local_id != host) {
            return None;
        }

        let mut local = match self.local.lock() {
            Ok(local) => local,
            Err(_) => {
                self.latch_stopped();
                return None;
            }
        };
        let now = Instant::now();
        if !self.live_locked(&mut local, &request, now) ||
            local.legacy_started || local.in_flight.is_some() || local.paired.is_some() {
            return None;
        }
        let until = intent_until.min(local.deadline?);
        if now >= until {
            return None;
        }
        // Lock order: local -> short ingress. Stop/End capture under
        // ingress and RELEASE it before waiting on local. Early ingress
        // is retained, so registration cannot miss a delivered event.
        let cell = self.stage7.register(&request)?;
        drop(local);
        let consent = Stage7Consent {
            control: self, request, raw_request, viewer, host,
            viewer_role: local_id == viewer, until, cell,
        };
        consent.live(Instant::now()).then_some(consent)
    }
}

impl Stage7Consent<'_> {
    pub(crate) fn context_parts(&self)->([u8;32],[u8;9],[u8;9],bool){
        (self.raw_request,self.viewer,self.host,self.viewer_role)
    }
    pub(crate) fn matches_context(&self, context: &[u8; 147], viewer_role: bool) -> bool {
        context[0] == 0 && context[33..65] == self.raw_request &&
            context[65..74] == self.viewer && context[74..83] == self.host &&
            self.viewer_role == viewer_role
    }

    pub(crate) fn deadline(&self) -> Instant {
        self.until
    }

    pub(crate) fn cancellation(&self) -> Arc<Cell> {
        Arc::clone(&self.cell)
    }

    pub(crate) fn live(&self, now: Instant) -> bool {
        if self.cell.cancelled() || now >= self.until ||
            !self.control.live(&self.request, now) || self.cell.cancelled() {
            self.cell.cancel();
            return false;
        }
        true
    }
}

impl Drop for Stage7Consent<'_> {
    fn drop(&mut self) {
        self.cell.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn bind(c:&ConsentControl)->Arc<Cell> {
        let cell=Arc::new(Cell::new());
        assert!(c.bind_stage7_control(Arc::clone(&cell)));
        cell
    }

    fn register<'a>(control: &'a ConsentControl, request: &str, until: Instant) -> Option<Stage7Consent<'a>> {
        control.register_parts(request.to_owned(), "123456789", "987654321", "123456789", until)
    }

    #[test]
    fn native_control_stop_cancels_both_lanes_but_end_only_pair() {
        let c = ConsentControl::default();
        let now = Instant::now();
        let control = Arc::new(Cell::new());
        assert!(c.bind_stage7_control(Arc::clone(&control)));
        assert!(!c.bind_stage7_control(Arc::new(Cell::new())));
        assert!(c.refresh_stage7(&control,now,now));
        let a = "ab".repeat(32);
        let consent = register(&c,&a,now + Duration::from_secs(5)).unwrap();
        assert!(c.begin(&a,None).is_none());
        c.withdraw(&a);
        assert!(consent.cancellation().cancelled());
        assert!(!control.cancelled());
        c.stop();
        assert!(control.cancelled());
    }

    #[test]
    fn ingress_before_registration_is_sticky_and_exact() {
        let ingress = Ingress::default();
        assert!(ingress.bind_control(Arc::new(Cell::new())));
        let a = "ab".repeat(32);
        let b = "cd".repeat(32);
        ingress.withdraw(&a);
        assert!(ingress.register(&a).is_none());
        let cell = ingress.register(&b).unwrap();
        ingress.withdraw(&a);
        assert!(!cell.cancelled());
        ingress.withdraw(&b);
        assert!(cell.cancelled());
        assert!(ingress.register(&b).is_none());
        assert!(ingress.register(&"ef".repeat(32)).is_none());
    }

    #[test]
    fn immutable_local_bound_and_exact_context() {
        let c = ConsentControl::default();
        let cell=bind(&c);
        let now = Instant::now();
        assert!(c.refresh_stage7(&cell,now,now));
        let a = "ab".repeat(32);
        let consent = register(&c, &a, now + Duration::from_secs(60)).unwrap();
        let mut context = [0; 147];
        context[33..65].fill(0xab);
        context[65..74].copy_from_slice(b"123456789");
        context[74..83].copy_from_slice(b"987654321");
        assert!(consent.matches_context(&context, true));
        assert!(!consent.matches_context(&context, false));
        for i in 33..83 {
            context[i] ^= 1;
            assert!(!consent.matches_context(&context, true));
            context[i] ^= 1;
        }
        assert_eq!(consent.deadline(), now + super::super::TRANSPORT_FRESHNESS);
        let next = now + Duration::from_secs(1);
        assert!(c.refresh_stage7(&cell,next,next));
        assert!(!consent.live(consent.deadline()));
        assert!(consent.cancellation().cancelled());
    }

    #[test]
    fn stop_and_exact_withdraw_reach_the_original_cell() {
        for stop in [false, true] {
            let c = ConsentControl::default();
            let parent=bind(&c);
            let now = Instant::now();
            assert!(c.refresh_stage7(&parent,now,now));
            let a = "ab".repeat(32);
            let consent = register(&c, &a, now + Duration::from_secs(5)).unwrap();
            let cell = consent.cancellation();
            c.withdraw(&"cd".repeat(32));
            assert!(!cell.cancelled());
            if stop { c.stop(); } else { c.withdraw(&a); }
            assert!(cell.cancelled());
            assert!(!consent.live(Instant::now()));
            assert!(register(&c, &"ef".repeat(32), now + Duration::from_secs(5)).is_none());
        }
    }

    #[test]
    fn invalid_or_expired_intent_never_registers() {
        let before = ConsentControl::default();
        let _parent=bind(&before);
        let now = Instant::now();
        let until = now + Duration::from_secs(5);
        assert!(register(&before, &"ab".repeat(32), until).is_none());
        assert!(before.stopped());
        let c=ConsentControl::default();
        let parent=bind(&c);
        assert!(c.refresh_stage7(&parent,now,now));
        for bad in ["00".repeat(32), "AB".repeat(32), "a".repeat(63)] {
            assert!(register(&c, &bad, until).is_none());
        }
        assert!(register(&c, &"ab".repeat(32), now).is_none());
        assert!(c.register_parts("ab".repeat(32), "123456789", "987654321", "111111111", until).is_none());
        let consent = register(&c, &"ab".repeat(32), until).unwrap();
        let cell = consent.cancellation();
        drop(consent);
        assert!(cell.cancelled());
    }

    #[test]
    fn legacy_and_native_admission_cannot_share_an_owner() {
        let now = Instant::now();
        let a = "ab".repeat(32);
        let until = now + Duration::from_secs(5);
        let legacy = ConsentControl::default();
        assert!(legacy.refresh(now, now));
        assert!(!legacy.bind_stage7_control(Arc::new(Cell::new())));
        assert!(legacy.begin(&a, None).unwrap().finish(true, None, None));
        assert!(register(&legacy, &a, until).is_none());

        let native = ConsentControl::default();
        let parent=bind(&native);
        assert!(native.refresh_stage7(&parent,now,now));
        let consent = register(&native, &a, until).unwrap();
        assert!(native.begin(&a, None).is_none());
        drop(consent);
        assert!(native.begin(&a, None).is_none());
    }

    #[test]
    fn wrong_refresh_owner_or_legacy_refresh_retires_native_control() {
        let now=Instant::now();
        for wrong_native in [false,true] {
            let c=ConsentControl::default();
            let parent=bind(&c);
            assert!(c.refresh_stage7(&parent,now,now));
            let result=if wrong_native {
                c.refresh_stage7(&Arc::new(Cell::new()),now,now)
            } else { c.refresh(now,now) };
            assert!(!result);
            assert!(parent.cancelled());
            assert!(c.stopped());
        }
    }

    #[test]
    fn ingress_cancels_without_local_withdrawal_mutex() {
        let c = ConsentControl::default();
        let parent=bind(&c);
        let now = Instant::now();
        assert!(c.refresh_stage7(&parent,now,now));
        let a = "ab".repeat(32);
        let consent = register(&c, &a, now + Duration::from_secs(5)).unwrap();
        let cell = consent.cancellation();
        // Exercise the exact first stage used by public withdrawal while
        // local is unavailable, without timing-sensitive thread sleeps.
        let guard = c.local.lock().unwrap();
        c.stage7.withdraw(&a);
        assert!(cell.cancelled());
        drop(guard);
    }
}
