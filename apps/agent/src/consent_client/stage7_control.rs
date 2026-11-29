//! Isolated v2 client protocol owner. No socket creation, runtime or UI
//! entry point. The future sole verified Outer driver must report actual
//! upgrade, complete raw submission and complete text messages in order.
use super::*;
use crate::stage7_native_owner::{AttachPermit, Cell, Clock, Deadline, Denied};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::signature::{Ed25519KeyPair, KeyPair};
use zeroize::Zeroize;

const PROFILE: &str = "eloneal-consent-probe-v2";
const DOMAIN: &str = "EloneAl-Remote/consent-probe/v2";
const MAX: usize = 2048;
const FRESH: Duration = Duration::from_secs(8);
const TICKET: Duration = Duration::from_secs(3);

fn deny() -> Failure { fatal("stage7 control denied") }

fn dns(host: &str) -> bool {
    !host.is_empty() && host.len() <= 253 &&
        host.parse::<std::net::IpAddr>().is_err() &&
        host.split('.').all(|l| !l.is_empty() && l.len() <= 63 &&
            !l.starts_with('-') && !l.ends_with('-') &&
            l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn decode<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T> {
    if body.is_empty() || body.len() > MAX || std::str::from_utf8(body).is_err() {
        return Err(deny());
    }
    serde_json::from_slice(body).map_err(|_| deny())
}

fn hex32(s: &str) -> Option<[u8;32]> {
    if !valid_request(s) { return None; }
    let nibble = |b: u8| if b.is_ascii_digit() { b-b'0' } else { b-b'a'+10 };
    let mut raw = [0;32];
    for (out, pair) in raw.iter_mut().zip(s.as_bytes().chunks_exact(2)) {
        *out = (nibble(pair[0]) << 4) | nibble(pair[1]);
    }
    (raw != [0;32]).then_some(raw)
}

fn transcript(profile: &str, host: &str, nonce: &str, pk: &str) -> Result<String> {
    let canonical = |text: &str| URL_SAFE_NO_PAD.decode(text).ok().is_some_and(|v|
        text.len() == 43 && v.len() == 32 && v.iter().any(|b| *b != 0) &&
            URL_SAFE_NO_PAD.encode(&v) == text);
    if profile != PROFILE || !dns(host) || !canonical(nonce) || !canonical(pk) {
        return Err(deny());
    }
    Ok(format!("{DOMAIN}\n{host}\n{nonce}\n{pk}"))
}

// Borrow the exact ASCII ticket from the bounded plaintext buffer.
// No independently allocated secret String survives a partial parse.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachAck<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    seq: u64,
    request_id: &'a str,
    result: &'a str,
    ticket: &'a str,
}

fn validate_attach(body: &[u8], seq: u64, request: &str) -> Result<[u8;32]> {
    if body.is_empty() || body.len() > MAX || std::str::from_utf8(body).is_err() {
        return Err(deny());
    }
    let ack: AttachAck<'_> = serde_json::from_slice(body).map_err(|_| deny())?;
    if ack.kind != "probe_attach_ack" || ack.seq != seq ||
        ack.request_id != request || ack.result != "ok" {
        return Err(deny());
    }
    hex32(ack.ticket).ok_or_else(deny)
}

struct Active {
    request: String,
    raw: [u8;32],
    viewer_role: bool,
    cell: Arc<Cell>,
}

enum Command {
    Ordinary(Action),
    Attach(AttachPermit),
}

struct Pending {
    seq: u64,
    sent: Clock,
    until: Deadline,
    command: Command,
    submitted: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase { Upgrade, Challenge, ProofPending, Welcome, Ready, Terminal }

pub(crate) struct TransportTicket {
    secret: [u8;32],
    permit: AttachPermit,
    sent: Clock,
    until: Deadline,
}

impl TransportTicket {
    pub(crate) fn handoff_live(&self,now:Clock)->bool {
        now.elapsed(self.sent).is_ok() && self.until.live(now) && self.permit.live(now)
    }

    pub(crate) fn deadline(&self)->Deadline { self.until }

    pub(crate) fn matches_owner(&self,generation:u64,request:&[u8;32],role:bool,
        cell:&Arc<Cell>,now:Clock)->bool {
        self.handoff_live(now) && self.permit.matches_owner(generation,request,role,cell,now)
    }

    pub(crate) fn take_for(mut self, generation: u64, request: &[u8;32], role: bool,
        cell: &Arc<Cell>, now: Clock) -> crate::stage7_native_owner::Result<[u8;32]> {
        if !self.handoff_live(now) ||
            !self.permit.redeem(generation, request, role, cell, now) {
            return Err(Denied::State);
        }
        Ok(std::mem::take(&mut self.secret))
    }
}
impl Drop for TransportTicket {
    fn drop(&mut self) { self.secret.zeroize(); }
}

pub(crate) struct ControlV2<'a> {
    control: &'a ConsentControl,
    control_cell: Arc<Cell>,
    host: String,
    local: String,
    phase: Phase,
    start: Clock,
    last: Clock,
    run: Deadline,
    proof_until: Deadline,
    routing: Option<Deadline>,
    proof_sent: Option<Clock>,
    next: u64,
    pending: Option<Pending>,
    active: Option<Active>,
    attach_started: bool,
    intent: IntentGate,
    state: LocalState,
}

impl<'a> ControlV2<'a> {
    pub(crate) fn new(control: &'a ConsentControl, control_cell: Arc<Cell>, host: &str, local: &str,
        start: Clock, run: Deadline) -> Result<Self> {
        if control.stopped() || !dns(host) || !valid_id(local) || !run.live(start) {
            return Err(deny());
        }
        let run = run.intersect(Deadline::anchored(start, Duration::from_secs(120))
            .map_err(|_| deny())?);
        let proof_until = Deadline::anchored(start, Duration::from_secs(20))
            .map_err(|_| deny())?.intersect(run);
        if !control.bind_stage7_control(Arc::clone(&control_cell)) { return Err(deny()); }
        Ok(Self { control, control_cell, host: host.to_owned(), local: local.to_owned(),
            phase: Phase::Upgrade, start, last: start, run, proof_until, routing: None,
            proof_sent: None, next: 1, pending: None, active: None,
            attach_started: false, intent: IntentGate::default(), state: LocalState::default() })
    }

    pub(crate) fn fail(&mut self) {
        self.control_cell.cancel();
        self.phase = Phase::Terminal;
        if let Some(a) = &self.active { a.cell.cancel(); }
        self.pending = None;
        self.intent.pending = None;
        self.control.stop();
    }

    fn checked(&mut self, now: Clock) -> Result<()> {
        let pre_auth = self.phase != Phase::Ready;
        if self.phase == Phase::Terminal || self.control.stopped() || self.control_cell.cancelled() ||
            !self.run.live(now) || now.elapsed(self.start).is_err() ||
            now.elapsed(self.last).is_err() ||
            (pre_auth && !self.proof_until.live(now)) ||
            (self.phase == Phase::Upgrade &&
                !now.elapsed(self.start).is_ok_and(|d| d < Duration::from_secs(10))) ||
            (!pre_auth && self.routing.is_none_or(|d| !d.live(now))) ||
            self.pending.as_ref().is_some_and(|p| !p.until.live(now)) {
            self.fail();
            return Err(deny());
        }
        if let Some(Pending {command:Command::Attach(permit), ..}) = &self.pending {
            let eligible = self.active.as_ref().is_some_and(|a|
                self.control.live(&a.request, now.instant) &&
                permit.matches(&a.raw, a.viewer_role, &a.cell, now));
            if !eligible {
                self.fail();
                return Err(deny());
            }
        }
        self.last = now;
        Ok(())
    }

    pub(crate) fn io_check(&mut self, now: Clock) -> Result<()> { self.checked(now) }

    pub(crate) fn local_prompt(&self,now:Clock)->Option<crate::stage7_native_owner::Stage7PromptView>{
        let p=self.state.prompt.as_ref()?;
        if now.instant>=p.deadline{return None;}
        Some(crate::stage7_native_owner::Stage7PromptView{
            request:p.event.request_id.clone(),viewer:p.event.requester_id.clone(),
            host:p.event.target_id.clone(),incoming:p.event.target_id==self.local,
            until:p.deadline,
        })
    }

    // Native snapshot only, never a copied grant. Both the routing
    // deadline and original control anchor come from this exact owner.
    pub(crate) fn pair_bounds(&mut self,cell:&Arc<Cell>,now:Clock)->Result<(Deadline,Clock)>{
        self.checked(now)?;
        let a=self.active.as_ref().ok_or_else(deny)?;
        if !Arc::ptr_eq(&a.cell,cell) || cell.cancelled() ||
            !self.control.live(&a.request,now.instant){return Err(deny());}
        Ok((self.routing.ok_or_else(deny)?,self.start))
    }

    // Only for the sole native control socket's guarded send path.
    pub(crate) fn attach_guard(&self) -> Option<Arc<Cell>> {
        if !matches!(self.pending.as_ref().map(|p| &p.command), Some(Command::Attach(_))) {
            return None;
        }
        self.active.as_ref().map(|a| Arc::clone(&a.cell))
    }

    fn finish<T>(&mut self, result: Result<T>) -> Result<T> {
        if result.is_err() { self.fail(); }
        result
    }

    // Must be called only by the sole verified outer TLS/WebSocket owner
    // after consuming its Upgraded event (not from a challenge/JSON field).
    pub(crate) fn upgraded(&mut self, profile: &str, now: Clock) -> Result<()> {
        let r = (|| {
            self.checked(now)?;
            if self.phase != Phase::Upgrade || profile != PROFILE ||
                now.elapsed(self.start).map_err(|_| deny())? >= Duration::from_secs(10) {
                return Err(deny());
            }
            self.phase = Phase::Challenge;
            Ok(())
        })();
        self.finish(r)
    }

    pub(crate) fn proof(&mut self, body: &[u8], key: &Ed25519KeyPair, now: Clock) -> Result<Vec<u8>> {
        let r = (|| {
            self.checked(now)?;
            if self.phase != Phase::Challenge { return Err(deny()); }
            let ch: super::super::Challenge = decode(body)?;
            if ch.kind != "challenge" || ch.server_identity != self.host { return Err(deny()); }
            let pk = URL_SAFE_NO_PAD.encode(key.public_key().as_ref());
            let text = transcript(PROFILE, &self.host, &ch.nonce, &pk)?;
            let signature = URL_SAFE_NO_PAD.encode(key.sign(text.as_bytes()).as_ref());
            self.phase = Phase::ProofPending;
            self.proof_sent = Some(now);
            Ok(json!({"type":"proof","public_key":pk,"signature":signature}).to_string().into_bytes())
        })();
        self.finish(r)
    }

    // Proof output is not a welcome, nor a grant. Do not call on a
    // staged plaintext write: actual ciphertext must be fully submitted.
    pub(crate) fn proof_submitted(&mut self, now: Clock) -> Result<()> {
        let r = (|| {
            self.checked(now)?;
            if self.phase != Phase::ProofPending { return Err(deny()); }
            self.phase = Phase::Welcome;
            Ok(())
        })();
        self.finish(r)
    }

    pub(crate) fn welcome(&mut self, body: &[u8], now: Clock) -> Result<()> {
        let r = (|| {
            self.checked(now)?;
            if self.phase != Phase::Welcome { return Err(deny()); }
            let msg: super::super::Authenticated = decode(body)?;
            if msg.kind != "authenticated" || msg.device_id != self.local ||
                msg.heartbeat_seconds != 5 { return Err(deny()); }
            let sent = self.proof_sent.take().ok_or_else(deny)?;
            self.refresh(sent, now)?;
            self.phase = Phase::Ready;
            Ok(())
        })();
        self.finish(r)
    }

    fn refresh(&mut self, sent: Clock, now: Clock) -> Result<()> {
        now.elapsed(sent).map_err(|_| deny())?;
        let until = Deadline::anchored(sent, FRESH).map_err(|_| deny())?.intersect(self.run);
        if !until.live(now) || !self.control.refresh_stage7(&self.control_cell,sent.instant, now.instant) {
            return Err(deny());
        }
        self.routing = Some(until);
        Ok(())
    }

    fn begin(&mut self, command: Command, sent: Clock) -> Result<Vec<u8>> {
        self.checked(sent)?;
        if self.phase != Phase::Ready || self.pending.is_some() ||
            self.next == 0 || self.next == u64::MAX { return Err(deny()); }
        let mut until = self.routing.ok_or_else(deny)?;
        let seq = self.next;
        let frame = match &command {
            Command::Ordinary(action) => action.frame(seq)?,
            Command::Attach(permit) => {
                let a = self.active.as_ref().ok_or_else(deny)?;
                if self.attach_started || !self.control.live(&a.request, sent.instant) ||
                    !permit.matches(&a.raw, a.viewer_role, &a.cell, sent) {
                    return Err(deny());
                }
                self.attach_started = true;
                until = until.intersect(permit.deadline())
                    .intersect(Deadline::anchored(sent, TICKET).map_err(|_| deny())?);
                json!({"type":"probe_attach","seq":seq,"request_id":a.request})
            }
        };
        if !until.live(sent) { return Err(deny()); }
        self.next += 1;
        self.pending = Some(Pending { seq, sent, until, command, submitted: false });
        Ok(frame.to_string().into_bytes())
    }

    // Existing local action parser/gate; attach is intentionally absent
    // from IPC. Poll has the validated native cursor, not caller input.
    pub(crate) fn ordinary(&mut self, input: Option<(&str, Instant)>, sent: Clock) -> Result<Vec<u8>> {
        let r = (|| {
            self.checked(sent)?;
            let action = match input {
                None => Action::Poll(self.state.cursor.clone()),
                Some((text, entered)) => {
                    let action = parse_action(text).ok_or_else(deny)?;
                    if matches!(action, Action::Quit) { return Err(deny()); }
                    if entered > sent.instant ||
                        !self.state.allows(&action, entered, sent.instant, &self.local) {
                        return Err(deny());
                    }
                    if let Some(a) = &self.active {
                        a.cell.cancel();
                        self.control.withdraw(&a.request);
                    }
                    action
                }
            };
            self.intent.before_send(&action);
            self.begin(Command::Ordinary(action), sent)
        })();
        self.finish(r)
    }

    pub(crate) fn attach(&mut self, permit: AttachPermit, sent: Clock) -> Result<Vec<u8>> {
        let r = self.begin(Command::Attach(permit), sent);
        self.finish(r)
    }

    pub(crate) fn submitted(&mut self, now: Clock) -> Result<()> {
        let r = (|| {
            self.checked(now)?;
            let p = self.pending.as_mut().ok_or_else(deny)?;
            if p.submitted { return Err(deny()); }
            if let Command::Attach(permit) = &p.command {
                let a = self.active.as_ref().ok_or_else(deny)?;
                if !permit.matches(&a.raw, a.viewer_role, &a.cell, now) {
                    return Err(deny());
                }
            }
            p.submitted = true;
            Ok(())
        })();
        self.finish(r)
    }

    // Ordinary responses go through the exact existing validator and
    // IntentGate. Attach response is separate and NEVER calls refresh.
    pub(crate) fn ack(&mut self, body: &[u8], now: Clock)
        -> Result<(Option<crate::consent_control::Stage7Consent<'a>>, Option<TransportTicket>)> {
        let r = self.ack_inner(body, now);
        self.finish(r)
    }

    fn ack_inner(&mut self, body: &[u8], now: Clock)
        -> Result<(Option<crate::consent_control::Stage7Consent<'a>>, Option<TransportTicket>)> {
        self.checked(now)?;
        let p = self.pending.take().ok_or_else(deny)?;
        if !p.submitted || !p.until.live(now) || now.elapsed(p.sent).is_err() {
            return Err(deny());
        }
        match p.command {
            Command::Attach(permit) => {
                let a = self.active.as_ref().ok_or_else(deny)?;
                if !self.control.live(&a.request, now.instant) ||
                    !permit.matches(&a.raw, a.viewer_role, &a.cell, now) {
                    return Err(deny());
                }
                let secret = validate_attach(body, p.seq, &a.request)?;
                Ok((None, Some(TransportTicket { secret, permit, sent:p.sent, until:p.until })))
            }
            Command::Ordinary(action) => {
                let ack: Ack = decode(body)?;
                validate_ack(&ack, p.seq, &action, &self.local)?;
                self.intent.record_ack(&action, &ack, self.state.prompt.as_ref(),
                    &self.local, p.sent.instant, now.instant)?;
                let changed = self.state.observe_with_reporting(ack, p.sent.instant,
                    now.instant, &self.local, false)?;
                // Apply all terminal events before any positive guard.
                for event in changed.iter().filter(|e| e.state != State::Accepted) {
                    self.intent.observe_terminal(event);
                    self.control.withdraw(&event.request_id);
                }
                self.refresh(p.sent, now)?;
                let mut consent = None;
                for event in changed.iter().filter(|e| e.state == State::Accepted) {
                    if self.active.is_some() || consent.is_some() ||
                        !self.state.active.as_ref().is_some_and(|(e,_)| e == event) {
                        return Err(deny());
                    }
                    let raw = hex32(&event.request_id).ok_or_else(deny)?;
                    let guard = self.intent.consume_stage7(event, &self.local,
                        now.instant, self.control)?;
                    self.active = Some(Active { request: event.request_id.clone(),
                        raw, viewer_role: event.requester_id == self.local,
                        cell: guard.cancellation() });
                    consent = Some(guard);
                }
                Ok((consent, None))
            }
        }
    }
}
impl Drop for ControlV2<'_> {
    fn drop(&mut self) { self.fail(); }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clock(base: Instant, ms: u64) -> Clock {
        Clock { instant: base + Duration::from_millis(ms), biased: 1_000_000 + ms*10_000 }
    }
    fn key() -> Ed25519KeyPair {
        let seed: [u8;32] = std::array::from_fn(|i| i as u8);
        Ed25519KeyPair::from_seed_unchecked(&seed).unwrap()
    }
    fn challenge() -> Vec<u8> {
        json!({"type":"challenge","server_identity":"relay.test",
            "nonce":"ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"}).to_string().into_bytes()
    }
    const WELCOME: &[u8] = br#"{"type":"authenticated","device_id":"123456789","heartbeat_seconds":5}"#;

    fn new<'a>(c: &'a ConsentControl, at: Clock) -> ControlV2<'a> {
        ControlV2::new(c,Arc::new(Cell::new()),"relay.test","123456789",at,
            Deadline::anchored(at,Duration::from_secs(120)).unwrap()).unwrap()
    }

    #[test]
    fn exact_v2_pop_vector_and_domain() {
        let c = ConsentControl::default();
        let now = clock(Instant::now(),0);
        let mut s = new(&c,now);
        s.upgraded(PROFILE,now).unwrap();
        let proof = s.proof(&challenge(),&key(),now).unwrap();
        let value: Value = serde_json::from_slice(&proof).unwrap();
        assert_eq!(value["public_key"],"A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg");
        assert_eq!(value["signature"],"wRc2FWwBqyIe8toOB6UknHoMYEQm9Lej7SzdDFb1OsFf8wEkeLKm6adctOWY8NbdQ9jhoFRrRRoDWNU_4QNMBg");
        let nonce = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";
        let pk = value["public_key"].as_str().unwrap();
        let t = transcript(PROFILE,"relay.test",nonce,pk).unwrap();
        assert_eq!(t.len(),130);
        for p in ["", "eloneal-consent-v1","eloneal-link-v1"] {
            assert!(transcript(p,"relay.test",nonce,pk).is_err());
        }
        assert!(transcript(PROFILE,"relay.test\n",nonce,pk).is_err());
        assert!(transcript(PROFILE,"relay.test",&format!("{nonce}="),pk).is_err());
    }

    #[test]
    fn welcome_requires_actual_proof_completion_and_exact_device() {
        let now = clock(Instant::now(),0);
        for early in [true,false] {
            let c = ConsentControl::default();
            let mut s = new(&c,now);
            s.upgraded(PROFILE,now).unwrap();
            s.proof(&challenge(),&key(),now).unwrap();
            if !early { s.proof_submitted(now).unwrap(); }
            let body = if early { WELCOME } else { br#"{"type":"authenticated","device_id":"987654321","heartbeat_seconds":5}"# };
            assert!(s.welcome(body,now).is_err());
            assert!(c.stopped());
        }
    }

    #[test]
    fn repeated_or_malformed_challenge_is_terminal() {
        let now = clock(Instant::now(),0);
        let c = ConsentControl::default();
        let mut s = new(&c,now);
        s.upgraded(PROFILE,now).unwrap();
        s.proof(&challenge(),&key(),now).unwrap();
        assert!(s.proof(&challenge(),&key(),now).is_err());
        assert!(s.proof_submitted(now).is_err());
        let c = ConsentControl::default();
        let mut s = new(&c,now);
        s.upgraded(PROFILE,now).unwrap();
        assert!(s.proof(br#"{"type":"challenge","type":"challenge","server_identity":"relay.test","nonce":"x"}"#,&key(),now).is_err());
    }

    fn attach_body(seq: u64, request: &str, ticket: &str) -> Vec<u8> {
        json!({"type":"probe_attach_ack","seq":seq,"request_id":request,"result":"ok","ticket":ticket}).to_string().into_bytes()
    }

    #[test]
    fn strict_attach_ack_correlation() {
        let a = "ab".repeat(32);
        let b = "cd".repeat(32);
        assert_eq!(validate_attach(&attach_body(3,&a,&b),3,&a).unwrap(),[0xcd;32]);
        for bad in ["", &"00".repeat(32), &"AB".repeat(32), &"a".repeat(63)] {
            assert!(validate_attach(&attach_body(3,&a,bad),3,&a).is_err());
        }
        assert!(validate_attach(&attach_body(4,&a,&b),3,&a).is_err());
        assert!(validate_attach(&attach_body(3,&b,&b),3,&a).is_err());
        let mut value: Value = serde_json::from_slice(&attach_body(3,&a,&b)).unwrap();
        value["result"] = json!("rejected");
        value["ticket"] = json!("");
        assert!(validate_attach(value.to_string().as_bytes(),3,&a).is_err());
        value["result"] = json!("ok");
        value["ticket"] = json!(b);
        value["pending"] = Value::Null;
        assert!(validate_attach(value.to_string().as_bytes(),3,&a).is_err());
        let duplicate = format!(r#"{{"type":"probe_attach_ack","seq":3,"seq":3,"request_id":"{a}","result":"ok","ticket":"{}"}}"#,"cd".repeat(32));
        assert!(validate_attach(duplicate.as_bytes(),3,&a).is_err());
    }

    fn ready<'a>(c: &'a ConsentControl, now: Clock) -> ControlV2<'a> {
        let mut s = new(c,now);
        s.upgraded(PROFILE,now).unwrap();
        s.proof(&challenge(),&key(),now).unwrap();
        s.proof_submitted(now).unwrap();
        s.welcome(WELCOME,now).unwrap();
        s
    }
    const POLL_ACK: &[u8] = br#"{"type":"ack","seq":1,"result":"ok","request_id":"","pending":null,"terminal":[],"next_after":""}"#;

    #[test]
    fn ordinary_ack_needs_exact_sequence_and_submission() {
        let base = Instant::now();
        let now = clock(base,0);
        let c = ConsentControl::default();
        let mut s = ready(&c,now);
        assert!(s.ordinary(None,clock(base,1000)).is_ok());
        assert!(s.ack(POLL_ACK,clock(base,1001)).is_err());
        assert!(c.stopped());
        let c = ConsentControl::default();
        let mut s = ready(&c,now);
        s.ordinary(None,clock(base,1000)).unwrap();
        s.submitted(clock(base,1001)).unwrap();
        assert!(s.ack(POLL_ACK,clock(base,1002)).is_ok());
        assert!(s.ack(POLL_ACK,clock(base,1003)).is_err());
    }

    // Synthetic application messages through the actual native state
    // machine, not an assertion of network/Authority test evidence.
    fn accepted<'a>(s: &mut ControlV2<'a>, base: Instant)
        -> crate::consent_control::Stage7Consent<'a> {
        let request = "ab".repeat(32);
        s.ordinary(Some(("request 987654321",base)),clock(base,1000)).unwrap();
        s.submitted(clock(base,1001)).unwrap();
        let ack = json!({"type":"ack","seq":1,"result":"ok","request_id":request,
            "pending":null,"next_after":"","terminal":[{"request_id":request,
            "requester_id":"123456789","target_id":"987654321",
            "state":"accepted","remaining_ms":0}]});
        s.ack(ack.to_string().as_bytes(),clock(base,1002)).unwrap().0.unwrap()
    }

    #[test]
    fn attach_is_one_use_and_does_not_refresh_routing() {
        let base = Instant::now();
        let c = ConsentControl::default();
        let mut s = ready(&c,clock(base,0));
        let consent = accepted(&mut s,base);
        let cell = consent.cancellation();
        let now = clock(base,1500);
        let permit = AttachPermit::synthetic([0xab;32],true,7,Arc::clone(&cell),now);
        let cmd = s.attach(permit,now).unwrap();
        let v: Value = serde_json::from_slice(&cmd).unwrap();
        assert_eq!(v["type"],"probe_attach");
        assert_eq!(v["seq"],2);
        s.submitted(clock(base,1501)).unwrap();
        let body = attach_body(2,&"ab".repeat(32),&"cd".repeat(32));
        let ticket = s.ack(&body,clock(base,1502)).unwrap().1.unwrap();
        assert!(s.routing.unwrap().live(clock(base,8999)));
        assert!(!s.routing.unwrap().live(clock(base,9000)));
        assert_eq!(ticket.take_for(7,&[0xab;32],true,&cell,clock(base,1503)).unwrap(),[0xcd;32]);
        assert!(!cell.cancelled());
        assert!(s.ack(&body,clock(base,1504)).is_err());
        assert!(cell.cancelled());
    }

    #[test]
    fn attach_wrong_owner_or_withdrawal_discards_ticket() {
        for cancel_before_ack in [false,true] {
            let base = Instant::now();
            let c = ConsentControl::default();
            let mut s = ready(&c,clock(base,0));
            let consent = accepted(&mut s,base);
            let cell = consent.cancellation();
            let now = clock(base,1500);
            let permit = AttachPermit::synthetic([0xab;32],true,7,Arc::clone(&cell),now);
            s.attach(permit,now).unwrap();
            s.submitted(clock(base,1501)).unwrap();
            let body = attach_body(2,&"ab".repeat(32),&"cd".repeat(32));
            if cancel_before_ack {
                c.withdraw(&"ab".repeat(32));
                assert!(s.ack(&body,clock(base,1502)).is_err());
            } else {
                let ticket = s.ack(&body,clock(base,1502)).unwrap().1.unwrap();
                assert!(ticket.take_for(8,&[0xab;32],true,&cell,clock(base,1503)).is_err());
            }
            assert!(cell.cancelled());
        }
    }

    #[test]
    fn deadlines_are_strict_and_no_fallback() {
        let base = Instant::now();
        let c = ConsentControl::default();
        let mut s = new(&c,clock(base,0));
        assert!(s.upgraded(PROFILE,clock(base,10000)).is_err());
        let c = ConsentControl::default();
        let mut s = new(&c,clock(base,0));
        assert!(s.upgraded("eloneal-consent-v1",clock(base,0)).is_err());
        let c = ConsentControl::default();
        let mut s = ready(&c,clock(base,0));
        assert!(s.ordinary(None,clock(base,8000)).is_err());
    }
}
