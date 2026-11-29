//! Pure application-state laboratory model. TLS observations and time are
//! supplied by unit tests here; the real TLS/FIFO driver must own them later.

use super::*;
use std::sync::Arc;

mod driver;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Initiator,
    Target,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Tls,
    OfferOut,
    WaitOffer,
    ChallengeOut,
    WaitChallenge,
    WaitLocal,
    ConfirmOut,
    WaitConfirm,
    WaitDecision,
    AcceptOut,
    DeclineOut,
    ReceiptOut,
    WaitReceipt,
    CompleteOut,
    WaitComplete,
    WaitPeerClose,
    CloseOut,
    Terminal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fact {
    LocalAccept,
    LocalDecline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    DiagnosticCompleteLocal,
    Declined,
    Aborted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutputStatus {
    NotScheduled,
    Incomplete,
    Accepted,
}

#[derive(Clone, Copy)]
struct Tick {
    ms: u64,
    stop: bool,
    revoke: bool,
}

impl Tick {
    fn at(ms: u64) -> Self {
        Self {
            ms,
            stop: false,
            revoke: false,
        }
    }
}

// No integer supplied by a peer identifies a prompt. Identity is unique
// to the local prompt allocation, retained while any decision exists.
mod local {
    use super::{Arc, Role, CONTEXT_LEN};

    struct Identity {
        role: Role,
        context: [u8; CONTEXT_LEN],
    }

    pub(super) struct Prompt(Arc<Identity>);

    pub(super) struct Decision {
        prompt: Arc<Identity>,
        accept: bool,
    }

    impl Prompt {
        pub(super) fn new(role: Role, context: [u8; CONTEXT_LEN]) -> Self {
            Self(Arc::new(Identity { role, context }))
        }

        // Only the synthetic local adapter invokes this; no wire decoder
        // calls it. A future real adapter must enforce equivalent ownership.
        pub(super) fn choose(&self, accept: bool) -> Decision {
            Decision {
                prompt: self.0.clone(),
                accept,
            }
        }

        pub(super) fn matches(
            &self,
            decision: &Decision,
            role: Role,
            context: &[u8; CONTEXT_LEN],
        ) -> bool {
            Arc::ptr_eq(&self.0, &decision.prompt)
                && self.0.role == role
                && &self.0.context == context
        }
    }

    impl Decision {
        pub(super) fn accepts(&self) -> bool {
            self.accept
        }
    }
}

struct Pending {
    bytes: [u8; CONTEXT_LEN + 3],
    len: usize,
    offset: usize,
    close: bool,
    alert_queued: bool,
}

impl Pending {
    fn frame(kind: Kind, body: &[u8], close: bool) -> LabResult<Self> {
        kind.validate_body(body)?;
        let mut bytes = [0; CONTEXT_LEN + 3];
        let len = 3 + body.len();
        bytes[..3].copy_from_slice(&kind.header());
        bytes[3..len].copy_from_slice(body);
        Ok(Self {
            bytes,
            len,
            offset: 0,
            close,
            alert_queued: false,
        })
    }

    fn close_only() -> Self {
        Self {
            bytes: [0; CONTEXT_LEN + 3],
            len: 0,
            offset: 0,
            close: true,
            alert_queued: false,
        }
    }
}

// Bounded first-failure observation, without retaining wire data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RejectReason {
    Identity,
    TlsPolicy,
    TlsProcessing,
    Framing,
    Tail,
    PlaintextCap,
    Context,
    Nonce,
    UnexpectedClose,
    UnexpectedPhase,
    Truncated,
    Eof,
    Deadline,
    Stop,
    Revoked,
    Clock,
    Cut,
    StepBudget,
    GlobalBudget,
    WireBudget,
    TransportRead,
    TransportWrite,
    Other,
}

struct Attempt {
    lease: Option<Arc<()>>,
    role: Role,
    phase: Phase,
    binding: Binding,
    offer: Option<Offer>,
    context: Option<Context>,
    decoder: Option<Decoder>,
    pending: Option<Pending>,
    prompt: Option<local::Prompt>,
    fact: Option<Fact>,
    peer_declined: bool,
    output: OutputStatus,
    outcome: Option<Outcome>,
    rejection: Option<(Phase, RejectReason)>,
    terminal_phase: Option<Phase>,
    prompt_publications: u8,
    identity_verified: bool,
    last_ms: u64,
    deadline: u64,
}

// Synthetic single-owner admission, not a production concurrency claim.
#[derive(Default)]
struct AttemptSlot {
    active: Option<Arc<()>>,
}

impl AttemptSlot {
    fn begin(&mut self, role: Role, binding: Binding, now: u64) -> LabResult<Attempt> {
        if self.active.is_some() {
            return Err(Rejected);
        }
        let mut attempt = Attempt::new(role, binding, now)?;
        let lease = Arc::new(());
        attempt.lease = Some(lease.clone());
        self.active = Some(lease);
        Ok(attempt)
    }

    fn release(&mut self, attempt: &Attempt) -> LabResult<()> {
        if attempt.outcome.is_none()
            || !self
                .active
                .as_ref()
                .zip(attempt.lease.as_ref())
                .is_some_and(|(active, lease)| Arc::ptr_eq(active, lease))
        {
            return Err(Rejected);
        }
        self.active = None;
        Ok(())
    }
}

impl Attempt {
    fn new(role: Role, binding: Binding, now: u64) -> LabResult<Self> {
        Ok(Self {
            lease: None,
            role,
            phase: Phase::Tls,
            binding,
            offer: None,
            context: None,
            decoder: None,
            pending: None,
            prompt: None,
            fact: None,
            peer_declined: false,
            output: OutputStatus::NotScheduled,
            outcome: None,
            rejection: None,
            terminal_phase: None,
            prompt_publications: 0,
            identity_verified: false,
            last_ms: now,
            deadline: now.checked_add(30_000).ok_or(Rejected)?,
        })
    }

    fn finish(&mut self, outcome: Outcome) {
        if self.outcome.is_none() {
            self.terminal_phase = Some(self.phase);
            self.phase = Phase::Terminal;
            self.outcome = Some(outcome);
            self.prompt = None;
            self.pending = None;
            self.decoder = None;
        }
    }

    fn abort(&mut self, reason: RejectReason) {
        if self.outcome.is_none() {
            self.rejection = Some((self.phase, reason));
            self.finish(Outcome::Aborted);
        }
    }

    fn fail_with<T>(&mut self, reason: RejectReason) -> LabResult<T> {
        self.abort(reason);
        Err(Rejected)
    }

    fn fail<T>(&mut self) -> LabResult<T> {
        self.fail_with(RejectReason::Other)
    }

    fn check(&mut self, tick: Tick) -> LabResult<()> {
        if self.outcome.is_some() {
            return Err(Rejected);
        }
        if tick.stop {
            return self.fail_with(RejectReason::Stop);
        }
        if tick.revoke {
            return self.fail_with(RejectReason::Revoked);
        }
        if tick.ms < self.last_ms {
            return self.fail_with(RejectReason::Clock);
        }
        if tick.ms >= self.deadline {
            return self.fail_with(RejectReason::Deadline);
        }
        self.last_ms = tick.ms;
        Ok(())
    }

    fn receive(&mut self, phase: Phase, kind: Kind) {
        self.phase = phase;
        self.decoder = Some(Decoder::new(kind));
    }

    fn send(&mut self, phase: Phase, pending: Pending) {
        self.phase = phase;
        self.decoder = None;
        self.pending = Some(pending);
        self.output = OutputStatus::Incomplete;
    }

    fn publish_prompt(&mut self) -> LabResult<()> {
        if self.prompt_publications != 0 {
            return Err(Rejected);
        }
        let context = self.context.as_ref().ok_or(Rejected)?;
        self.prompt = Some(local::Prompt::new(self.role, context.0));
        self.prompt_publications = 1;
        self.decoder = None;
        self.phase = Phase::WaitLocal;
        Ok(())
    }

    // Caller MUST establish actual TLS, policy and local-flight acceptance.
    // In this pure model the event is synthetic, never taken from wire data.
    fn tls_ready(&mut self, tick: Tick, nonce: LabResult<[u8; 32]>) -> LabResult<()> {
        self.check(tick)?;
        if self.phase != Phase::Tls {
            return self.fail();
        }
        let Some(deadline) = tick.ms.checked_add(60_000) else {
            return self.fail();
        };
        self.deadline = deadline;
        if self.role == Role::Initiator {
            let Ok(offer) = nonce.and_then(|n| self.binding.offer(n)) else {
                return self.fail_with(RejectReason::Nonce);
            };
            let pending = Pending::frame(Kind::Offer, &offer.0, false)?;
            self.offer = Some(offer);
            self.send(Phase::OfferOut, pending);
        } else {
            self.receive(Phase::WaitOffer, Kind::Offer);
        }
        Ok(())
    }

    // One successful TLS processing batch, after draining ALL plaintext.
    // A failed TLS batch or malformed/tail/close input aborts before a prompt
    // or transition is published. Individual slices model fragmented reads.
    fn batch(
        &mut self,
        tick: Tick,
        parts: &[&[u8]],
        peer_close: bool,
        tls_ok: bool,
        nonce: LabResult<[u8; 32]>,
    ) -> LabResult<()> {
        self.check(tick)?;
        if !tls_ok {
            return self.fail_with(RejectReason::TlsProcessing);
        }
        if self.role == Role::Target && peer_close && self.phase != Phase::WaitPeerClose {
            return self.fail_with(RejectReason::UnexpectedClose);
        }
        if self.phase == Phase::WaitPeerClose {
            if parts.iter().any(|part| !part.is_empty()) {
                return self.fail_with(RejectReason::Tail);
            }
            if peer_close {
                if self.role == Role::Initiator {
                    self.send(Phase::CloseOut, Pending::close_only());
                } else {
                    self.finish(Outcome::DiagnosticCompleteLocal);
                }
            }
            return Ok(());
        }
        let Some(decoder) = self.decoder.as_mut() else {
            if peer_close || parts.iter().any(|part| !part.is_empty()) {
                return self.fail_with(RejectReason::UnexpectedPhase);
            }
            return Ok(());
        };
        for part in parts {
            if let Err(error) = decoder.feed(part) {
                let reason = match error {
                    FrameError::Malformed => RejectReason::Framing,
                    FrameError::Tail => RejectReason::Tail,
                };
                return self.fail_with(reason);
            }
        }
        let Ok(body) = decoder.finish() else {
            return if peer_close {
                self.fail_with(RejectReason::Truncated)
            } else {
                Ok(())
            };
        };
        let mut frame = [0; CONTEXT_LEN];
        let len = body.len();
        frame[..len].copy_from_slice(body);
        let body = &frame[..len];
        if peer_close
            && !matches!(self.phase, Phase::WaitComplete)
            && !(self.phase == Phase::WaitDecision && body == [0])
        {
            return self.fail_with(RejectReason::UnexpectedClose);
        }
        if let Err(reason) = self.valid_frame(body, peer_close, nonce) {
            return self.fail_with(reason);
        }
        Ok(())
    }

    fn valid_frame(
        &mut self,
        body: &[u8],
        peer_close: bool,
        nonce: LabResult<[u8; 32]>,
    ) -> Result<(), RejectReason> {
        match self.phase {
            Phase::WaitOffer => {
                let offer = self
                    .binding
                    .accept_offer(body)
                    .map_err(|_| RejectReason::Context)?;
                let context = offer
                    .challenge(nonce.map_err(|_| RejectReason::Nonce)?)
                    .map_err(|_| RejectReason::Nonce)?;
                let pending = Pending::frame(Kind::Challenge, &context.0, false)
                    .map_err(|_| RejectReason::Other)?;
                self.context = Some(context);
                self.send(Phase::ChallengeOut, pending);
            }
            Phase::WaitChallenge => {
                let context = self
                    .offer
                    .as_ref()
                    .ok_or(RejectReason::Other)?
                    .accept_challenge(body)
                    .map_err(|_| RejectReason::Context)?;
                self.offer = None;
                self.context = Some(context);
                self.publish_prompt().map_err(|_| RejectReason::Other)?;
            }
            Phase::WaitConfirm => {
                self.context
                    .as_ref()
                    .ok_or(RejectReason::Other)?
                    .verify(body)
                    .map_err(|_| RejectReason::Context)?;
                self.publish_prompt().map_err(|_| RejectReason::Other)?;
            }
            Phase::WaitDecision => {
                if body == [0] {
                    // Keep accepted local decision separate from peer decline.
                    self.peer_declined = true;
                    self.finish(Outcome::Declined);
                } else if body == [1] {
                    let context = self.context.as_ref().ok_or(RejectReason::Other)?;
                    let pending = Pending::frame(Kind::Receipt, &context.0, false)
                        .map_err(|_| RejectReason::Other)?;
                    self.send(Phase::ReceiptOut, pending);
                } else {
                    return Err(RejectReason::UnexpectedPhase);
                }
            }
            Phase::WaitReceipt => {
                let context = self.context.as_ref().ok_or(RejectReason::Other)?;
                context.verify(body).map_err(|_| RejectReason::Context)?;
                let pending = Pending::frame(Kind::Complete, &context.0, true)
                    .map_err(|_| RejectReason::Other)?;
                self.send(Phase::CompleteOut, pending);
            }
            Phase::WaitComplete => {
                self.context
                    .as_ref()
                    .ok_or(RejectReason::Other)?
                    .verify(body)
                    .map_err(|_| RejectReason::Context)?;
                self.decoder = None;
                if peer_close {
                    self.send(Phase::CloseOut, Pending::close_only());
                } else {
                    self.phase = Phase::WaitPeerClose;
                }
            }
            _ => return Err(RejectReason::UnexpectedPhase),
        }
        Ok(())
    }

    fn decide(&mut self, tick: Tick, decision: local::Decision) -> LabResult<()> {
        self.check(tick)?;
        // Stale, wrong-role, duplicate or pre-prompt decisions do not advance.
        if self.phase != Phase::WaitLocal || self.fact.is_some() {
            return Err(Rejected);
        }
        let context = self.context.as_ref().ok_or(Rejected)?;
        if !self
            .prompt
            .as_ref()
            .is_some_and(|p| p.matches(&decision, self.role, &context.0))
        {
            return Err(Rejected);
        }
        let accept = decision.accepts();
        self.prompt = None;
        self.fact = Some(if accept {
            Fact::LocalAccept
        } else {
            Fact::LocalDecline
        });
        match (self.role, accept) {
            (Role::Initiator, false) => self.finish(Outcome::Declined),
            (Role::Initiator, true) => {
                let pending = Pending::frame(Kind::Confirm, &context.0, false)?;
                self.send(Phase::ConfirmOut, pending);
            }
            (Role::Target, true) => {
                self.send(
                    Phase::AcceptOut,
                    Pending::frame(Kind::Decision, &[1], false)?,
                );
            }
            (Role::Target, false) => {
                self.send(
                    Phase::DeclineOut,
                    Pending::frame(Kind::Decision, &[0], true)?,
                );
            }
        }
        Ok(())
    }

    fn remaining(&self) -> LabResult<&[u8]> {
        let pending = self.pending.as_ref().ok_or(Rejected)?;
        Ok(&pending.bytes[pending.offset..pending.len])
    }

    // Report bytes actually accepted by TLS's plaintext writer.
    // A nonempty zero write is fatal; WouldBlock is not reported as zero.
    fn written(&mut self, tick: Tick, n: usize) -> LabResult<()> {
        self.check(tick)?;
        let Some(pending) = self.pending.as_mut() else {
            return self.fail();
        };
        if n == 0 || n > pending.len - pending.offset {
            return self.fail();
        }
        pending.offset += n;
        Ok(())
    }

    // Report that TLS actually queued its close_notify, exactly once.
    fn alert_queued(&mut self, tick: Tick) -> LabResult<()> {
        self.check(tick)?;
        let Some(pending) = self.pending.as_mut() else {
            return self.fail();
        };
        if !pending.close || pending.alert_queued || pending.offset != pending.len {
            return self.fail();
        }
        pending.alert_queued = true;
        Ok(())
    }

    // True means no TLS output remains unaccepted by the pump.
    fn flushed(&mut self, tick: Tick, tls_empty: bool) -> LabResult<()> {
        self.check(tick)?;
        let Some(pending) = self.pending.as_ref() else {
            return self.fail();
        };
        if !tls_empty || pending.offset != pending.len || (pending.close && !pending.alert_queued) {
            return Ok(());
        }
        self.pending = None;
        self.output = OutputStatus::Accepted;
        match self.phase {
            Phase::OfferOut => self.receive(Phase::WaitChallenge, Kind::Challenge),
            Phase::ChallengeOut => self.receive(Phase::WaitConfirm, Kind::Confirm),
            Phase::ConfirmOut => self.receive(Phase::WaitDecision, Kind::Decision),
            Phase::AcceptOut => self.receive(Phase::WaitReceipt, Kind::Receipt),
            Phase::ReceiptOut => self.receive(Phase::WaitComplete, Kind::Complete),
            Phase::CompleteOut => self.phase = Phase::WaitPeerClose,
            Phase::DeclineOut => self.finish(Outcome::Declined),
            Phase::CloseOut => self.finish(Outcome::DiagnosticCompleteLocal),
            _ => return self.fail(),
        }
        Ok(())
    }

    fn raw_eof(&mut self, tick: Tick) -> LabResult<()> {
        self.check(tick)?;
        self.fail_with(RejectReason::Eof)
    }
}

// Deterministic synthetic inputs; these never claim actual TLS output.
fn tick() -> Tick {
    Tick::at(1)
}

fn pair() -> (Attempt, Attempt) {
    let mut a = Attempt::new(Role::Initiator, binding(), 0).unwrap();
    let mut b = Attempt::new(Role::Target, binding(), 0).unwrap();
    a.tls_ready(tick(), Ok([0x66; 32])).unwrap();
    b.tls_ready(tick(), Err(Rejected)).unwrap();
    (a, b)
}

fn flush(from: &mut Attempt) -> Vec<u8> {
    let body = from.remaining().unwrap().to_vec();
    if !body.is_empty() {
        from.written(tick(), body.len()).unwrap();
    }
    if from.pending.as_ref().unwrap().close {
        from.alert_queued(tick()).unwrap();
    }
    from.flushed(tick(), true).unwrap();
    body
}

fn deliver(from: &mut Attempt, to: &mut Attempt) {
    let bytes = flush(from);
    to.batch(tick(), &[&bytes], false, true, Ok([0x77; 32]))
        .unwrap();
}

fn choose(attempt: &mut Attempt, accept: bool) {
    let decision = attempt.prompt.as_ref().unwrap().choose(accept);
    attempt.decide(tick(), decision).unwrap();
}

fn at_target_prompt() -> (Attempt, Attempt) {
    let (mut a, mut b) = pair();
    deliver(&mut a, &mut b);
    deliver(&mut b, &mut a);
    choose(&mut a, true);
    deliver(&mut a, &mut b);
    (a, b)
}

fn at_receipt() -> (Attempt, Attempt) {
    let (mut a, mut b) = at_target_prompt();
    choose(&mut b, true);
    deliver(&mut b, &mut a);
    (a, b)
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn positive_exchange_requires_both_decisions_and_orderly_close() {
    for same_batch in [false, true] {
        let (mut a, mut b) = at_receipt();
        assert_eq!(a.fact, Some(Fact::LocalAccept));
        assert_eq!(b.fact, Some(Fact::LocalAccept));
        deliver(&mut a, &mut b);
        assert_eq!(a.phase, Phase::WaitComplete);
        let complete = flush(&mut b);
        assert_eq!(b.phase, Phase::WaitPeerClose);
        a.batch(tick(), &[&complete], same_batch, true, Err(Rejected))
            .unwrap();
        if !same_batch {
            assert_eq!(a.phase, Phase::WaitPeerClose);
            a.batch(tick(), &[], true, true, Err(Rejected)).unwrap();
        }
        assert_eq!(a.phase, Phase::CloseOut);
        assert_eq!(a.outcome, None);
        assert_eq!(b.outcome, None);
        assert!(flush(&mut a).is_empty());
        assert_eq!(a.outcome, Some(Outcome::DiagnosticCompleteLocal));
        b.batch(tick(), &[], true, true, Err(Rejected)).unwrap();
        assert_eq!(b.outcome, Some(Outcome::DiagnosticCompleteLocal));
        assert!(b.raw_eof(tick()).is_err());
        assert_eq!(b.outcome, Some(Outcome::DiagnosticCompleteLocal));
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn target_rejects_receipt_plus_close_and_close_during_output() {
    for early in [true, false] {
        let (mut a, mut b) = at_receipt();
        let receipt = flush(&mut a);
        if !early {
            b.batch(tick(), &[&receipt], false, true, Err(Rejected))
                .unwrap();
            assert_eq!(b.phase, Phase::CompleteOut);
        }
        let parts: &[&[u8]] = if early { &[&receipt] } else { &[] };
        assert!(b.batch(tick(), parts, true, true, Err(Rejected)).is_err());
        assert_eq!(b.outcome, Some(Outcome::Aborted));
        assert!(b.pending.is_none());
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn both_local_declines_and_peer_decline_are_not_success() {
    let (mut a, mut b) = pair();
    deliver(&mut a, &mut b);
    deliver(&mut b, &mut a);
    choose(&mut a, false);
    assert_eq!(a.fact, Some(Fact::LocalDecline));
    assert_eq!(a.outcome, Some(Outcome::Declined));
    assert!(a.pending.is_none());

    for close in [false, true] {
        let (mut a, mut b) = at_target_prompt();
        choose(&mut b, false);
        assert_eq!(b.outcome, None);
        let decline = flush(&mut b);
        assert_eq!(b.fact, Some(Fact::LocalDecline));
        assert_eq!(b.outcome, Some(Outcome::Declined));
        a.batch(tick(), &[&decline], close, true, Err(Rejected))
            .unwrap();
        assert_eq!(a.outcome, Some(Outcome::Declined));
        assert_eq!(a.fact, Some(Fact::LocalAccept));
        assert!(a.peer_declined);
        assert!(a.pending.is_none());
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn stale_decisions_and_stop_precedence() {
    let (mut a, mut b) = pair();
    deliver(&mut a, &mut b);
    deliver(&mut b, &mut a);
    let stale = a.prompt.as_ref().unwrap().choose(true);
    let duplicate = a.prompt.as_ref().unwrap().choose(true);
    choose(&mut a, true);
    assert!(a.decide(tick(), duplicate).is_err());
    assert_eq!(a.phase, Phase::ConfirmOut);
    deliver(&mut a, &mut b);
    assert!(b.decide(tick(), stale).is_err());
    assert_eq!(b.phase, Phase::WaitLocal);
    assert_eq!(b.fact, None);
    let decision = b.prompt.as_ref().unwrap().choose(true);
    assert!(b
        .decide(
            Tick {
                stop: true,
                ..tick()
            },
            decision
        )
        .is_err());
    assert_eq!(b.outcome, Some(Outcome::Aborted));
    assert_eq!(b.fact, None);
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn batch_tail_failure_and_premature_plaintext_suppress_prompt() {
    for tls_ok in [false, true] {
        let (mut a, mut b) = pair();
        deliver(&mut a, &mut b);
        let challenge = flush(&mut b);
        let parts: &[&[u8]] = if tls_ok {
            &[&challenge, &[0]]
        } else {
            &[&challenge]
        };
        assert!(a
            .batch(tick(), parts, false, tls_ok, Err(Rejected))
            .is_err());
        assert!(a.prompt.is_none());
        assert_eq!(a.outcome, Some(Outcome::Aborted));
    }
    let (mut a, _) = pair();
    assert!(a
        .batch(tick(), &[b"x"], false, true, Err(Rejected))
        .is_err());
    assert_eq!(a.outcome, Some(Outcome::Aborted));
    let (mut a, mut b) = pair();
    deliver(&mut a, &mut b);
    deliver(&mut b, &mut a);
    assert!(a
        .batch(tick(), &[b"x"], false, true, Err(Rejected))
        .is_err());
    assert_eq!(a.outcome, Some(Outcome::Aborted));
    assert!(a.prompt.is_none());
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn partial_output_must_finish_before_alert_and_transition() {
    let (mut a, mut b) = at_receipt();
    deliver(&mut a, &mut b);
    let len = b.remaining().unwrap().len();
    b.written(tick(), len - 1).unwrap();
    b.flushed(tick(), true).unwrap();
    assert_eq!(b.phase, Phase::CompleteOut);
    b.written(tick(), 1).unwrap();
    b.flushed(tick(), true).unwrap();
    assert_eq!(b.phase, Phase::CompleteOut);
    b.alert_queued(tick()).unwrap();
    b.flushed(tick(), false).unwrap();
    assert_eq!(b.phase, Phase::CompleteOut);
    b.flushed(tick(), true).unwrap();
    assert_eq!(b.phase, Phase::WaitPeerClose);

    let (mut a, mut b) = at_receipt();
    deliver(&mut a, &mut b);
    assert!(b.alert_queued(tick()).is_err());
    assert_eq!(b.outcome, Some(Outcome::Aborted));
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn deadlines_revocation_raw_eof_and_decline_fact_survive_abort() {
    let mut a = Attempt::new(Role::Initiator, binding(), 0).unwrap();
    assert!(a.tls_ready(Tick::at(30_000), Ok([0x66; 32])).is_err());
    assert_eq!(a.outcome, Some(Outcome::Aborted));
    let mut a = Attempt::new(Role::Initiator, binding(), 0).unwrap();
    a.tls_ready(Tick::at(29_999), Ok([0x66; 32])).unwrap();
    assert_eq!(a.deadline, 89_999);
    assert!(a.written(Tick::at(89_999), 1).is_err());
    assert_eq!(a.outcome, Some(Outcome::Aborted));

    let (_, mut b) = at_target_prompt();
    choose(&mut b, false);
    assert!(b
        .flushed(
            Tick {
                revoke: true,
                ..tick()
            },
            true
        )
        .is_err());
    assert_eq!(b.fact, Some(Fact::LocalDecline));
    assert_eq!(b.output, OutputStatus::Incomplete);
    assert_eq!(b.outcome, Some(Outcome::Aborted));

    let (mut a, mut b) = at_receipt();
    deliver(&mut a, &mut b);
    assert!(a.raw_eof(tick()).is_err());
    assert_eq!(a.outcome, Some(Outcome::Aborted));
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn old_context_and_prompt_cannot_advance_fresh_attempt() {
    let (mut old, mut old_target) = pair();
    deliver(&mut old, &mut old_target);
    deliver(&mut old_target, &mut old);
    let stale = old.prompt.as_ref().unwrap().choose(true);
    let old_challenge = old.context.as_ref().unwrap().0;

    let mut fresh = Attempt::new(Role::Initiator, binding(), 0).unwrap();
    fresh.tls_ready(tick(), Ok([0x88; 32])).unwrap();
    flush(&mut fresh);
    let old_frame = Pending::frame(Kind::Challenge, &old_challenge, false).unwrap();
    assert!(fresh
        .batch(
            tick(),
            &[&old_frame.bytes[..old_frame.len]],
            false,
            true,
            Err(Rejected)
        )
        .is_err());
    assert_eq!(fresh.outcome, Some(Outcome::Aborted));
    assert!(fresh.prompt.is_none());

    // Even identical synthetic context does not identify the local prompt.
    let (mut next, mut next_target) = pair();
    deliver(&mut next, &mut next_target);
    deliver(&mut next_target, &mut next);
    assert!(next.decide(tick(), stale).is_err());
    assert_eq!(next.phase, Phase::WaitLocal);
    assert!(next.fact.is_none());
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn slot_rejects_concurrent_and_stale_attempts() {
    let mut slot = AttemptSlot::default();
    let mut first = slot.begin(Role::Initiator, binding(), 10).unwrap();
    assert!(slot.begin(Role::Initiator, binding(), 11).is_err());
    assert!(slot.release(&first).is_err());
    first.abort(RejectReason::Stop);
    assert!(slot.begin(Role::Initiator, binding(), 12).is_err());
    slot.release(&first).unwrap();
    let mut second = slot.begin(Role::Initiator, binding(), 20).unwrap();
    assert!(slot.release(&first).is_err());
    assert!(slot.begin(Role::Initiator, binding(), 21).is_err());
    second.abort(RejectReason::Revoked);
    slot.release(&second).unwrap();
    assert!(slot.begin(Role::Initiator, binding(), 22).is_ok());
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn terminal_commit_checks_exact_deadline_for_both_roles() {
    for delta in [-1_i64, 0, 1] {
        let (mut a, mut b) = at_receipt();
        deliver(&mut a, &mut b);
        let complete = flush(&mut b);
        a.batch(tick(), &[&complete], true, true, Err(Rejected))
            .unwrap();
        assert_eq!(a.phase, Phase::CloseOut);
        a.alert_queued(tick()).unwrap();
        let at = Tick::at(a.deadline.checked_add_signed(delta).unwrap());
        let result = a.flushed(at, true);
        if delta < 0 {
            result.unwrap();
            assert_eq!(a.outcome, Some(Outcome::DiagnosticCompleteLocal));
        } else {
            assert!(result.is_err());
            assert_eq!(a.rejection, Some((Phase::CloseOut, RejectReason::Deadline)));
            assert_eq!(a.output, OutputStatus::Incomplete);
        }
        assert_eq!(b.phase, Phase::WaitPeerClose);
        let at = Tick::at(b.deadline.checked_add_signed(delta).unwrap());
        let result = b.batch(at, &[], true, true, Err(Rejected));
        if delta < 0 {
            result.unwrap();
            assert_eq!(b.outcome, Some(Outcome::DiagnosticCompleteLocal));
        } else {
            assert!(result.is_err());
            assert_eq!(
                b.rejection,
                Some((Phase::WaitPeerClose, RejectReason::Deadline))
            );
        }
    }
}
