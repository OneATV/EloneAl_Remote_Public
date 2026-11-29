//! First integrated TLS/FIFO/application diagnostic exchange.
//! Scripted choices are made by the local test harness, never by wire data.

use std::io::{ErrorKind, Read, Write};

use super::*;
use crate::e2e_lab::pki::{
    fresh_nonce,
    profile::tls::{
        pump::{Budget, Clock, Direction, End, Limit},
        Case, EndpointTls, Pair,
    },
};

struct Endpoint {
    tls: Option<EndpointTls>,
    attempt: Attempt,
    peer_closed: bool,
    slot: AttemptSlot,
    plaintext_peak: usize,
}

impl Endpoint {
    fn budget_reason(budget: &Budget, fallback: RejectReason) -> RejectReason {
        match budget.failure() {
            Some(Limit::Phase) => RejectReason::Deadline,
            Some(Limit::Clock) => RejectReason::Clock,
            Some(Limit::Global) => RejectReason::GlobalBudget,
            Some(Limit::Steps) => RejectReason::StepBudget,
            Some(Limit::Wire) => RejectReason::WireBudget,
            None => fallback,
        }
    }

    fn guard(&mut self, clock: &Clock, budget: &mut Budget) -> LabResult<Tick> {
        let Ok(ms) = clock.now() else {
            return self.attempt.fail_with(RejectReason::Clock);
        };
        self.attempt.check(Tick::at(ms))?;
        budget.bind_phase(clock, self.attempt.deadline);
        if budget.charge().is_err() {
            return self
                .attempt
                .fail_with(Self::budget_reason(budget, RejectReason::Other));
        }
        let tick = Tick::at(clock.now().map_err(|_| Rejected)?);
        self.attempt.check(tick)?;
        Ok(tick)
    }

    fn ready(&mut self, clock: &Clock, budget: &mut Budget) -> LabResult<bool> {
        if self.attempt.phase != Phase::Tls {
            return Ok(false);
        }
        self.guard(clock, budget)?;
        let tls = self.tls.as_ref().ok_or(Rejected)?;
        if tls.is_handshaking() || tls.wants_write() {
            return Ok(false);
        }
        let identity = match tls.verified_identity() {
            Ok(identity) => identity,
            Err(_) => return self.attempt.fail_with(RejectReason::TlsPolicy),
        };
        self.attempt.identity_verified = true;
        if !identity.matches_binding(&self.attempt.binding, self.attempt.role == Role::Initiator) {
            return self.attempt.fail_with(RejectReason::Identity);
        }
        let nonce = if self.attempt.role == Role::Initiator {
            self.guard(clock, budget)?;
            fresh_nonce()
        } else {
            Err(Rejected)
        };
        let tick = self.guard(clock, budget)?;
        self.attempt.tls_ready(tick, nonce)?;
        Ok(true)
    }

    fn output(
        &mut self,
        direction: &mut Direction,
        clock: &Clock,
        budget: &mut Budget,
        chunk: usize,
    ) -> LabResult<bool> {
        if self.attempt.outcome.is_some() {
            return Ok(false);
        }
        self.guard(clock, budget)?;
        let mut progress = false;
        if self.attempt.pending.is_some() && !self.attempt.remaining()?.is_empty() {
            self.guard(clock, budget)?;
            let bytes = self.attempt.remaining()?;
            let result = self.tls.as_mut().ok_or(Rejected)?.writer().write(bytes);
            match result {
                Ok(n) => {
                    let tick = self.guard(clock, budget)?;
                    self.attempt.written(tick, n)?;
                    progress = true;
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {}
                Err(_) => {
                    return self
                        .attempt
                        .fail_with(Self::budget_reason(budget, RejectReason::TransportWrite))
                }
            }
        }
        if self
            .attempt
            .pending
            .as_ref()
            .is_some_and(|p| p.close && !p.alert_queued && p.offset == p.len)
        {
            self.guard(clock, budget)?;
            self.tls.as_mut().ok_or(Rejected)?.send_close_notify();
            let tick = self.guard(clock, budget)?;
            self.attempt.alert_queued(tick)?;
            progress = true;
        }
        if self.tls.as_ref().ok_or(Rejected)?.wants_write() {
            self.guard(clock, budget)?;
            match self
                .tls
                .as_mut()
                .ok_or(Rejected)?
                .write_tls(&mut direction.writer(budget, chunk))
            {
                Ok(0) => {
                    return self
                        .attempt
                        .fail_with(Self::budget_reason(budget, RejectReason::TransportWrite))
                }
                Ok(_) => progress = true,
                Err(err) if err.kind() == ErrorKind::WouldBlock => {}
                Err(_) => {
                    return self
                        .attempt
                        .fail_with(Self::budget_reason(budget, RejectReason::TransportWrite))
                }
            }
        }
        progress |= self.ready(clock, budget)?;
        if self.attempt.pending.is_some() {
            let old = self.attempt.phase;
            let tick = self.guard(clock, budget)?;
            let empty = !self.tls.as_ref().ok_or(Rejected)?.wants_write();
            self.attempt.flushed(tick, empty)?;
            progress |= old != self.attempt.phase;
        }
        Ok(progress)
    }

    fn input(
        &mut self,
        direction: &mut Direction,
        clock: &Clock,
        budget: &mut Budget,
        chunk: usize,
    ) -> LabResult<bool> {
        if self.attempt.outcome.is_some() || self.peer_closed {
            return Ok(false);
        }
        self.guard(clock, budget)?;
        let delivered = match direction.deliver(chunk, budget) {
            Ok(delivered) => delivered,
            Err(_) => {
                return self
                    .attempt
                    .fail_with(Self::budget_reason(budget, RejectReason::TransportRead))
            }
        };
        if !direction.readable() {
            return Ok(delivered != 0);
        }
        self.guard(clock, budget)?;
        let n = match self
            .tls
            .as_mut()
            .ok_or(Rejected)?
            .read_tls(&mut direction.reader(budget, chunk))
        {
            Ok(n) => n,
            Err(_) => {
                return self
                    .attempt
                    .fail_with(Self::budget_reason(budget, RejectReason::TransportRead))
            }
        };
        if n == 0 {
            let tick = self.guard(clock, budget)?;
            self.attempt.raw_eof(tick)?;
            return Err(Rejected);
        }
        self.guard(clock, budget)?;
        let state = match self.tls.as_mut().ok_or(Rejected)?.process_new_packets() {
            Ok(state) => state,
            Err(_) => return self.attempt.fail_with(RejectReason::TlsProcessing),
        };
        let available = state.plaintext_bytes_to_read();
        let close = state.peer_has_closed();
        self.plaintext_peak = self.plaintext_peak.max(available);
        // Any legal batch is at most one frame; no allocation based on TLS
        // input size. Oversized batches abort without publishing a transition.
        let mut plain = [0; CONTEXT_LEN + 3];
        if available > plain.len() {
            return self.attempt.fail_with(RejectReason::PlaintextCap);
        }
        let mut offset = 0;
        while offset < available {
            self.guard(clock, budget)?;
            let count = self
                .tls
                .as_mut()
                .ok_or(Rejected)?
                .reader()
                .read(&mut plain[offset..available])
                .map_err(|_| Rejected)?;
            if count == 0 {
                return Err(Rejected);
            }
            offset += count;
        }
        // Only the target may observe an OFFER in the batch completing TLS.
        if self.attempt.phase == Phase::Tls {
            if close || (available != 0 && self.attempt.role != Role::Target) {
                return self.attempt.fail_with(RejectReason::UnexpectedPhase);
            }
            self.ready(clock, budget)?;
            if available != 0 && self.attempt.phase == Phase::Tls {
                return self.attempt.fail_with(RejectReason::UnexpectedPhase);
            }
        }
        let nonce = if self.attempt.phase == Phase::WaitOffer
            && self
                .attempt
                .decoder
                .as_ref()
                .is_some_and(|d| d.header_used + d.body_used + available == OFFER_LEN + 3)
        {
            self.guard(clock, budget)?;
            fresh_nonce()
        } else {
            Err(Rejected)
        };
        let tick = self.guard(clock, budget)?;
        self.attempt
            .batch(tick, &[&plain[..available]], close, true, nonce)?;
        self.peer_closed = close;
        Ok(true)
    }

    fn local_choice(
        &mut self,
        choice: bool,
        clock: &Clock,
        budget: &mut Budget,
    ) -> LabResult<bool> {
        if self.attempt.phase != Phase::WaitLocal {
            return Ok(false);
        }
        self.guard(clock, budget)?;
        let event = self.attempt.prompt.as_ref().ok_or(Rejected)?.choose(choice);
        let tick = self.guard(clock, budget)?;
        self.attempt.decide(tick, event)?;
        Ok(true)
    }

    fn retire(&mut self, direction: &mut Direction) -> LabResult<bool> {
        let Some(outcome) = self.attempt.outcome else {
            return Ok(false);
        };
        if self.tls.is_none() {
            return Ok(false);
        }
        let end = if outcome == Outcome::Aborted {
            End::Abnormal
        } else {
            End::Normal
        };
        direction.retire_terminal(end)?;
        self.tls = None;
        self.slot.release(&self.attempt)?;
        Ok(true)
    }
}

struct ResultPair {
    initiator: Attempt,
    target: Attempt,
    wire: [(usize, usize, usize, usize); 2],
    steps: usize,
    losses: [(usize, usize, usize); 2],
    plaintext_peaks: [usize; 2],
    fault_applied: bool,
}

// Provision two independent copies before processing TLS, from synthetic
// local expectations. Registration fingerprints are synthetic placeholders;
// the leaf and CA pins refer to the actual certificates in Pair::new.
fn provision(pair: &Pair, reverse: bool, wrong_scope: bool) -> LabResult<[Binding; 2]> {
    let mut expected = binding().0;
    if reverse {
        expected[12..21].copy_from_slice(b"987654321");
        expected[21..30].copy_from_slice(b"123456789");
        expected[30..62].fill(0x22);
        expected[62..94].fill(0x11);
    }
    expected[94..126].copy_from_slice(&pair.expected_client_pin);
    expected[126..158].copy_from_slice(&pair.expected_server_pin);
    expected[158..190].copy_from_slice(&fresh_nonce()?);
    expected[190..222].copy_from_slice(&pair.root_pin);
    expected[222..254].copy_from_slice(&fresh_nonce()?);
    let first = Binding::from_local(expected)?;
    if wrong_scope {
        expected[158] ^= 1;
    }
    Ok([first, Binding::from_local(expected)?])
}

#[derive(Clone, Copy)]
enum Fault<'a> {
    None,
    CorruptOffer,
    ReplayOffer,
    CutAfter(Role, Phase),
    DropFinalAlert,
    StopPrompt(Role),
    RevokePrompt(Role),
    ExpirePrompt(Role),
    NoChoice(Role),
    DelayedChoice(Role),
    InterruptOut(Role, Phase, bool),
    ExhaustAtPrompt(Role),
    DeadlineAt(Role, Phase, i64),
    EarlyReceiptClose,
    MutateFrame(Phase, usize),
    OldChallenge(&'a [u8; CONTEXT_LEN]),
    ExtraPlaintext(Phase),
    LatePlaintext,
    TruncateFrame(Phase),
}

fn run(
    reverse: bool,
    chunk: usize,
    choices: [bool; 2],
    wrong_scope: bool,
) -> LabResult<ResultPair> {
    run_fault(reverse, chunk, choices, wrong_scope, Fault::None)
}

fn run_fault(
    reverse: bool,
    chunk: usize,
    choices: [bool; 2],
    wrong_scope: bool,
    fault: Fault<'_>,
) -> LabResult<ResultPair> {
    if !(1..=4096).contains(&chunk) {
        return Err(Rejected);
    }
    let pair = Pair::new(Case::Normal, reverse)?;
    let bindings = provision(&pair, reverse, wrong_scope)?;
    run_prepared(pair, bindings, chunk, choices, fault)
}

fn run_prepared(
    pair: Pair,
    [left, right]: [Binding; 2],
    chunk: usize,
    choices: [bool; 2],
    fault: Fault<'_>,
) -> LabResult<ResultPair> {
    if !(1..=4096).contains(&chunk) {
        return Err(Rejected);
    }
    let mut budget = Budget::for_exchange(pair.created);
    let [client, server] = pair.into_endpoints()?;
    let manual = matches!(
        fault,
        Fault::NoChoice(_) | Fault::DelayedChoice(_) | Fault::DeadlineAt(..)
    );
    let clocks = if manual {
        [Clock::manual(7), Clock::manual(900)]
    } else {
        [Clock::real(), Clock::real()]
    };
    let mut left_slot = AttemptSlot::default();
    let mut right_slot = AttemptSlot::default();
    let mut a = Endpoint {
        tls: Some(client),
        attempt: left_slot.begin(Role::Initiator, left, clocks[0].now()?)?,
        peer_closed: false,
        slot: left_slot,
        plaintext_peak: 0,
    };
    let mut b = Endpoint {
        tls: Some(server),
        attempt: right_slot.begin(Role::Target, right, clocks[1].now()?)?,
        peer_closed: false,
        slot: right_slot,
        plaintext_peak: 0,
    };
    let mut ab = Direction::default();
    let mut ba = Direction::default();
    let mut delayed_turns = 3;
    let mut fault_applied = false;
    let mut late_staged = false;
    loop {
        budget.clear_phase();
        if a.tls.is_none() && b.tls.is_none() {
            break;
        }
        if budget.charge().is_err() {
            let reason = Endpoint::budget_reason(&budget, RejectReason::Other);
            a.attempt.abort(reason);
            b.attempt.abort(reason);
            a.retire(&mut ab)?;
            b.retire(&mut ba)?;
            break;
        }
        let mut progress = false;
        for (index, choice) in choices.into_iter().enumerate() {
            let (endpoint, outgoing, incoming) = if index == 0 {
                (&mut a, &mut ab, &mut ba)
            } else {
                (&mut b, &mut ba, &mut ab)
            };
            let clock = &clocks[index];
            budget.clear_phase();
            if endpoint.tls.is_none() {
                continue;
            }
            // Input is observed before local decisions/new output so a
            // pending fatal batch cannot be hidden by a phase transition.
            let step = (|| -> LabResult<bool> {
                // For OUT phases wait until the first part of the actual
                // TLS output obligation has been accepted before interrupting.
                let at_boundary =
                    matches!(endpoint.attempt.phase, Phase::Tls | Phase::WaitPeerClose)
                        || endpoint
                            .attempt
                            .pending
                            .as_ref()
                            .is_some_and(|p| p.offset > 0 || p.alert_queued);
                match fault {
                    Fault::InterruptOut(role, phase, revoke)
                        if !fault_applied
                            && at_boundary
                            && endpoint.attempt.role == role
                            && endpoint.attempt.phase == phase =>
                    {
                        fault_applied = true;
                        let mut tick = endpoint.guard(clock, &mut budget)?;
                        tick.revoke = revoke;
                        tick.stop = !revoke;
                        endpoint.attempt.check(tick)?;
                    }
                    Fault::DeadlineAt(role, phase, delta)
                        if !fault_applied
                            && at_boundary
                            && endpoint.attempt.role == role
                            && endpoint.attempt.phase == phase =>
                    {
                        fault_applied = true;
                        clock.advance_to(
                            endpoint
                                .attempt
                                .deadline
                                .checked_add_signed(delta)
                                .ok_or(Rejected)?,
                        )?;
                    }
                    _ => {}
                }
                let mut moved = endpoint.input(incoming, clock, &mut budget, chunk)?;
                if !fault_applied && endpoint.attempt.phase == Phase::WaitLocal {
                    let role = endpoint.attempt.role;
                    let mut tick = endpoint.guard(clock, &mut budget)?;
                    let interrupt = match fault {
                        Fault::StopPrompt(r) if r == role => {
                            tick.stop = true;
                            true
                        }
                        Fault::RevokePrompt(r) if r == role => {
                            tick.revoke = true;
                            true
                        }
                        Fault::ExpirePrompt(r) if r == role => {
                            // Explicit deterministic elapsed-clock jump, not a sleep.
                            tick.ms = endpoint.attempt.deadline;
                            true
                        }
                        _ => false,
                    };
                    if interrupt {
                        fault_applied = true;
                        let event = endpoint
                            .attempt
                            .prompt
                            .as_ref()
                            .ok_or(Rejected)?
                            .choose(choice);
                        endpoint.attempt.decide(tick, event)?;
                        return Err(Rejected);
                    }
                }
                let mut allow_choice = true;
                if endpoint.attempt.phase == Phase::WaitLocal {
                    match fault {
                        Fault::NoChoice(role) if role == endpoint.attempt.role => {
                            allow_choice = false;
                            fault_applied = true;
                        }
                        Fault::DelayedChoice(role)
                            if role == endpoint.attempt.role && delayed_turns > 0 =>
                        {
                            allow_choice = false;
                            delayed_turns -= 1;
                            clock.advance_to(clock.now()?.checked_add(1).ok_or(Rejected)?)?;
                            moved = true;
                            fault_applied = true;
                        }
                        Fault::ExhaustAtPrompt(role)
                            if role == endpoint.attempt.role && !fault_applied =>
                        {
                            fault_applied = true;
                            budget.exhaust_steps();
                        }
                        _ => {}
                    }
                }
                if allow_choice {
                    moved |= endpoint.local_choice(choice, clock, &mut budget)?;
                }
                if !fault_applied
                    && matches!(fault, Fault::EarlyReceiptClose)
                    && endpoint.attempt.phase == Phase::ReceiptOut
                {
                    endpoint.guard(clock, &mut budget)?;
                    // Deliberately malicious inner peer: append an authenticated
                    // alert to RECEIPT, forbidden until COMPLETE has arrived.
                    endpoint.attempt.pending.as_mut().ok_or(Rejected)?.close = true;
                    fault_applied = true;
                }
                if !fault_applied {
                    let phase = endpoint.attempt.phase;
                    match fault {
                        Fault::MutateFrame(p, offset) if p == phase => {
                            endpoint.guard(clock, &mut budget)?;
                            let pending = endpoint.attempt.pending.as_mut().ok_or(Rejected)?;
                            if pending.offset != 0 || offset >= pending.len {
                                return Err(Rejected);
                            }
                            pending.bytes[offset] ^= 1;
                            fault_applied = true;
                        }
                        Fault::OldChallenge(old) if phase == Phase::ChallengeOut => {
                            endpoint.guard(clock, &mut budget)?;
                            let pending = endpoint.attempt.pending.as_mut().ok_or(Rejected)?;
                            if pending.offset != 0 || pending.len != 3 + CONTEXT_LEN {
                                return Err(Rejected);
                            }
                            pending.bytes[3..pending.len].copy_from_slice(old);
                            fault_applied = true;
                        }
                        Fault::LatePlaintext
                            if endpoint.attempt.role == Role::Target
                                && phase == Phase::CompleteOut
                                && !late_staged =>
                        {
                            // Keep COMPLETE and a subsequent plaintext record
                            // separate. No premature close may mask the tail.
                            endpoint.guard(clock, &mut budget)?;
                            endpoint.attempt.pending.as_mut().ok_or(Rejected)?.close = false;
                            late_staged = true;
                        }
                        Fault::LatePlaintext
                            if endpoint.attempt.role == Role::Target
                                && phase == Phase::WaitPeerClose
                                && late_staged =>
                        {
                            endpoint.guard(clock, &mut budget)?;
                            let count = endpoint
                                .tls
                                .as_mut()
                                .ok_or(Rejected)?
                                .writer()
                                .write(&[0])
                                .map_err(|_| Rejected)?;
                            if count != 1 {
                                return Err(Rejected);
                            }
                            fault_applied = true;
                        }
                        Fault::ExtraPlaintext(p) if p == phase => {
                            endpoint.guard(clock, &mut budget)?;
                            // A valid authenticated record with extra application
                            // data. Enqueue the expected frame and its tail in one
                            // TLS writer call so that a processing batch sees both.
                            let pending = endpoint.attempt.pending.as_mut().ok_or(Rejected)?;
                            if pending.offset != 0 {
                                return Err(Rejected);
                            }
                            let mut extra = [0; CONTEXT_LEN + 4];
                            extra[..pending.len].copy_from_slice(&pending.bytes[..pending.len]);
                            let len = pending.len;
                            let written = endpoint
                                .tls
                                .as_mut()
                                .ok_or(Rejected)?
                                .writer()
                                .write(&extra[..len + 1])
                                .map_err(|_| Rejected)?;
                            if written != len + 1 {
                                return Err(Rejected);
                            }
                            let tick = endpoint.guard(clock, &mut budget)?;
                            endpoint.attempt.written(tick, len)?;
                            fault_applied = true;
                        }
                        Fault::TruncateFrame(p) if p == phase => {
                            endpoint.guard(clock, &mut budget)?;
                            let pending = endpoint.attempt.pending.as_mut().ok_or(Rejected)?;
                            if pending.offset != 0 || pending.len < 4 {
                                return Err(Rejected);
                            }
                            // Authenticated truncated frame followed by close.
                            pending.len -= 1;
                            pending.close = true;
                            fault_applied = true;
                        }
                        _ => {}
                    }
                }
                moved |= endpoint.output(outgoing, clock, &mut budget, chunk)?;
                budget.clear_phase(); // explicit relay faults are independent
                if !fault_applied && !outgoing.empty() {
                    let role = endpoint.attempt.role;
                    let phase = endpoint.attempt.phase;
                    match fault {
                        Fault::CorruptOffer
                            if role == Role::Initiator && phase == Phase::WaitChallenge =>
                        {
                            outgoing.corrupt_last(&mut budget)?;
                            fault_applied = true;
                        }
                        Fault::ReplayOffer
                            if role == Role::Initiator && phase == Phase::WaitChallenge =>
                        {
                            outgoing.duplicate_pending(&mut budget)?;
                            fault_applied = true;
                        }
                        Fault::CutAfter(r, p) if r == role && p == phase => {
                            outgoing.discard(4096, &mut budget)?;
                            endpoint.attempt.abort(RejectReason::Cut);
                            fault_applied = true;
                        }
                        Fault::DropFinalAlert
                            if role == Role::Initiator
                                && endpoint.attempt.outcome
                                    == Some(Outcome::DiagnosticCompleteLocal) =>
                        {
                            outgoing.discard(4096, &mut budget)?;
                            fault_applied = true;
                        }
                        _ => {}
                    }
                }
                Ok(moved)
            })();
            match step {
                Ok(moved) => progress |= moved,
                Err(_) => {
                    endpoint
                        .attempt
                        .abort(Endpoint::budget_reason(&budget, RejectReason::Other));
                    progress = true;
                }
            }
            budget.clear_phase();
            progress |= endpoint.retire(outgoing)?;
        }
        if !ab.consistent() || !ba.consistent() {
            return Err(Rejected);
        }
        if !progress {
            // Missing consent waits for its controlled local deadline.
            if let Fault::NoChoice(role) = fault {
                let (waiting, clock) = if role == Role::Initiator {
                    (&a, &clocks[0])
                } else {
                    (&b, &clocks[1])
                };
                if waiting.attempt.phase == Phase::WaitLocal {
                    clock.advance_to(waiting.attempt.deadline)?;
                    continue;
                }
            }
            return Err(Rejected);
        }
    }
    Ok(ResultPair {
        initiator: a.attempt,
        target: b.attempt,
        wire: [ab.stats(), ba.stats()],
        steps: budget.steps(),
        losses: [ab.losses(), ba.losses()],
        plaintext_peaks: [a.plaintext_peak, b.plaintext_peak],
        fault_applied,
    })
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn actual_encrypted_exchange_both_roles_and_single_byte_schedule() {
    for (reverse, chunk) in [(false, 4096), (true, 1)] {
        let result = run(reverse, chunk, [true, true], false).unwrap();
        assert_eq!(
            result.initiator.outcome,
            Some(Outcome::DiagnosticCompleteLocal)
        );
        assert_eq!(
            result.target.outcome,
            Some(Outcome::DiagnosticCompleteLocal)
        );
        assert_eq!(result.initiator.fact, Some(Fact::LocalAccept));
        assert_eq!(result.target.fact, Some(Fact::LocalAccept));
        for attempt in [&result.initiator, &result.target] {
            assert!(attempt.identity_verified);
            assert_eq!(attempt.prompt_publications, 1);
            assert!(attempt.rejection.is_none());
        }
        assert_eq!(result.initiator.terminal_phase, Some(Phase::CloseOut));
        assert_eq!(result.target.terminal_phase, Some(Phase::WaitPeerClose));
        let a = result.initiator.context.as_ref().unwrap();
        let b = result.target.context.as_ref().unwrap();
        assert_eq!(a.0, b.0);
        for (admitted, delivered, consumed, peak) in result.wire {
            assert_eq!(admitted, delivered);
            assert_eq!(admitted, consumed);
            assert!(admitted > 0 && admitted <= 65_536);
            assert!(peak <= 4096);
        }
        assert!(result.steps <= 1_048_576);
        println!(
            "exchange reverse={reverse} chunk={chunk} steps={} wire={:?} losses={:?} plaintext_peaks={:?}",
            result.steps, result.wire, result.losses, result.plaintext_peaks
        );
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn actual_initiator_and_target_declines_never_complete() {
    let left = run(false, 4096, [false, true], false).unwrap();
    assert_eq!(left.initiator.outcome, Some(Outcome::Declined));
    assert_eq!(left.target.outcome, Some(Outcome::Aborted));
    for chunk in [4096, 1] {
        let right = run(false, chunk, [true, false], false).unwrap();
        assert_eq!(right.initiator.outcome, Some(Outcome::Declined));
        assert!(right.initiator.peer_declined);
        assert_eq!(right.target.fact, Some(Fact::LocalDecline));
        // With one-byte delivery the initiator may retire after DECISION=00
        // before the target has admitted its entire close_notify.
        match right.target.outcome {
            Some(Outcome::Declined) => {
                assert_eq!(right.target.output, OutputStatus::Accepted);
            }
            Some(Outcome::Aborted) if chunk == 1 => {
                assert_eq!(right.target.output, OutputStatus::Incomplete);
            }
            _ => panic!("unexpected target decline result"),
        }
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn actual_tls_with_mismatched_independent_scope_aborts_before_consent() {
    let result = run(false, 4096, [true, true], true).unwrap();
    assert_eq!(result.initiator.outcome, Some(Outcome::Aborted));
    assert_eq!(result.target.outcome, Some(Outcome::Aborted));
    assert!(result.initiator.fact.is_none());
    assert!(result.target.fact.is_none());
    assert!(result.initiator.prompt.is_none());
    assert!(result.target.prompt.is_none());
    assert_eq!(result.initiator.prompt_publications, 0);
    assert_eq!(result.target.prompt_publications, 0);
    assert_eq!(
        result.target.rejection,
        Some((Phase::WaitOffer, RejectReason::Context))
    );
}

fn assert_no_completion(result: &ResultPair) {
    assert!(result.fault_applied);
    assert_ne!(
        result.initiator.outcome,
        Some(Outcome::DiagnosticCompleteLocal)
    );
    assert_ne!(
        result.target.outcome,
        Some(Outcome::DiagnosticCompleteLocal)
    );
    assert!(result.initiator.prompt.is_none());
    assert!(result.target.prompt.is_none());
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn corrupted_and_replayed_offer_ciphertext_fail_closed() {
    for fault in [Fault::CorruptOffer, Fault::ReplayOffer] {
        let result = run_fault(false, 4096, [true, true], false, fault).unwrap();
        assert_no_completion(&result);
        assert_eq!(result.target.outcome, Some(Outcome::Aborted));
        assert!(result.target.fact.is_none());
        assert!(result.initiator.fact.is_none());
        assert_eq!(result.target.prompt_publications, 0);
        assert_eq!(result.initiator.prompt_publications, 0);
        assert_eq!(
            result.target.rejection,
            Some((Phase::WaitOffer, RejectReason::TlsProcessing))
        );
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn cut_after_each_nonterminal_frame_prevents_completion() {
    for (role, phase) in [
        (Role::Initiator, Phase::WaitChallenge),
        (Role::Target, Phase::WaitConfirm),
        (Role::Initiator, Phase::WaitDecision),
        (Role::Target, Phase::WaitReceipt),
        (Role::Initiator, Phase::WaitComplete),
        (Role::Target, Phase::WaitPeerClose),
    ] {
        let result = run_fault(
            false,
            4096,
            [true, true],
            false,
            Fault::CutAfter(role, phase),
        )
        .unwrap();
        assert_no_completion(&result);
        assert_eq!(result.initiator.outcome, Some(Outcome::Aborted));
        assert_eq!(result.target.outcome, Some(Outcome::Aborted));
        let affected = if role == Role::Initiator {
            &result.initiator
        } else {
            &result.target
        };
        assert_eq!(affected.rejection, Some((phase, RejectReason::Cut)));
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn final_alert_loss_is_asymmetric_not_distributed_success() {
    for chunk in [4096, 1] {
        let result = run_fault(false, chunk, [true, true], false, Fault::DropFinalAlert).unwrap();
        assert!(result.fault_applied);
        assert_eq!(
            result.initiator.outcome,
            Some(Outcome::DiagnosticCompleteLocal)
        );
        assert_eq!(result.target.outcome, Some(Outcome::Aborted));
        assert_eq!(result.initiator.fact, Some(Fact::LocalAccept));
        assert_eq!(result.target.fact, Some(Fact::LocalAccept));
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn stop_revoke_and_exact_expiry_win_over_local_accept() {
    for role in [Role::Initiator, Role::Target] {
        for fault in [
            Fault::StopPrompt(role),
            Fault::RevokePrompt(role),
            Fault::ExpirePrompt(role),
        ] {
            let result = run_fault(false, 4096, [true, true], false, fault).unwrap();
            assert_no_completion(&result);
            let affected = if role == Role::Initiator {
                &result.initiator
            } else {
                &result.target
            };
            assert_eq!(affected.outcome, Some(Outcome::Aborted));
            assert!(affected.fact.is_none());
            assert_eq!(affected.prompt_publications, 1);
            let reason = match fault {
                Fault::StopPrompt(_) => RejectReason::Stop,
                Fault::RevokePrompt(_) => RejectReason::Revoked,
                Fault::ExpirePrompt(_) => RejectReason::Deadline,
                _ => unreachable!(),
            };
            assert_eq!(affected.rejection, Some((Phase::WaitLocal, reason)));
        }
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn real_receipt_with_early_authenticated_close_is_rejected() {
    let result = run_fault(false, 4096, [true, true], false, Fault::EarlyReceiptClose).unwrap();
    assert_no_completion(&result);
    assert_eq!(result.target.outcome, Some(Outcome::Aborted));
    assert_eq!(result.target.fact, Some(Fact::LocalAccept));
    assert_eq!(
        result.target.rejection,
        Some((Phase::WaitReceipt, RejectReason::UnexpectedClose))
    );
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn every_binding_field_mutation_in_authenticated_offer_is_rejected() {
    // Representative bit change in every independent ContextV1 field.
    // The complete per-byte matrix remains in the codec tests.
    for offset in [0, 8, 10, 11, 12, 21, 30, 62, 94, 126, 158, 190, 222] {
        let result = run_fault(
            false,
            4096,
            [true, true],
            false,
            Fault::MutateFrame(Phase::OfferOut, 3 + offset),
        )
        .unwrap();
        assert_no_completion(&result);
        assert_eq!(result.target.outcome, Some(Outcome::Aborted));
        assert!(result.target.fact.is_none());
        assert!(result.initiator.fact.is_none());
        assert_eq!(result.initiator.prompt_publications, 0);
        assert_eq!(result.target.prompt_publications, 0);
        assert_eq!(
            result.target.rejection,
            Some((Phase::WaitOffer, RejectReason::Context))
        );
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn authenticated_context_changes_after_freeze_are_fatal() {
    for phase in [
        Phase::ChallengeOut,
        Phase::ConfirmOut,
        Phase::ReceiptOut,
        Phase::CompleteOut,
    ] {
        // Alter nonce_i in the challenge; then change the frozen nonce_t
        // in the other context-bearing frames.
        let offset = if phase == Phase::ChallengeOut {
            BINDING_LEN
        } else {
            OFFER_LEN
        };
        let result = run_fault(
            false,
            4096,
            [true, true],
            false,
            Fault::MutateFrame(phase, 3 + offset),
        )
        .unwrap();
        assert_no_completion(&result);
        let (receiver, expected) = match phase {
            Phase::ChallengeOut => (&result.initiator, Phase::WaitChallenge),
            Phase::ConfirmOut => (&result.target, Phase::WaitConfirm),
            Phase::ReceiptOut => (&result.target, Phase::WaitReceipt),
            Phase::CompleteOut => (&result.initiator, Phase::WaitComplete),
            _ => unreachable!(),
        };
        assert_eq!(receiver.rejection, Some((expected, RejectReason::Context)));
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn authenticated_extra_plaintext_before_close_never_completes() {
    for phase in [
        Phase::ChallengeOut,
        Phase::ConfirmOut,
        Phase::ReceiptOut,
        Phase::CompleteOut,
    ] {
        let result = run_fault(
            false,
            4096,
            [true, true],
            false,
            Fault::ExtraPlaintext(phase),
        )
        .unwrap();
        assert_no_completion(&result);
        let (receiver, expected) = match phase {
            Phase::ChallengeOut => (&result.initiator, Phase::WaitChallenge),
            Phase::ConfirmOut => (&result.target, Phase::WaitConfirm),
            Phase::ReceiptOut => (&result.target, Phase::WaitReceipt),
            Phase::CompleteOut => (&result.initiator, Phase::WaitComplete),
            _ => unreachable!(),
        };
        assert_eq!(
            receiver.rejection,
            Some((expected, RejectReason::PlaintextCap))
        );
        match phase {
            Phase::ChallengeOut => assert!(result.initiator.fact.is_none()),
            Phase::ConfirmOut => assert!(result.target.fact.is_none()),
            _ => {}
        }
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn authenticated_truncated_frame_and_close_is_not_success() {
    for phase in [
        Phase::OfferOut,
        Phase::ChallengeOut,
        Phase::ConfirmOut,
        Phase::ReceiptOut,
        Phase::CompleteOut,
    ] {
        let result = run_fault(
            false,
            4096,
            [true, true],
            false,
            Fault::TruncateFrame(phase),
        )
        .unwrap();
        assert_no_completion(&result);
        let (receiver, expected, reason) = match phase {
            Phase::OfferOut => (
                &result.target,
                Phase::WaitOffer,
                RejectReason::UnexpectedClose,
            ),
            Phase::ChallengeOut => (
                &result.initiator,
                Phase::WaitChallenge,
                RejectReason::Truncated,
            ),
            Phase::ConfirmOut => (
                &result.target,
                Phase::WaitConfirm,
                RejectReason::UnexpectedClose,
            ),
            Phase::ReceiptOut => (
                &result.target,
                Phase::WaitReceipt,
                RejectReason::UnexpectedClose,
            ),
            Phase::CompleteOut => (
                &result.initiator,
                Phase::WaitComplete,
                RejectReason::Truncated,
            ),
            _ => unreachable!(),
        };
        assert_eq!(receiver.rejection, Some((expected, reason)));
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn old_challenge_over_new_full_tls_with_same_binding_is_rejected() {
    let (first, configs) = Pair::prepare(Case::Normal, false).unwrap();
    let second = first.fresh_pair(&configs).unwrap();
    let [a, b] = provision(&first, false, false).unwrap();
    let retained = [a.0, b.0];
    let old = run_prepared(first, [a, b], 4096, [true, true], Fault::None).unwrap();
    assert_eq!(
        old.initiator.outcome,
        Some(Outcome::DiagnosticCompleteLocal)
    );
    assert_eq!(old.target.outcome, Some(Outcome::DiagnosticCompleteLocal));
    let context = old.initiator.context.as_ref().unwrap();
    let current = run_prepared(
        second,
        [
            Binding::from_local(retained[0]).unwrap(),
            Binding::from_local(retained[1]).unwrap(),
        ],
        4096,
        [true, true],
        Fault::OldChallenge(&context.0),
    )
    .unwrap();
    assert_no_completion(&current);
    assert_eq!(current.initiator.outcome, Some(Outcome::Aborted));
    assert_eq!(
        current.initiator.rejection,
        Some((Phase::WaitChallenge, RejectReason::Context))
    );
    assert_eq!(current.initiator.prompt_publications, 0);
    assert!(current.initiator.fact.is_none());
    assert!(current.target.fact.is_none());
    assert_eq!(&context.0[..BINDING_LEN], &retained[0]);
    let fresh = current.target.context.as_ref().unwrap();
    assert_eq!(&fresh.0[..BINDING_LEN], &retained[0]);
    assert_ne!(
        fresh.0[BINDING_LEN..OFFER_LEN],
        context.0[BINDING_LEN..OFFER_LEN]
    );
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn wrong_tls_identity_bindings_fail_before_any_prompt() {
    for reverse in [false, true] {
        for offset in [12, 21, 94, 126, 190] {
            for both_wrong in [false, true] {
                let pair = Pair::new(Case::Normal, reverse).unwrap();
                let [left, right] = provision(&pair, reverse, false).unwrap();
                let mut wrong = right.0;
                if offset == 12 || offset == 21 {
                    wrong[offset + 8] = b'5';
                } else {
                    wrong[offset] ^= 1;
                }
                assert_ne!(wrong, right.0);
                let left = if both_wrong {
                    Binding::from_local(wrong).unwrap()
                } else {
                    left
                };
                let result = run_prepared(
                    pair,
                    [left, Binding::from_local(wrong).unwrap()],
                    4096,
                    [true, true],
                    Fault::None,
                )
                .unwrap();
                for attempt in [&result.initiator, &result.target] {
                    assert_eq!(attempt.outcome, Some(Outcome::Aborted));
                    assert_eq!(attempt.prompt_publications, 0);
                    assert!(attempt.fact.is_none());
                }
                let rejected = |attempt: &Attempt| {
                    attempt.identity_verified
                        && attempt.rejection == Some((Phase::Tls, RejectReason::Identity))
                };
                if both_wrong {
                    assert!(rejected(&result.initiator) || rejected(&result.target));
                } else {
                    assert!(rejected(&result.target));
                }
            }
        }
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn authenticated_header_tail_and_cap_reach_distinct_barriers() {
    for (fault, reason, receiver_phase, initiator) in [
        (
            Fault::MutateFrame(Phase::OfferOut, 0),
            RejectReason::Framing,
            Phase::WaitOffer,
            false,
        ),
        (
            Fault::ExtraPlaintext(Phase::OfferOut),
            RejectReason::Tail,
            Phase::WaitOffer,
            false,
        ),
        (
            Fault::ExtraPlaintext(Phase::ChallengeOut),
            RejectReason::PlaintextCap,
            Phase::WaitChallenge,
            true,
        ),
    ] {
        let result = run_fault(false, 4096, [true, true], false, fault).unwrap();
        assert_no_completion(&result);
        let receiver = if initiator {
            &result.initiator
        } else {
            &result.target
        };
        assert_eq!(receiver.rejection, Some((receiver_phase, reason)));
        assert_eq!(receiver.prompt_publications, 0);
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn authenticated_later_record_tail_is_rejected_after_complete_before_close() {
    let result = run_fault(false, 4096, [true, true], false, Fault::LatePlaintext).unwrap();
    assert_no_completion(&result);
    assert_eq!(
        result.initiator.rejection,
        Some((Phase::WaitPeerClose, RejectReason::Tail))
    );
    assert_eq!(result.initiator.prompt_publications, 1);
    assert_eq!(result.target.prompt_publications, 1);
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn delayed_and_absent_local_choice_use_independent_clocks() {
    for role in [Role::Initiator, Role::Target] {
        let delayed =
            run_fault(false, 4096, [true, true], false, Fault::DelayedChoice(role)).unwrap();
        assert!(delayed.fault_applied);
        assert_eq!(
            delayed.initiator.outcome,
            Some(Outcome::DiagnosticCompleteLocal)
        );
        assert_eq!(
            delayed.target.outcome,
            Some(Outcome::DiagnosticCompleteLocal)
        );
        assert_ne!(delayed.initiator.deadline, delayed.target.deadline);
        let missing = run_fault(false, 4096, [true, true], false, Fault::NoChoice(role)).unwrap();
        assert_no_completion(&missing);
        let waiting = if role == Role::Initiator {
            &missing.initiator
        } else {
            &missing.target
        };
        assert_eq!(
            waiting.rejection,
            Some((Phase::WaitLocal, RejectReason::Deadline))
        );
        assert_eq!(waiting.fact, None);
        assert_eq!(waiting.prompt_publications, 1);
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn stop_and_revoke_during_partial_tls_output_preserve_local_fact() {
    for (role, phase) in [
        (Role::Initiator, Phase::ConfirmOut),
        (Role::Target, Phase::AcceptOut),
        (Role::Target, Phase::CompleteOut),
    ] {
        for revoke in [false, true] {
            let result = run_fault(
                false,
                1,
                [true, true],
                false,
                Fault::InterruptOut(role, phase, revoke),
            )
            .unwrap();
            assert!(result.fault_applied);
            assert_no_completion(&result);
            let endpoint = if role == Role::Initiator {
                &result.initiator
            } else {
                &result.target
            };
            assert_eq!(endpoint.fact, Some(Fact::LocalAccept));
            assert_eq!(endpoint.output, OutputStatus::Incomplete);
            assert_eq!(
                endpoint.rejection,
                Some((
                    phase,
                    if revoke {
                        RejectReason::Revoked
                    } else {
                        RejectReason::Stop
                    }
                ))
            );
        }
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn exhausted_shared_budget_keeps_terminal_and_conservation_evidence() {
    for role in [Role::Initiator, Role::Target] {
        let result = run_fault(
            false,
            4096,
            [true, true],
            false,
            Fault::ExhaustAtPrompt(role),
        )
        .unwrap();
        assert!(result.fault_applied);
        assert_no_completion(&result);
        for attempt in [&result.initiator, &result.target] {
            assert_eq!(attempt.outcome, Some(Outcome::Aborted));
            assert_eq!(attempt.rejection.unwrap().1, RejectReason::StepBudget);
        }
        for ((admitted, delivered, consumed, peak), (dropped_ready, dropped_pending, remaining)) in
            result.wire.into_iter().zip(result.losses)
        {
            assert_eq!(
                admitted,
                consumed + dropped_ready + dropped_pending + remaining
            );
            assert!(delivered >= consumed + dropped_ready);
            assert!(peak <= 4096);
        }
        assert!(result
            .plaintext_peaks
            .iter()
            .all(|peak| *peak <= CONTEXT_LEN + 3));
        println!(
            "budget exhausted steps={} wire={:?} losses={:?} plaintext_peaks={:?}",
            result.steps, result.wire, result.losses, result.plaintext_peaks
        );
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn actual_tls_deadline_boundaries_at_flight_partial_output_and_close() {
    for (role, phase) in [
        (Role::Initiator, Phase::Tls),
        (Role::Target, Phase::Tls),
        (Role::Initiator, Phase::ConfirmOut),
        (Role::Target, Phase::CompleteOut),
        (Role::Initiator, Phase::CloseOut),
        (Role::Target, Phase::WaitPeerClose),
    ] {
        for delta in [-1, 0, 1] {
            let result = run_fault(
                false,
                1,
                [true, true],
                false,
                Fault::DeadlineAt(role, phase, delta),
            )
            .unwrap();
            assert!(result.fault_applied);
            let endpoint = if role == Role::Initiator {
                &result.initiator
            } else {
                &result.target
            };
            if delta < 0 {
                assert_eq!(
                    result.initiator.outcome,
                    Some(Outcome::DiagnosticCompleteLocal)
                );
                assert_eq!(
                    result.target.outcome,
                    Some(Outcome::DiagnosticCompleteLocal)
                );
            } else {
                assert_eq!(endpoint.rejection, Some((phase, RejectReason::Deadline)));
                assert_eq!(endpoint.outcome, Some(Outcome::Aborted));
            }
        }
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn terminal_interrupts_prevent_local_commit_after_consent() {
    for (role, phase) in [
        (Role::Initiator, Phase::CloseOut),
        (Role::Target, Phase::WaitPeerClose),
    ] {
        for revoke in [false, true] {
            let result = run_fault(
                false,
                1,
                [true, true],
                false,
                Fault::InterruptOut(role, phase, revoke),
            )
            .unwrap();
            assert!(result.fault_applied);
            let endpoint = if role == Role::Initiator {
                &result.initiator
            } else {
                &result.target
            };
            assert_eq!(endpoint.fact, Some(Fact::LocalAccept));
            assert_eq!(endpoint.outcome, Some(Outcome::Aborted));
            assert_eq!(
                endpoint.rejection,
                Some((
                    phase,
                    if revoke {
                        RejectReason::Revoked
                    } else {
                        RejectReason::Stop
                    }
                ))
            );
        }
    }
}
