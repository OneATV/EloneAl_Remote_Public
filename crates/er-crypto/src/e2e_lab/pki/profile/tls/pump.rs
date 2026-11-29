//! Bounded in-memory transport primitives. A pump owns accepted byte queues;
//! closing an endpoint does not discard bytes already admitted to the pump.

use std::{
    cell::Cell,
    collections::VecDeque,
    io::{self, IoSlice, Read, Write},
    rc::Rc,
    time::{Duration, Instant},
};

use super::{LabResult, Rejected};

const QUEUE_LIMIT: usize = 4096;
const WIRE_LIMIT: usize = 65_536;
const STEP_LIMIT: usize = 1_048_576;

// Local epochs: real monotonic or controlled by the synthetic scheduler.
#[derive(Clone)]
pub(in crate::e2e_lab) enum Clock {
    Real(Instant),
    Manual(Rc<Cell<u64>>),
}

impl Clock {
    pub(in crate::e2e_lab) fn real() -> Self {
        Self::Real(Instant::now())
    }
    pub(in crate::e2e_lab) fn manual(ms: u64) -> Self {
        Self::Manual(Rc::new(Cell::new(ms)))
    }
    pub(in crate::e2e_lab) fn now(&self) -> LabResult<u64> {
        match self {
            Self::Real(start) => u64::try_from(start.elapsed().as_millis()).map_err(|_| Rejected),
            Self::Manual(ms) => Ok(ms.get()),
        }
    }
    pub(in crate::e2e_lab) fn advance_to(&self, value: u64) -> LabResult<()> {
        match self {
            Self::Manual(ms) if value >= ms.get() => {
                ms.set(value);
                Ok(())
            }
            _ => Err(Rejected),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::e2e_lab) enum Limit {
    Phase,
    Clock,
    Global,
    Steps,
    Wire,
}

pub(in crate::e2e_lab) struct Budget {
    start: Instant,
    steps: usize,
    limit: Duration,
    step_limit: usize,
    phase: Option<(Clock, u64)>,
    failure: Option<Limit>,
}

impl Budget {
    pub(in crate::e2e_lab) fn new(start: Instant) -> Self {
        Self {
            start,
            steps: 0,
            limit: Duration::from_secs(30),
            step_limit: STEP_LIMIT,
            phase: None,
            failure: None,
        }
    }

    pub(in crate::e2e_lab) fn charge(&mut self) -> LabResult<()> {
        self.failure = None;
        // Adapter entry is the logical deadline linearization point.
        if let Some((clock, deadline)) = &self.phase {
            match clock.now() {
                Ok(now) if now >= *deadline => return self.deny(Limit::Phase),
                Err(_) => return self.deny(Limit::Clock),
                Ok(_) => {}
            }
        }
        if self.start.elapsed() >= self.limit {
            return self.deny(Limit::Global);
        }
        if self.steps >= self.step_limit {
            return self.deny(Limit::Steps);
        }
        self.steps += 1;
        Ok(())
    }

    pub(in crate::e2e_lab) fn for_exchange(start: Instant) -> Self {
        Self {
            start,
            steps: 0,
            limit: Duration::from_secs(90),
            step_limit: STEP_LIMIT,
            phase: None,
            failure: None,
        }
    }

    pub(in crate::e2e_lab) fn steps(&self) -> usize {
        self.steps
    }

    fn deny(&mut self, reason: Limit) -> LabResult<()> {
        self.failure = Some(reason);
        Err(Rejected)
    }
    pub(in crate::e2e_lab) fn bind_phase(&mut self, clock: &Clock, deadline: u64) {
        self.phase = Some((clock.clone(), deadline));
    }
    pub(in crate::e2e_lab) fn clear_phase(&mut self) {
        self.phase = None;
    }
    pub(in crate::e2e_lab) fn failure(&self) -> Option<Limit> {
        self.failure
    }
    pub(in crate::e2e_lab) fn exhaust_steps(&mut self) {
        self.step_limit = self.steps;
    }

    fn charge_io(&mut self) -> io::Result<()> {
        self.charge().map_err(|_| io::Error::other("lab budget"))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::e2e_lab) enum End {
    #[default]
    Open,
    Normal,
    Abnormal,
}

#[derive(Default)]
pub(in crate::e2e_lab) struct Direction {
    queue: VecDeque<u8>,
    ready: usize,
    admitted: usize,
    delivered: usize,
    consumed: usize,
    dropped_ready: usize,
    dropped_pending: usize,
    peak: usize,
    end: End,
}

impl Direction {
    pub(in crate::e2e_lab) fn empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub(in crate::e2e_lab) fn readable(&self) -> bool {
        self.ready != 0 || (self.queue.is_empty() && self.end != End::Open)
    }

    pub(in crate::e2e_lab) fn stats(&self) -> (usize, usize, usize, usize) {
        (self.admitted, self.delivered, self.consumed, self.peak)
    }

    pub(in crate::e2e_lab) fn losses(&self) -> (usize, usize, usize) {
        (self.dropped_ready, self.dropped_pending, self.queue.len())
    }

    pub(in crate::e2e_lab) fn consistent(&self) -> bool {
        self.queue.len() <= QUEUE_LIMIT
            && self.peak <= QUEUE_LIMIT
            && self.ready <= self.queue.len()
            && self.admitted <= WIRE_LIMIT
            && self.admitted
                == self.consumed + self.dropped_ready + self.dropped_pending + self.queue.len()
            && self.delivered == self.consumed + self.dropped_ready + self.ready
    }

    pub(in crate::e2e_lab) fn writer<'a>(
        &'a mut self,
        budget: &'a mut Budget,
        limit: usize,
    ) -> Admission<'a> {
        Admission {
            direction: self,
            budget,
            remaining: limit.min(QUEUE_LIMIT),
        }
    }

    pub(in crate::e2e_lab) fn reader<'a>(
        &'a mut self,
        budget: &'a mut Budget,
        limit: usize,
    ) -> Delivery<'a> {
        Delivery {
            direction: self,
            budget,
            remaining: limit.min(QUEUE_LIMIT),
        }
    }

    // Delivery makes bytes available to the receiver without duplicating or
    // releasing them from the directional queue. Only Read consumes them.
    pub(in crate::e2e_lab) fn deliver(
        &mut self,
        limit: usize,
        budget: &mut Budget,
    ) -> LabResult<usize> {
        budget.charge()?;
        let n = (self.queue.len() - self.ready).min(limit).min(QUEUE_LIMIT);
        self.ready += n;
        self.delivered += n;
        Ok(n)
    }

    pub(in crate::e2e_lab) fn retire(&mut self, end: End, budget: &mut Budget) -> LabResult<()> {
        budget.charge()?;
        self.retire_terminal(end)
    }

    // Bounded terminal cleanup admits and consumes no bytes.
    pub(in crate::e2e_lab) fn retire_terminal(&mut self, end: End) -> LabResult<()> {
        if end == End::Open || self.end != End::Open {
            return Err(Rejected);
        }
        self.end = end;
        Ok(())
    }

    // Explicit relay faults for the synthetic integration tests only.
    pub(in crate::e2e_lab) fn corrupt_last(&mut self, budget: &mut Budget) -> LabResult<()> {
        budget.charge()?;
        if self.ready != 0 {
            return Err(Rejected);
        }
        *self.queue.back_mut().ok_or(Rejected)? ^= 1;
        Ok(())
    }

    pub(in crate::e2e_lab) fn duplicate_pending(&mut self, budget: &mut Budget) -> LabResult<()> {
        budget.charge()?;
        let n = self.queue.len();
        if self.ready != 0
            || n == 0
            || n > QUEUE_LIMIT / 2
            || n > WIRE_LIMIT - self.admitted
            || self.end != End::Open
        {
            return Err(Rejected);
        }
        let mut copy = [0; QUEUE_LIMIT / 2];
        for (dst, src) in copy[..n].iter_mut().zip(self.queue.iter()) {
            *dst = *src;
        }
        // Charge the copied ciphertext as a new admission, not a delivery.
        let written = self
            .writer(budget, n)
            .write(&copy[..n])
            .map_err(|_| Rejected)?;
        if written != n {
            return Err(Rejected);
        }
        Ok(())
    }

    // Explicit fault only. A dropped byte is never refunded to the wire
    // admission budget. Track already-delivered and not-yet-delivered loss.
    pub(in crate::e2e_lab) fn discard(
        &mut self,
        limit: usize,
        budget: &mut Budget,
    ) -> LabResult<usize> {
        budget.charge()?;
        let n = limit.min(self.queue.len()).min(QUEUE_LIMIT);
        let ready = n.min(self.ready);
        self.queue.drain(..n);
        self.ready -= ready;
        self.dropped_ready += ready;
        self.dropped_pending += n - ready;
        Ok(n)
    }
}

pub(in crate::e2e_lab) struct Admission<'a> {
    direction: &'a mut Direction,
    budget: &'a mut Budget,
    remaining: usize,
}

impl Write for Admission<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.write_vectored(&[IoSlice::new(bytes)])
    }

    fn write_vectored(&mut self, slices: &[IoSlice<'_>]) -> io::Result<usize> {
        self.budget.charge_io()?;
        if slices.iter().all(|slice| slice.is_empty()) {
            return Ok(0);
        }
        let d = &mut self.direction;
        if d.end != End::Open {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let wire = WIRE_LIMIT - d.admitted;
        if wire == 0 {
            self.budget.failure = Some(Limit::Wire);
            return Err(io::Error::other("lab wire limit"));
        }
        let cap = (QUEUE_LIMIT - d.queue.len()).min(wire).min(self.remaining);
        if cap == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let mut n = 0;
        for slice in slices {
            let take = slice.len().min(cap - n);
            d.queue.extend(&slice[..take]);
            n += take;
            if n == cap {
                break;
            }
        }
        d.admitted += n;
        self.remaining -= n;
        d.peak = d.peak.max(d.queue.len());
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.budget.charge_io()
    }
}

pub(in crate::e2e_lab) struct Delivery<'a> {
    direction: &'a mut Direction,
    budget: &'a mut Budget,
    remaining: usize,
}

impl Read for Delivery<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.budget.charge_io()?;
        if bytes.is_empty() {
            return Ok(0);
        }
        let d = &mut self.direction;
        if d.queue.is_empty() && d.end != End::Open {
            // Raw EOF is not proof of authenticated TLS close_notify.
            return Ok(0);
        }
        let n = d.ready.min(bytes.len()).min(self.remaining);
        if n == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        for dst in &mut bytes[..n] {
            *dst = d
                .queue
                .pop_front()
                .ok_or_else(|| io::Error::other("queue"))?;
        }
        d.ready -= n;
        d.consumed += n;
        self.remaining -= n;
        Ok(n)
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn fifo_delivery_is_separate_from_admission_and_consumption() {
    let mut d = Direction::default();
    let mut budget = Budget::new(Instant::now());
    assert_eq!(d.writer(&mut budget, 4096).write(b"abcdef").unwrap(), 6);
    let mut out = [0; 8];
    assert_eq!(
        d.reader(&mut budget, 4096)
            .read(&mut out)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(d.deliver(3, &mut budget).unwrap(), 3);
    assert_eq!(d.reader(&mut budget, 2).read(&mut out).unwrap(), 2);
    assert_eq!(&out[..2], b"ab");
    assert_eq!(d.deliver(4096, &mut budget).unwrap(), 3);
    assert_eq!(d.reader(&mut budget, 4096).read(&mut out).unwrap(), 4);
    assert_eq!(&out[..4], b"cdef");
    assert!(d.empty());
    assert_eq!((d.admitted, d.delivered, d.consumed, d.peak), (6, 6, 6, 6));
    assert!(d.consistent());
    assert_eq!(
        d.reader(&mut budget, 4096)
            .read(&mut out)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn queue_and_aggregate_vectored_write_limits() {
    let mut d = Direction::default();
    let mut budget = Budget::new(Instant::now());
    let a = [0x11; 3000];
    let b = [0x22; 3000];
    let slices = [IoSlice::new(&a), IoSlice::new(&b)];
    let mut writer = d.writer(&mut budget, 4097);
    assert_eq!(writer.write_vectored(&slices).unwrap(), 4096);
    assert_eq!(
        writer.write(b"x").unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(d.queue.len(), 4096);
    assert_eq!(d.deliver(4096, &mut budget).unwrap(), 4096);
    let mut out = [0; 4097];
    assert_eq!(d.reader(&mut budget, 4097).read(&mut out).unwrap(), 4096);
    assert_eq!(&out[..3000], &a);
    assert!(out[3000..4096].iter().all(|byte| *byte == 0x22));
    let mut writer = d.writer(&mut budget, 3);
    assert_eq!(writer.write(b"ab").unwrap(), 2);
    assert_eq!(writer.write(b"cd").unwrap(), 1);
    assert_eq!(
        writer.write(b"e").unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(d.consistent());
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn wire_budget_charges_new_copies_and_never_refunds_drops() {
    let mut d = Direction::default();
    let mut budget = Budget::new(Instant::now());
    let bytes = [7; QUEUE_LIMIT];
    for _ in 0..16 {
        assert_eq!(
            d.writer(&mut budget, QUEUE_LIMIT).write(&bytes).unwrap(),
            4096
        );
        assert_eq!(d.deliver(1024, &mut budget).unwrap(), 1024);
        assert_eq!(d.discard(4096, &mut budget).unwrap(), 4096);
        assert!(d.consistent());
    }
    assert_eq!(d.admitted, WIRE_LIMIT);
    assert_eq!(d.dropped_ready, 16 * 1024);
    assert_eq!(d.dropped_pending, 16 * 3072);
    assert!(d.writer(&mut budget, 1).write(b"x").is_err());
    assert!(d.empty());
    assert!(d.consistent());
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn retirement_preserves_queue_and_eof_requires_explicit_end() {
    for end in [End::Normal, End::Abnormal] {
        let mut d = Direction::default();
        let mut budget = Budget::new(Instant::now());
        d.writer(&mut budget, 4096).write_all(b"queued").unwrap();
        d.retire(end, &mut budget).unwrap();
        assert!(d.writer(&mut budget, 4096).write(b"x").is_err());
        let mut bytes = [0; 6];
        assert_eq!(
            d.reader(&mut budget, 4096)
                .read(&mut bytes)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        d.deliver(4096, &mut budget).unwrap();
        assert_eq!(d.reader(&mut budget, 4096).read(&mut bytes).unwrap(), 6);
        assert_eq!(&bytes, b"queued");
        assert_eq!(d.reader(&mut budget, 4096).read(&mut bytes).unwrap(), 0);
        assert_eq!(d.end, end);
        assert!(d.retire(end, &mut budget).is_err());
        assert!(d.consistent());
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn step_and_deadline_fail_before_side_effects() {
    let mut d = Direction::default();
    let mut budget = Budget::new(Instant::now());
    budget.steps = STEP_LIMIT - 1;
    assert_eq!(d.writer(&mut budget, 1).write(b"a").unwrap(), 1);
    assert_eq!(budget.steps, STEP_LIMIT);
    assert!(d.writer(&mut budget, 1).write(b"b").is_err());
    assert!(d.deliver(1, &mut budget).is_err());
    assert_eq!((d.admitted, d.delivered), (1, 0));
    let mut expired = Budget::new(Instant::now() - Duration::from_secs(30));
    assert!(d.discard(1, &mut expired).is_err());
    assert!(d.retire(End::Abnormal, &mut expired).is_err());
    assert_eq!(d.queue.len(), 1);
    assert_eq!(d.end, End::Open);
    assert!(d.consistent());
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn phase_deadline_is_checked_inside_each_fifo_adapter() {
    for deadline in [30_000, 60_000] {
        for now in [deadline - 1, deadline, deadline + 1] {
            let clock = Clock::manual(deadline - 2);
            let other = Clock::manual(7);
            let mut budget = Budget::for_exchange(Instant::now());
            let mut direction = Direction::default();
            budget.bind_phase(&clock, deadline);
            budget.charge().unwrap();
            direction.writer(&mut budget, 1).write_all(b"a").unwrap();
            clock.advance_to(now).unwrap();
            let before = direction.stats();
            let mut out = [0];
            if now < deadline {
                assert_eq!(direction.writer(&mut budget, 1).write(b"b").unwrap(), 1);
                assert_eq!(direction.deliver(1, &mut budget).unwrap(), 1);
                assert_eq!(direction.reader(&mut budget, 1).read(&mut out).unwrap(), 1);
            } else {
                assert!(direction.writer(&mut budget, 1).write(b"b").is_err());
                assert_eq!(budget.failure(), Some(Limit::Phase));
                assert!(direction.deliver(1, &mut budget).is_err());
                assert!(direction.reader(&mut budget, 1).read(&mut out).is_err());
                assert_eq!(direction.stats(), before);
                direction.retire_terminal(End::Abnormal).unwrap();
                budget.bind_phase(&other, 8);
                assert_eq!(direction.deliver(1, &mut budget).unwrap(), 1);
                assert_eq!(direction.reader(&mut budget, 1).read(&mut out).unwrap(), 1);
            }
            assert_eq!(out, [b'a']);
            assert!(direction.consistent());
        }
    }
}
