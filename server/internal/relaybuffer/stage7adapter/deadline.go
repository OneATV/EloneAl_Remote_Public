//go:build stage7_adapter_candidate

// Package stage7adapter contains isolated implementation candidates.
// It has no listener, runtime caller, routing registration or remote effects.
package stage7adapter

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

var errPhase = errors.New("stage7 transport phase denied")

const (
	preclassLimit = 10 * time.Second
	controlProofLimit = 20 * time.Second
	pairLimit = 6 * time.Second
	ticketLimit = 3 * time.Second
	dataSlotLimit = 3 * time.Second
)

type phase uint8

const (
	unclassified phase = iota
	legacyOnly
	controlUpgrade
	controlProof
	controlActive
	dataUpgrade
	dataAttached
	terminal
)

// deadlineGuard owns the raw connection below TLS. The routing owner
// must validate the HTTP request, current handles, run and reservations
// before invoking classification/promotion; this is not authorization.
// It must serialize phase promotion with completion of the old phase's
// I/O. Raw close is separate from routing slot/worker retirement.
// Immutable data handoff evidence; published only after actual guard
// transitions. Routing reads it without taking the socket setter lock.
type dataGuardProof struct {
	state phase
	until time.Time
	ticketUntil time.Time
}

type deadlineGuard struct {
	mu sync.Mutex
	raw net.Conn
	now func() time.Time
	release func()
	accepted time.Time
	state phase
	cap time.Time
	runUntil time.Time
	upgradeClaimed, upgradeDone bool
	upgradeWriteUntil time.Time
	requestedRead, requestedWrite time.Time
	closeOnce sync.Once
	closeErr error
	dataProof atomic.Pointer[dataGuardProof]
	rawClosed atomic.Bool
}

var _ net.Conn = (*deadlineGuard)(nil)

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// A zero run deadline means service lifetime, never a zero I/O cap.
func capRun(cap,run time.Time)time.Time{
	if run.IsZero(){return cap};return earlier(cap,run)
}

// clamp preserves earlier temporary deadlines (including HTTP read abort).
// A zero requested deadline restores the phase cap, not infinity.
func clamp(requested, cap time.Time) time.Time {
	if requested.IsZero() || cap.Before(requested) {
		return cap
	}
	return requested
}

func newDeadlineGuard(raw net.Conn, accepted time.Time, now func() time.Time, release func()) (*deadlineGuard, error) {
	if raw == nil || now == nil || release == nil {
		// Invalid constructor arguments are caller-owned; no handoff.
		return nil, errPhase
	}
	g := &deadlineGuard{raw: raw, now: now, release: release, accepted: accepted,
		state: unclassified, cap: accepted.Add(preclassLimit)}
	if accepted.IsZero() || now().Before(accepted) || !now().Before(g.cap) {
		_ = g.Close()
		return nil, errPhase
	}
	if err := raw.SetDeadline(g.cap); err != nil {
		_ = g.Close()
		return nil, err
	}
	observed:=now()
	if observed.Before(accepted) || !observed.Before(g.cap) {
		_=g.Close()
		return nil,errPhase
	}
	return g, nil
}

// markTerminal is called only with mu held. finishClose never runs
// under mu: release must be a nonblocking, nonreentrant token return;
// it must never call back into the guard (including Close).
func (g *deadlineGuard) markTerminal() {
	g.state = terminal
	g.dataProof.Store(nil)
}

func (g *deadlineGuard) finishClose() error {
	g.closeOnce.Do(func() {
		g.closeErr = g.raw.Close()
		// An uncertain close keeps the accept token charged.
		if g.closeErr == nil || errors.Is(g.closeErr, net.ErrClosed) {
			g.rawClosed.Store(true)
			g.release()
		}
	})
	return g.closeErr
}

func (g *deadlineGuard) Close() error {
	g.mu.Lock()
	g.markTerminal()
	g.mu.Unlock()
	return g.finishClose()
}

// failLocked consumes mu and terminalizes on any ambiguous transition.
func (g *deadlineGuard) failLocked(err error) error {
	g.markTerminal()
	g.mu.Unlock()
	_ = g.finishClose()
	return err
}

func (g *deadlineGuard) liveLocked(now time.Time) bool {
	return g.state != terminal && !now.Before(g.accepted) &&
		(g.state == legacyOnly || now.Before(g.cap))
}

// selectLegacy is a one-way transition after the external classifier
// validated an existing legacy route. Restore exact requested deadlines,
// not new relative timeouts. Future v2 selection is terminal denial.
func (g *deadlineGuard) requestedLiveLocked(now time.Time) bool {
	return (g.requestedRead.IsZero() || now.Before(g.requestedRead)) &&
		(g.requestedWrite.IsZero() || now.Before(g.requestedWrite))
}

func (g *deadlineGuard) selectLegacy() error {
	g.mu.Lock()
	now := g.now()
	if g.state != unclassified || !g.liveLocked(now) ||
		!g.requestedLiveLocked(now) {
		return g.failLocked(errPhase)
	}
	if err := g.raw.SetReadDeadline(g.requestedRead); err != nil {
		return g.failLocked(err)
	}
	if err := g.raw.SetWriteDeadline(g.requestedWrite); err != nil {
		return g.failLocked(err)
	}
	// Both the old cap and restored deadlines must still be valid
	// after the setters; time may advance during their execution.
	now = g.now()
	if !g.liveLocked(now) || !g.requestedLiveLocked(now) {
		return g.failLocked(errPhase)
	}
	g.state = legacyOnly
	g.mu.Unlock()
	return nil
}

// installLocked consumes mu. Only exact named phase transitions call it.
// Old cap and new cap both apply until promotion completes.
func (g *deadlineGuard) installLocked(next phase, cap, runUntil, extraUntil time.Time) error {
	now := g.now()
	if !g.liveLocked(now) || !now.Before(cap) || (!runUntil.IsZero() && (!now.Before(runUntil) || cap.After(runUntil))) || (!extraUntil.IsZero() && !now.Before(extraUntil)) {
		return g.failLocked(errPhase)
	}
	if err := g.raw.SetDeadline(cap); err != nil {
		return g.failLocked(err)
	}
	now = g.now()
	if !g.liveLocked(now) || !now.Before(cap) || (!runUntil.IsZero() && !now.Before(runUntil)) ||
		(!extraUntil.IsZero() && !now.Before(extraUntil)) {
		return g.failLocked(errPhase)
	}
	g.state, g.cap, g.runUntil = next, cap, runUntil
	if next == controlProof { g.upgradeDone = true }
	if next == dataAttached {
		g.dataProof.Store(&dataGuardProof{state:next,until:cap,ticketUntil:extraUntil})
	}
	g.requestedRead, g.requestedWrite = cap, cap
	g.mu.Unlock()
	return nil
}

func (g *deadlineGuard) selectControl(runUntil time.Time) error {
	g.mu.Lock()
	if g.state != unclassified {
		return g.failLocked(errPhase)
	}
	return g.installLocked(controlUpgrade, capRun(g.accepted.Add(preclassLimit), runUntil), runUntil, time.Time{})
}

// claimUpgrade is one-shot and occurs before Hijack. Selection and slot
// admission are separate prerequisites. Data stays in U after the 101.
func (g *deadlineGuard) claimUpgrade(expected phase) error {
	g.mu.Lock()
	if (expected != controlUpgrade && expected != dataUpgrade) ||
		g.state != expected || !g.liveLocked(g.now()) || g.upgradeClaimed {
		return g.failLocked(errPhase)
	}
	g.upgradeClaimed = true
	g.mu.Unlock()
	return nil
}

// armUpgradeWrite is called only AFTER Hijack's deadline reset.
// The write deadline is immutable across the complete 101 response.
func (g *deadlineGuard) armUpgradeWrite() error {
	g.mu.Lock()
	now := g.now()
	if !g.liveLocked(now) || !g.upgradeClaimed || g.upgradeDone ||
		!g.upgradeWriteUntil.IsZero() ||
		(g.state != controlUpgrade && g.state != dataUpgrade) {
		return g.failLocked(errPhase)
	}
	until := earlier(g.cap, now.Add(500*time.Millisecond))
	if err := g.raw.SetWriteDeadline(until); err != nil {
		return g.failLocked(err)
	}
	now = g.now()
	if !g.liveLocked(now) || !now.Before(until) {
		return g.failLocked(errPhase)
	}
	g.upgradeWriteUntil = until
	g.requestedWrite = until
	g.mu.Unlock()
	return nil
}

// Call only after the sole writer completely submits the fixed 101.
// Both old phase and write deadlines must still hold after promotion.
func (g *deadlineGuard) completeUpgrade() error {
	g.mu.Lock()
	now := g.now()
	if !g.liveLocked(now) || !g.upgradeClaimed || g.upgradeDone ||
		g.upgradeWriteUntil.IsZero() || !now.Before(g.upgradeWriteUntil) {
		return g.failLocked(errPhase)
	}
	switch g.state {
	case controlUpgrade:
		return g.installLocked(controlProof, capRun(g.accepted.Add(controlProofLimit), g.runUntil), g.runUntil, g.upgradeWriteUntil)
	case dataUpgrade:
		g.upgradeDone = true
		g.dataProof.Store(&dataGuardProof{state:dataUpgrade,until:g.cap})
		g.mu.Unlock()
		return nil
	default:
		return g.failLocked(errPhase)
	}
}

func (g *deadlineGuard) controlAuthenticated() error {
	g.mu.Lock()
	if g.state != controlProof || !g.upgradeDone {
		return g.failLocked(errPhase)
	}
	return g.installLocked(controlActive, capRun(g.accepted.Add(30*time.Minute), g.runUntil), g.runUntil, time.Time{})
}

// selectData takes the actual pre-upgrade slot reservation instant,
// supplied by the sole routing owner, never an upgrade completion time.
func (g *deadlineGuard) selectData(reserved, runUntil time.Time) error {
	g.mu.Lock()
	now := g.now()
	if g.state != unclassified || reserved.Before(g.accepted) || reserved.After(now) {
		return g.failLocked(errPhase)
	}
	return g.installLocked(dataUpgrade, capRun(reserved.Add(dataSlotLimit), runUntil), runUntil, time.Time{})
}

// dataValidated follows complete, current, one-use ticket validation
// before U/T/P. The caller owns ticket/handle checks, and may not call
// this again or reconstruct P from now.
func (g *deadlineGuard) dataValidated(ticketUntil, pairUntil time.Time) error {
	g.mu.Lock()
	now := g.now()
	if g.state != dataUpgrade || !g.upgradeDone || !now.Before(ticketUntil) ||
		!now.Before(pairUntil) || ticketUntil.After(pairUntil) {
		return g.failLocked(errPhase)
	}
	return g.installLocked(dataAttached, capRun(pairUntil, g.runUntil), g.runUntil, ticketUntil)
}

func (g *deadlineGuard) effective(t time.Time) time.Time {
	if g.state == legacyOnly {
		return t
	}
	return clamp(t, g.cap)
}

// While the 101 write is in progress, even a later external deadline
// clear cannot extend that operation. Read ownership retains its own cap.
func (g *deadlineGuard) effectiveWrite(t time.Time) time.Time {
	v := g.effective(t)
	if g.upgradeClaimed && !g.upgradeDone && !g.upgradeWriteUntil.IsZero() {
		return clamp(v, g.upgradeWriteUntil)
	}
	return v
}

func (g *deadlineGuard) SetDeadline(t time.Time) error {
	g.mu.Lock()
	if !g.liveLocked(g.now()) {
		return g.failLocked(net.ErrClosed)
	}
	rd, wd := g.effective(t), g.effectiveWrite(t)
	if rd.Equal(wd) {
		if err := g.raw.SetDeadline(rd); err != nil { return g.failLocked(err) }
	} else {
		if err := g.raw.SetReadDeadline(rd); err != nil { return g.failLocked(err) }
		if err := g.raw.SetWriteDeadline(wd); err != nil { return g.failLocked(err) }
	}
	g.requestedRead, g.requestedWrite = t, t
	g.mu.Unlock()
	return nil
}

func (g *deadlineGuard) SetReadDeadline(t time.Time) error {
	g.mu.Lock()
	if !g.liveLocked(g.now()) {
		return g.failLocked(net.ErrClosed)
	}
	if err := g.raw.SetReadDeadline(g.effective(t)); err != nil {
		return g.failLocked(err)
	}
	g.requestedRead = t
	g.mu.Unlock()
	return nil
}

func (g *deadlineGuard) SetWriteDeadline(t time.Time) error {
	g.mu.Lock()
	if !g.liveLocked(g.now()) {
		return g.failLocked(net.ErrClosed)
	}
	if err := g.raw.SetWriteDeadline(g.effectiveWrite(t)); err != nil {
		return g.failLocked(err)
	}
	g.requestedWrite = t
	g.mu.Unlock()
	return nil
}

// No guard mutex is held across a potentially blocking read or write.
// The raw deadline and raw Close interrupt pending I/O. No claim of
// recalling kernel-accepted bytes or hard realtime scheduling.
func (g *deadlineGuard) checkIO() error {
	g.mu.Lock()
	if !g.liveLocked(g.now()) {
		return g.failLocked(net.ErrClosed)
	}
	g.mu.Unlock()
	return nil
}

func (g *deadlineGuard) Read(p []byte) (int, error) {
	if err := g.checkIO(); err != nil {
		return 0, err
	}
	return g.raw.Read(p)
}

func (g *deadlineGuard) Write(p []byte) (int, error) {
	if err := g.checkIO(); err != nil {
		return 0, err
	}
	return g.raw.Write(p)
}

func (g *deadlineGuard) LocalAddr() net.Addr { return g.raw.LocalAddr() }
func (g *deadlineGuard) RemoteAddr() net.Addr { return g.raw.RemoteAddr() }
