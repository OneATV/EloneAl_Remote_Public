//go:build stage7_adapter_candidate

package stage7adapter

import (
	"io"
	"time"

	"elonealremote/server/internal/consent"
)

// RoutingSnapshot is trusted process-local metadata supplied only by
// the existing consent owner under its own lock. No wire or IPC caller.
type RoutingSnapshot struct {
	Request [32]byte
	Handles [2]*consent.Connection
	ValidUntil time.Time
}

// ControlRouting exposes only the control-side boundary of pairOwner.
// All methods ending Locked require the existing consentPilot.mu.
// The adapter never creates a second engine or trust registry.
type ControlRouting struct {
	owner *pairOwner
	snapshotLocked func([32]byte,time.Time) RoutingSnapshot
}

func NewControlRouting(runUntil time.Time,snapshot func([32]byte,time.Time) RoutingSnapshot) *ControlRouting {
	if snapshot==nil { return nil }
	return &ControlRouting{owner:newPairOwner(runUntil),snapshotLocked:snapshot}
}

func (b *ControlRouting) snapshot(now time.Time,request probeToken) currentPair {
	s:=b.snapshotLocked(request,now)
	if s.Request!=request { return currentPair{} }
	return currentPair{request:s.Request,handles:s.Handles,validUntil:s.ValidUntil}
}

func (b *ControlRouting) current(now time.Time) currentPair {
	if b.owner.pair==nil { return currentPair{} }
	return b.snapshot(now,b.owner.pair.request)
}

// Entropy outside the existing owner lock, once per consumed command.
func NewTransportToken() ([32]byte,error) { return newProbeTicket() }

func (b *ControlRouting) IssueLocked(now time.Time,actor *consent.Connection,request,raw [32]byte) ([32]byte,uint64,error) {
	if b.owner.pair!=nil && b.owner.pair.request!=request {
		b.owner.tickLocked(now,b.current(now))
		return [32]byte{},0,errPair
	}
	return b.owner.issueLocked(now,b.snapshot(now,request),actor,request,raw)
}

func (b *ControlRouting) DeliveredLocked(now time.Time,generation uint64,actor *consent.Connection,success bool) bool {
	return b.owner.ticketDeliveredLocked(now,b.current(now),generation,actor,success)
}

func (b *ControlRouting) ReconcileLocked(now time.Time) {
	b.owner.tickLocked(now,b.current(now))
	b.owner.retireLocked()
}

func (b *ControlRouting) DisabledLocked() bool { return b.owner.disabled }

func (b *ControlRouting) CloseWorkLocked() [2]io.Closer {
	var out [2]io.Closer
	for i,g:=range b.owner.closeWorkLocked() { if g!=nil { out[i]=g } }
	return out
}

// The sole control writer must use the original ticket deadline and
// recheck this exact pending generation immediately before submission.
func (b *ControlRouting) TicketWriteUntilLocked(now time.Time,generation uint64,actor *consent.Connection) (time.Time,error) {
	c:=b.current(now)
	b.owner.tickLocked(now,c)
	p:=b.owner.pair
	if b.owner.disabled || p==nil || p.state==pairClosing || p.generation!=generation || generation==0 {
		return time.Time{},errPair
	}
	for i,h:=range p.handles {
		t:=p.tickets[i]
		if h==actor && t.issued && !t.delivered && now.Before(t.until) { return earlier(t.until,c.validUntil),nil }
	}
	return time.Time{},errPair
}

func (b *ControlRouting) DisableLocked() {
	b.owner.disableLocked()
	b.owner.retireLocked()
}
