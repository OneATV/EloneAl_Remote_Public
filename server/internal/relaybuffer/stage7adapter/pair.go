//go:build stage7_adapter_candidate

package stage7adapter

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math"
	"time"

	"elonealremote/server/internal/consent"
)

var errPair = errors.New("stage7 pair denied")

type probeToken [32]byte
type pairRole uint8

const (
	pairViewer pairRole = iota
	pairHost
)

type pairState uint8

const (
	pairReserved pairState = iota + 1
	pairHalf
	pairBoth
	pairForwarding
	pairClosing
)

// Supplied only by the existing routing owner, while its lock is held:
// exact Accepted request and current authenticated v2 control handles,
// requester first, target second. Not an Authority grant or client input.
type currentPair struct {
	request probeToken
	handles [2]*consent.Connection
	validUntil time.Time
}

func (c currentPair) valid(now time.Time) bool {
	return c.request != (probeToken{}) && c.handles[0] != nil &&
		c.handles[1] != nil && c.handles[0] != c.handles[1] &&
		now.Before(c.validUntil)
}

type pairTicket struct {
	digest probeToken
	until time.Time
	issued, consumed, delivered bool
}

type dataSlot struct {
	id uint64
	guard *deadlineGuard
	until time.Time
	upgraded, promoted, closing bool
	generation uint64
	role pairRole
}

type relayPair struct {
	generation uint64
	request probeToken
	handles [2]*consent.Connection
	until time.Time
	state pairState
	tickets [2]pairTicket
	slots [2]uint64
	ackUntil [2]time.Time
	acked [2]bool
	pumpClaimed, pumpExited bool
	data *dataHandoff
}

// Every Locked method and field access must use the SAME existing
// consent owner lock. There is no parallel authorization registry.
// Close work is taken under that lock and performed outside it.
// Slot release requires raw close AND worker exit; no network I/O,
// RNG, deadline setters or joins under the routing lock.
// No runtime caller, listener or endpoint is installed here.
type pairOwner struct {
	pair *relayPair
	slots [2]dataSlot
	retained map[probeToken]time.Time
	spent map[probeToken]time.Time
	attempts [12]time.Time
	attemptCount int
	nextGeneration, nextSlot uint64
	last, runUntil time.Time
	disabled bool
}

func newPairOwner(runUntil time.Time) *pairOwner {
	return &pairOwner{runUntil:runUntil,retained:make(map[probeToken]time.Time),spent:make(map[probeToken]time.Time)}
}

// Run outside routing lock. Failure or all-zero denies without retry.
func newProbeTicket() (probeToken,error) {
	var t probeToken
	if _,err:=rand.Read(t[:]); err!=nil || t==(probeToken{}) {
		return probeToken{},errPair
	}
	return t,nil
}

func (o *pairOwner) slotLocked(id uint64) *dataSlot {
	if id==0 { return nil }
	for i:=range o.slots {
		if o.slots[i].id==id { return &o.slots[i] }
	}
	return nil
}

func (o *pairOwner) closePairLocked() {
	p:=o.pair
	if p==nil { return }
	p.state=pairClosing
	if p.data!=nil { p.data.signalReady() }
	for i:=range o.slots {
		s:=&o.slots[i]
		if s.id!=0 && s.generation==p.generation { s.closing=true }
	}
}

func (o *pairOwner) disableLocked() {
	o.disabled=true
	o.closePairLocked()
	for i:=range o.slots {
		if o.slots[i].id!=0 { o.slots[i].closing=true }
	}
}

// A disabled owner additionally requires the future dispatcher to
// invalidate both v2 controls. Never invalidate legacy on this basis.
func (o *pairOwner) closeWorkLocked() [2]*deadlineGuard {
	var work [2]*deadlineGuard
	for i,s:=range o.slots {
		if s.closing { work[i]=s.guard }
	}
	return work
}

func (o *pairOwner) pairLiveLocked(now time.Time,c currentPair) bool {
	p:=o.pair
	if p==nil || p.state==pairClosing || !c.valid(now) ||
		c.request!=p.request || c.handles!=p.handles || !now.Before(p.until) {
		return false
	}
	for i,t:=range p.tickets {
		if t.issued && !t.consumed && !now.Before(t.until) { return false }
		if !t.delivered && t.issued && !now.Before(t.until) { return false }
		if !p.acked[i] && !p.ackUntil[i].IsZero() && !now.Before(p.ackUntil[i]) { return false }
		if p.slots[i]!=0 {
			s:=o.slotLocked(p.slots[i])
			if s==nil || s.closing || s.generation!=p.generation || s.role!=pairRole(i) { return false }
			if s.promoted {
				proof:=s.guard.dataProof.Load()
				if proof==nil || proof.state!=dataAttached || !proof.until.Equal(p.until) { return false }
			}
			if !s.promoted && (!now.Before(s.until) || !now.Before(t.until)) { return false }
			if (p.state==pairBoth || p.state==pairForwarding) && (!s.promoted || !t.delivered) { return false }
		} else if p.state==pairBoth || p.state==pairForwarding { return false }
	}
	return true
}

func (o *pairOwner) tickLocked(now time.Time,c currentPair) bool {
	if now.IsZero() || (!o.last.IsZero() && now.Before(o.last)) ||
		(!o.runUntil.IsZero() && !now.Before(o.runUntil)) {
		o.disableLocked()
		return false
	}
	o.last=now
	if o.disabled { return false }
	// Retain replay tombstones through the maximum accepted-consent
	// lifetime plus terminal retention. Expired requests cannot become live again.
	for id,until:=range o.retained{if !now.Before(until){delete(o.retained,id)}}
	for digest,until:=range o.spent{if !now.Before(until){delete(o.spent,digest)}}
	if o.pair!=nil && !o.pairLiveLocked(now,c) { o.closePairLocked() }
	for i:=range o.slots {
		s:=&o.slots[i]
		if s.id!=0 && s.generation==0 && !now.Before(s.until) { s.closing=true }
	}
	return true
}

// Caller: authenticated v2 actor, strictly decoded next command,
// active lookup and exact current routing snapshot under owner lock.
// Random bytes generated once outside that lock. Only digest persists.
// Returned ticket belongs solely to that actor's one control ACK.
func (o *pairOwner) issueLocked(now time.Time,c currentPair,actor *consent.Connection,request,raw probeToken) (probeToken,uint64,error) {
	var zero probeToken
	if !o.tickLocked(now,c) || !c.valid(now) || request!=c.request || actor==nil { return zero,0,errPair }
	var role pairRole
	switch actor {
	case c.handles[0]: role=pairViewer
	case c.handles[1]: role=pairHost
	default: return zero,0,errPair
	}
	if o.pair!=nil && (o.pair.state==pairClosing || o.pair.request!=request || o.pair.handles!=c.handles) { return zero,0,errPair }
	if o.pair!=nil && o.pair.tickets[role].issued { o.closePairLocked(); return zero,0,errPair }
	if raw==zero { o.closePairLocked(); return zero,0,errPair }
	digest:=sha256.Sum256(raw[:])
	if _,used:=o.spent[digest];used { o.disableLocked(); return zero,0,errPair }
	retainUntil:=now.Add(consent.SessionTTL+time.Minute)
	if o.pair==nil {
		if _,used:=o.retained[request];used { return zero,0,errPair }
		if o.nextGeneration==math.MaxUint64 {
			o.disableLocked()
			return zero,0,errPair
		}
		o.nextGeneration++
		o.retained[request]=retainUntil
		o.pair=&relayPair{generation:o.nextGeneration,request:request,handles:c.handles,
			until:capRun(now.Add(pairLimit),o.runUntil),state:pairReserved}
	}
	p:=o.pair
	o.spent[digest]=retainUntil
	p.tickets[role]=pairTicket{digest:digest,until:earlier(now.Add(ticketLimit),p.until),issued:true}
	return raw,p.generation,nil
}

func (o *pairOwner) maybeBothLocked() {
	p:=o.pair
	if p==nil || p.state==pairClosing || p.state==pairForwarding { return }
	for i,id:=range p.slots {
		s:=o.slotLocked(id)
		if s==nil || !s.promoted || s.closing || !p.tickets[i].delivered { return }
	}
	p.state=pairBoth
	if p.data!=nil && p.data.ends[0]!=nil && p.data.ends[1]!=nil { p.data.signalReady() }
}

// Exact issuing control owner reports full successful ACK write.
// A client can attach after receiving bytes but before this completion
// callback; hold both data ACKs until both control writes are confirmed.
func (o *pairOwner) ticketDeliveredLocked(now time.Time,c currentPair,gen uint64,actor *consent.Connection,success bool) bool {
	o.tickLocked(now,c)
	p:=o.pair
	if p==nil || gen!=p.generation || p.state==pairClosing || o.disabled { return false }
	i:=-1
	for j,h:=range p.handles { if h==actor { i=j } }
	if i<0 || !p.tickets[i].issued || p.tickets[i].delivered { return false }
	if !success || !now.Before(p.tickets[i].until) { o.closePairLocked(); return false }
	p.tickets[i].delivered=true
	o.maybeBothLocked()
	return true
}

// Reserve before upgrade; rolling 12-attempt window, two data slots.
// Caller arms guard with the original reservation instant outside lock.
func (o *pairOwner) reserveSlotLocked(now time.Time,c currentPair,g *deadlineGuard) (uint64,time.Time,error) {
	if !o.tickLocked(now,c) || g==nil { return 0,time.Time{},errPair }
	free:=-1
	for i,s:=range o.slots {
		if s.id!=0 && s.guard==g { return 0,time.Time{},errPair }
		if s.id==0 && free<0 { free=i }
	}
	if free<0 { return 0,time.Time{},errPair }
	n:=0
	for i:=0;i<o.attemptCount;i++ {
		if now.Sub(o.attempts[i])<time.Minute { o.attempts[n]=o.attempts[i]; n++ }
	}
	o.attemptCount=n
	if n==len(o.attempts) { return 0,time.Time{},errPair }
	if o.nextSlot==math.MaxUint64 { o.disableLocked(); return 0,time.Time{},errPair }
	o.attempts[n]=now
	o.attemptCount++
	o.nextSlot++
	u:=capRun(now.Add(dataSlotLimit),o.runUntil)
	o.slots[free]=dataSlot{id:o.nextSlot,guard:g,until:u}
	return o.nextSlot,u,nil
}

func (o *pairOwner) upgradedLocked(now time.Time,c currentPair,id uint64,g *deadlineGuard) bool {
	o.tickLocked(now,c)
	s:=o.slotLocked(id)
	if s==nil || s.guard!=g || s.upgraded { return false }
	proof:=g.dataProof.Load()
	if o.disabled || s.closing || !now.Before(s.until) || proof==nil ||
		proof.state!=dataUpgrade || !proof.until.Equal(s.until) { s.closing=true; return false }
	s.upgraded=true
	return true
}

type attachBinding struct {
	generation uint64
	role pairRole
	ticketUntil,pairUntil time.Time
}

// Complete first binary message already validated by frameReader.
// Unknown/replayed ticket closes only that slot. Exact role derived
// from digest; promotion of actual guard outside lock must subsequently
// be confirmed before the original U/T/P and before any ACK.
func (o *pairOwner) attachLocked(now time.Time,c currentPair,id uint64,g *deadlineGuard,raw probeToken) (attachBinding,error) {
	o.tickLocked(now,c)
	s:=o.slotLocked(id)
	p:=o.pair
	if s==nil || s.guard!=g || s.generation!=0 { return attachBinding{},errPair }
	if o.disabled || s.closing || !s.upgraded || !now.Before(s.until) ||
		raw==(probeToken{}) || p==nil || p.state==pairClosing {
		s.closing=true
		return attachBinding{},errPair
	}
	digest:=sha256.Sum256(raw[:])
	for i:=range p.tickets {
		t:=&p.tickets[i]
		if !t.issued || t.digest!=digest { continue }
		if t.consumed || p.slots[i]!=0 { s.closing=true; return attachBinding{},errPair }
		if !now.Before(t.until) || !o.pairLiveLocked(now,c) {
			s.closing=true
			o.closePairLocked()
			return attachBinding{},errPair
		}
		t.consumed=true
		s.generation,s.role=p.generation,pairRole(i)
		p.slots[i]=id
		p.state=pairHalf
		return attachBinding{p.generation,pairRole(i),t.until,p.until},nil
	}
	s.closing=true
	return attachBinding{},errPair
}

func (o *pairOwner) promotedLocked(now time.Time,c currentPair,id,gen uint64,g *deadlineGuard,success bool) bool {
	o.tickLocked(now,c)
	s:=o.slotLocked(id)
	p:=o.pair
	if s==nil || s.guard!=g || gen==0 || s.generation!=gen || p==nil || p.generation!=gen || s.promoted { return false }
	proof:=g.dataProof.Load()
	if o.disabled || s.closing || p.state==pairClosing || !success || !now.Before(s.until) ||
		!now.Before(p.tickets[s.role].until) || proof==nil || proof.state!=dataAttached ||
		!proof.until.Equal(p.until) || !proof.ticketUntil.Equal(p.tickets[s.role].until) {
		o.closePairLocked()
		return false
	}
	s.promoted=true
	o.maybeBothLocked()
	return true
}

// Sole writer uses returned fixed deadline for complete binary 02.
// No second admission. Pair state stays Both until both writes complete.
func (o *pairOwner) startAckLocked(now time.Time,c currentPair,id,gen uint64) (time.Time,error) {
	o.tickLocked(now,c)
	p,s:=o.pair,o.slotLocked(id)
	if o.disabled || p==nil || s==nil || gen==0 || p.generation!=gen || s.generation!=gen ||
		s.closing || p.state!=pairBoth || !p.ackUntil[s.role].IsZero() { return time.Time{},errPair }
	until:=earlier(now.Add(500*time.Millisecond),p.until)
	p.ackUntil[s.role]=until
	return until,nil
}

func (o *pairOwner) finishAckLocked(now time.Time,c currentPair,id,gen uint64,success bool) bool {
	o.tickLocked(now,c)
	p,s:=o.pair,o.slotLocked(id)
	if o.disabled || p==nil || s==nil || gen==0 || p.generation!=gen || s.generation!=gen ||
		s.closing || p.state!=pairBoth || p.acked[s.role] || p.ackUntil[s.role].IsZero() { return false }
	if !success || !now.Before(p.ackUntil[s.role]) { o.closePairLocked(); return false }
	p.acked[s.role]=true
	if p.acked[0] && p.acked[1] { p.state=pairForwarding }
	return true
}

// Returns exact other slot only while both ACKs completed and the
// current routing snapshot still matches. The future bounded pumps
// must recheck at every submission, enforce immutable write budgets,
// and close both on failure. No payload API or pump included here.
func (o *pairOwner) destinationLocked(now time.Time,c currentPair,id,gen uint64) (uint64,time.Time,error) {
	o.tickLocked(now,c)
	p,s:=o.pair,o.slotLocked(id)
	if o.disabled || p==nil || s==nil || gen==0 || p.generation!=gen || s.generation!=gen ||
		s.closing || p.state!=pairForwarding { return 0,time.Time{},errPair }
	return p.slots[1-s.role],p.until,nil
}

func (o *pairOwner) loseLocked(id uint64,g *deadlineGuard) {
	s:=o.slotLocked(id)
	if s==nil || s.guard!=g { return }
	s.closing=true
	if s.generation!=0 && o.pair!=nil && s.generation==o.pair.generation { o.closePairLocked() }
}

// Called only after actual owner exit and confirmed raw close, not
// on cancel request. Unknown close retains the slot permanently.
func (o *pairOwner) exitedLocked(id uint64,g *deadlineGuard,rawClosed bool) bool {
	s:=o.slotLocked(id)
	if s==nil || s.guard!=g { return false }
	o.loseLocked(id,g)
	if !rawClosed || !g.rawClosed.Load() { return false }
	if o.pair!=nil && s.generation==o.pair.generation {
		p:=o.pair
		if p.pumpClaimed && !p.pumpExited { return false }
		if p.data!=nil && p.data.claimed && !p.data.finished { return false }
	}
	*s=dataSlot{}
	return true
}

func (o *pairOwner) retireLocked() bool {
	p:=o.pair
	if p==nil || p.state!=pairClosing { return false }
	for _,s:=range o.slots { if s.id!=0 && s.generation==p.generation { return false } }
	o.pair=nil
	return true
}

// Claim exactly once, before transferring reader/writer ownership from
// the two ACK owners. Both endpoint identities must be in role order.
func (o *pairOwner) claimPumpsLocked(now time.Time,c currentPair,gen uint64,ids [2]uint64,guards [2]*deadlineGuard) (time.Time,error) {
	o.tickLocked(now,c)
	p:=o.pair
	if o.disabled || p==nil || gen==0 || p.generation!=gen ||
		p.state!=pairForwarding || p.pumpClaimed || p.slots!=ids { return time.Time{},errPair }
	for i,id:=range ids {
		s:=o.slotLocked(id)
		if s==nil || s.guard!=guards[i] || s.closing || !s.promoted { return time.Time{},errPair }
	}
	p.pumpClaimed=true
	return p.until,nil
}

func (o *pairOwner) pumpsExitedLocked(gen uint64) {
	p:=o.pair
	if p==nil || gen==0 || p.generation!=gen || !p.pumpClaimed { return }
	o.closePairLocked()
	p.pumpExited=true
}
