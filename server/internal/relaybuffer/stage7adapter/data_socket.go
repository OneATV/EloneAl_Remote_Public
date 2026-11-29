//go:build stage7_adapter_candidate

package stage7adapter

import (
	"context"
	"crypto/tls"
	"net/http"
	"sync"
	"time"
)

// All fields (except channel reception) belong to the same consent
// owner lock. A single coordinator is one of the two existing HTTP
// socket owners, never a third worker. No application payload queue.
type dataEndpoint struct {
	id uint64
	guard *deadlineGuard
	conn *tls.Conn
	reader *frameReader
	writer *frameWriter
}
type dataHandoff struct {
	ends [2]*dataEndpoint
	ready,done chan struct{}
	readyClosed,claimed,finished bool
}

func newDataHandoff() *dataHandoff {
	return &dataHandoff{ready:make(chan struct{}),done:make(chan struct{})}
}
func (h *dataHandoff) signalReady() {
	if !h.readyClosed { close(h.ready);h.readyClosed=true }
}

// Register only after actual ticket consumption and guard promotion.
// Both promoted endpoints may be published in either order.
func (o *pairOwner) publishDataLocked(gen uint64,role pairRole,e *dataEndpoint) (*dataHandoff,error) {
	p:=o.pair
	if p==nil || p.generation!=gen || p.state==pairClosing || role>pairHost ||
		e==nil || e.guard==nil || p.slots[role]!=e.id { return nil,errPair }
	s:=o.slotLocked(e.id)
	if s==nil || s.guard!=e.guard || s.closing || !s.promoted || s.role!=role {
		return nil,errPair
	}
	if p.data==nil { p.data=newDataHandoff() }
	h:=p.data
	if h.claimed || h.ends[role]!=nil { return nil,errPair }
	h.ends[role]=e
	if p.state==pairBoth && h.ends[0]!=nil && h.ends[1]!=nil { h.signalReady() }
	return h,nil
}

func (o *pairOwner) claimDataLocked(gen uint64,h *dataHandoff) bool {
	p:=o.pair
	if o.disabled || p==nil || p.generation!=gen || p.state!=pairBoth ||
		h==nil || p.data!=h || h.claimed || h.finished || !h.readyClosed ||
		h.ends[0]==nil || h.ends[1]==nil { return false }
	h.claimed=true
	return true
}

func (o *pairOwner) finishDataLocked(gen uint64,h *dataHandoff) {
	p:=o.pair
	if p==nil || p.generation!=gen || p.data!=h || !h.claimed || h.finished || (p.pumpClaimed && !p.pumpExited) { return }
	o.closePairLocked()
	h.finished=true
	close(h.done)
}

type dataRoute struct {
	lock sync.Locker
	b *ControlRouting
}

func (r dataRoute) change(fn func(time.Time,currentPair)) {
	r.lock.Lock()
	now:=time.Now()
	c:=r.b.current(now)
	r.b.owner.tickLocked(now,c)
	fn(now,c)
	work:=r.b.owner.closeWorkLocked()
	r.lock.Unlock()
	closeGuards(work)
}

func (r dataRoute) finishSlot(id uint64,g *deadlineGuard) {
	// Caller no longer reads/writes and any shared coordinator has
	// returned. Raw close and actual owner retirement are distinct.
	_=g.Close()
	r.change(func(_ time.Time,_ currentPair){
		r.b.owner.exitedLocked(id,g,g.rawClosed.Load())
		r.b.owner.retireLocked()
	})
}

func (r dataRoute) lose(id uint64,g *deadlineGuard) {
	r.change(func(_ time.Time,_ currentPair){r.b.owner.loseLocked(id,g)})
}

func (r dataRoute) ack(ctx context.Context,gen uint64,e *dataEndpoint) error {
	var until time.Time
	var err error
	r.change(func(now time.Time,c currentPair){
		until,err=r.b.owner.startAckLocked(now,c,e.id,gen)
		if err==nil {until=earlier(until,c.validUntil)}
	})
	if err!=nil || ctx.Err()!=nil || !time.Now().Before(until) ||
		e.conn.SetWriteDeadline(until)!=nil {return errPair}
	// Fresh check after setter, before complete binary 02 submission.
	ok:=false
	r.change(func(now time.Time,c currentPair){
		p,s:=r.b.owner.pair,r.b.owner.slotLocked(e.id)
		ok=p!=nil && p.generation==gen && p.state==pairBoth &&
			p.data!=nil && p.data.claimed && !p.data.finished &&
			s!=nil && s.guard==e.guard && s.generation==gen && !s.closing &&
			!p.acked[s.role] && !p.ackUntil[s.role].IsZero() &&
			now.Before(until) && !c.validUntil.Before(until)
	})
	if !ok || ctx.Err()!=nil || !time.Now().Before(until) {return errPair}
	success:=e.writer.writeFrame(e.conn,opBinary,[]byte{2})==nil &&
		ctx.Err()==nil && time.Now().Before(until)
	r.change(func(now time.Time,c currentPair){
		ok=r.b.owner.finishAckLocked(now,c,e.id,gen,success && ctx.Err()==nil && now.Before(until) && !c.validUntil.Before(until))
	})
	if !ok {return errPair}
	return nil
}

// Owns both codecs after the two endpoints explicitly publish them.
// No other data owner performs I/O until the coordinator has joined.
func (r dataRoute) coordinate(ctx context.Context,gen uint64,h *dataHandoff) error {
	defer r.change(func(_ time.Time,_ currentPair){r.b.owner.finishDataLocked(gen,h)})
	var ends [2]*forwardEndpoint
	for i,e:=range h.ends {
		if err:=r.ack(ctx,gen,e);err!=nil {return err}
		ep,err:=newForwardEndpoint(e.id,e.guard,e.conn,e.reader,e.writer)
		if err!=nil {return err}
		ends[i]=ep
	}
	return runForwarding(ctx,forwardingRoute{
		lock:r.lock,owner:r.b.owner,now:time.Now,
		snapshotLocked:func()currentPair{return r.b.current(time.Now())},
	},gen,ends)
}

// Wait for both promoted endpoints and both completed control ACKs.
// On cancellation close the exact slot/pair. If a coordinator already
// owns both endpoints, wait for its actual exit before slot retirement.
func (r dataRoute) wait(ctx context.Context,gen uint64,h *dataHandoff,e *dataEndpoint,until time.Time) error {
	wait,cancel:=context.WithDeadline(ctx,until)
	defer cancel()
	select {
	case <-h.ready:
	case <-wait.Done():
		r.lose(e.id,e.guard)
	}
	leader,claimed:=false,false
	r.change(func(_ time.Time,_ currentPair){
		if wait.Err()==nil {leader=r.b.owner.claimDataLocked(gen,h)} else {r.b.owner.loseLocked(e.id,e.guard)}
		claimed=h.claimed
	})
	if leader {return r.coordinate(wait,gen,h)}
	if claimed {
		select {
		case <-h.done:
		case <-wait.Done():
			r.lose(e.id,e.guard)
			<-h.done
		}
	}
	return errPair
}

// Read the first complete ticket under the original U. Bounded
// service frames can be answered locally; never refresh the timer.
func readDataTicket(ctx context.Context,c *tls.Conn,rd *frameReader,wr *frameWriter,u time.Time) (probeToken,error) {
	var raw probeToken
	if c.SetReadDeadline(u)!=nil {return raw,errPair}
	for ctx.Err()==nil && time.Now().Before(u) {
		ev,err:=rd.next(c)
		if err!=nil || ctx.Err()!=nil || !time.Now().Before(u) {return raw,errPair}
		switch ev.opcode {
		case opBinary:
			if len(ev.payload)!=33 || ev.payload[0]!=1 {return raw,errPair}
			copy(raw[:],ev.payload[1:])
			clear(ev.payload)
			return raw,nil
		case opPing:
			until:=earlier(u,time.Now().Add(500*time.Millisecond))
			if c.SetWriteDeadline(until)!=nil || !time.Now().Before(until) ||
				wr.writeFrame(c,opPong,ev.payload)!=nil || !time.Now().Before(until) {return raw,errPair}
		case opPong:
		default:return raw,errPair
		}
	}
	return raw,errPair
}

// Tagged, unmounted candidate handler. Caller has verified the source
// perimeter and supplied the SAME control routing owner and lock.
// No active listener, no public admission, no inner TLS termination.
func (b *ControlRouting) RunDataCandidate(ctx context.Context,lock sync.Locker,w http.ResponseWriter,req *http.Request,host string) error {
	id,ok:=upgradeIdentityFor(req)
	if !ok {return errPair}
	g:=id.guard
	defer g.Close()
	if ctx==nil || lock==nil || b==nil || b.owner==nil || ctx.Err()!=nil {return errPair}
	if _,err:=validateUpgrade(req,host,wireData);err!=nil {return err}
	r:=dataRoute{lock:lock,b:b}
	var slot uint64
	var reserved,u,runUntil time.Time
	var err error
	r.change(func(now time.Time,c currentPair){
		if ctx.Err()!=nil {err=errPair;return}
		reserved=now
		runUntil=b.owner.runUntil
		slot,u,err=b.owner.reserveSlotLocked(now,c,g)
	})
	if err!=nil {return err}
	defer r.finishSlot(slot,g)
	if err=g.selectData(reserved,runUntil);err!=nil {return err}
	conn,err:=upgradeProbe(w,req,host,wireData)
	if err!=nil {return err}
	upgraded:=false
	r.change(func(now time.Time,c currentPair){
		if ctx.Err()!=nil {b.owner.loseLocked(slot,g);return}
		upgraded=b.owner.upgradedLocked(now,c,slot,g)
	})
	if !upgraded {return errPair}
	var buffer [dataMessageMax]byte
	rd,err:=newFrameReader(wireData,buffer[:])
	if err!=nil {return err}
	wr,err:=newFrameWriter(wireData)
	if err!=nil {return err}
	raw,err:=readDataTicket(ctx,conn,rd,wr,u)
	if err!=nil {return err}
	var binding attachBinding
	r.change(func(now time.Time,c currentPair){
		if ctx.Err()!=nil {b.owner.loseLocked(slot,g);err=errPair;return}
		binding,err=b.owner.attachLocked(now,c,slot,g,raw)
	})
	clear(raw[:])
	if err!=nil {return err}
	err=g.dataValidated(binding.ticketUntil,binding.pairUntil)
	e:=&dataEndpoint{id:slot,guard:g,conn:conn,reader:rd,writer:wr}
	var handoff *dataHandoff
	r.change(func(now time.Time,c currentPair){
		if !b.owner.promotedLocked(now,c,slot,binding.generation,g,err==nil && ctx.Err()==nil) {err=errPair;return}
		handoff,err=b.owner.publishDataLocked(binding.generation,binding.role,e)
	})
	if err!=nil {return err}
	return r.wait(ctx,binding.generation,handoff,e,binding.pairUntil)
}
