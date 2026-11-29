//go:build stage7_adapter_candidate

package stage7adapter

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

var errForward = errors.New("stage7 forwarding stopped")

// The existing consent owner supplies its SAME lock and a synchronous
// snapshot function that derives current Accepted/handles/freshness
// under that lock. No cached client-provided routing decision.
// No network I/O or entropy call in snapshotLocked. Route invalidation
// must also promptly drain pair close work outside that lock.
type forwardingRoute struct {
	lock sync.Locker
	owner *pairOwner
	snapshotLocked func() currentPair
	now func() time.Time
}

func (r forwardingRoute) valid() bool {
	return r.lock!=nil && r.owner!=nil && r.snapshotLocked!=nil && r.now!=nil
}

// Sole private endpoint handoff, after the initial ACK writer and
// initial ticket reader have stopped. Neither may be used again by
// the HTTP/control worker. No socket creation or route registration.
type forwardEndpoint struct {
	id uint64
	guard *deadlineGuard
	conn net.Conn
	reader *frameReader
	writer *frameWriter
	// One serialized writer at a time, including a local pong from the
	// opposite pump. At most two contenders; no application queue.
	writeTurn chan struct{}
}

func newForwardEndpoint(id uint64,g *deadlineGuard,c *tls.Conn,rd *frameReader,wr *frameWriter) (*forwardEndpoint,error) {
	if id==0 || g==nil || c==nil || c.NetConn()!=g ||
		rd==nil || wr==nil || rd.profile!=wireData || wr.profile!=wireData ||
		rd.phase!=wireAwaitBarrier || wr.phase!=wireAwaitBarrier ||
		rd.closed || wr.closed || rd.fragmented || !tlsReadyState(c) {
		return nil,errForward
	}
	return &forwardEndpoint{id:id,guard:g,conn:c,reader:rd,writer:wr,writeTurn:make(chan struct{},1)},nil
}

func tlsReadyState(c *tls.Conn) bool {
	s:=c.ConnectionState()
	return tlsReady(&s)
}

func closeGuards(work [2]*deadlineGuard) {
	for _,g:=range work { if g!=nil { _=g.Close() } }
}

// All route operations use fresh time sampled under the shared lock.
// A stale pump cannot close a later generation or select a destination.
func (r forwardingRoute) permit(gen uint64,src,dst *forwardEndpoint) (time.Time,error) {
	r.lock.Lock()
	now,c:=r.now(),r.snapshotLocked()
	id,until,err:=r.owner.destinationLocked(now,c,src.id,gen)
	s,d:=r.owner.slotLocked(src.id),r.owner.slotLocked(dst.id)
	p:=r.owner.pair
	if err!=nil || p==nil || !p.pumpClaimed || p.pumpExited || id!=dst.id || s==nil || d==nil ||
		s.guard!=src.guard || d.guard!=dst.guard {
		err=errForward
		if p:=r.owner.pair;p!=nil && p.generation==gen { r.owner.closePairLocked() }
	} else {
		until=earlier(until,c.validUntil)
	}
	work:=r.owner.closeWorkLocked()
	r.lock.Unlock()
	closeGuards(work)
	return until,err
}

func (r forwardingRoute) stop(gen uint64,exited bool) {
	r.lock.Lock()
	if p:=r.owner.pair;p!=nil && p.generation==gen {
		r.owner.closePairLocked()
		if exited { r.owner.pumpsExitedLocked(gen) }
	}
	work:=r.owner.closeWorkLocked()
	r.lock.Unlock()
	closeGuards(work)
}

// Write admission and completion both recheck exact current routing.
// The absolute cap starts BEFORE waiting for serialized writer access,
// so contention cannot grant a new 500ms. No lock across network I/O
// except this per-writer ownership token. Never retry a short write.
// The future dispatcher must close raw owners on revocation; bytes
// already submitted before a delivered close are not recallable.
func forwardWrite(ctx context.Context,r forwardingRoute,gen uint64,src,dst,out *forwardEndpoint,opcode byte,payload []byte) error {
	if ctx.Err()!=nil { return errForward }
	cap,err:=r.permit(gen,src,dst)
	if err!=nil { return err }
	until:=earlier(cap,r.now().Add(500*time.Millisecond))
	wait,cancel:=context.WithDeadline(ctx,until)
	defer cancel()
	select {
	case out.writeTurn<-struct{}{}:
		defer func(){<-out.writeTurn}()
	case <-wait.Done():
		return errForward
	}
	if wait.Err()!=nil || !r.now().Before(until) { return errForward }
	fresh,err:=r.permit(gen,src,dst)
	if err!=nil { return err }
	until=earlier(until,fresh)
	if !r.now().Before(until) { return errForward }
	if err:=out.conn.SetWriteDeadline(until);err!=nil { return errForward }
	// Setters may consume time. Revalidate immediately before the
	// synchronous frame submission, without extending the old cap.
	fresh,err=r.permit(gen,src,dst)
	if err!=nil || fresh.Before(until) || wait.Err()!=nil || !r.now().Before(until) { return errForward }
	if err:=out.writer.writeFrame(out.conn,opcode,payload);err!=nil { return errForward }
	if wait.Err()!=nil || !r.now().Before(until) { return errForward }
	fresh,err=r.permit(gen,src,dst)
	if err!=nil || fresh.Before(until) || wait.Err()!=nil || !r.now().Before(until) { return errForward }
	return nil
}

// One fixed borrowed message per direction. No cross-direction
// application queue. A ping is answered locally, never forwarded as
// inner TLS bytes; a close or invalid frame ends the entire pair.
func forwardDirection(ctx context.Context,r forwardingRoute,gen uint64,src,dst *forwardEndpoint) error {
	for {
		if ctx.Err()!=nil { return errForward }
		cap,err:=r.permit(gen,src,dst)
		if err!=nil { return err }
		if err:=src.conn.SetReadDeadline(cap);err!=nil { return errForward }
		if ctx.Err()!=nil || !r.now().Before(cap) { return errForward }
		event,err:=src.reader.next(src.conn)
		// Buffered TLS/WS bytes can be returned without another raw
		// socket read. A fresh routing snapshot cannot extend the
		// already admitted read's original absolute deadline.
		if err!=nil || ctx.Err()!=nil || !r.now().Before(cap) { return errForward }
		fresh,err:=r.permit(gen,src,dst)
		if err!=nil || ctx.Err()!=nil || !r.now().Before(earlier(cap,fresh)) { return errForward }
		switch event.opcode {
		case opBinary:
			if err:=forwardWrite(ctx,r,gen,src,dst,dst,opBinary,event.payload);err!=nil { return err }
		case opPing:
			if err:=forwardWrite(ctx,r,gen,src,dst,src,opPong,event.payload);err!=nil { return err }
		case opPong:
			// Counted by the parser. Does not refresh any deadline.
		case opClose:
			// Terminal raw close, no reflection of status or payload.
			return errForward
		default:
			return errForward
		}
	}
}

// Private source candidate, not reachable from the production server.
// A successful claim transfers both codecs and sockets to precisely two
// workers. Every exit closes raw sockets and joins both workers before
// recording pump retirement. HTTP/socket owners still report their own
// actual exits separately; no slot refund merely on cancellation.
func runForwarding(ctx context.Context,r forwardingRoute,gen uint64,ends [2]*forwardEndpoint) error {
	if ctx==nil || !r.valid() || ends[0]==nil || ends[1]==nil || ends[0]==ends[1] ||
		ends[0].guard==nil || ends[1].guard==nil || ends[0].guard==ends[1].guard ||
		ends[0].reader==nil || ends[1].reader==nil || ends[0].reader==ends[1].reader ||
		ends[0].writer==nil || ends[1].writer==nil || ends[0].writer==ends[1].writer ||
		ends[0].conn==nil || ends[1].conn==nil || ends[0].writeTurn==nil || ends[1].writeTurn==nil {
		return errForward
	}
	// Recheck endpoint identity at the actual handoff, not only creation.
	for _,e:=range ends {
		tc,ok:=e.conn.(*tls.Conn)
		if !ok || tc==nil || tc.NetConn()!=e.guard || !tlsReadyState(tc) ||
			e.reader.profile!=wireData || e.writer.profile!=wireData ||
			e.reader.phase!=wireAwaitBarrier || e.writer.phase!=wireAwaitBarrier ||
			e.reader.closed || e.writer.closed || e.reader.fragmented ||
			len(e.reader.buf)!=dataMessageMax || cap(e.writeTurn)!=1 || len(e.writeTurn)!=0 { return errForward }
	}
	r.lock.Lock()
	cap,err:=r.owner.claimPumpsLocked(r.now(),r.snapshotLocked(),gen,
		[2]uint64{ends[0].id,ends[1].id},[2]*deadlineGuard{ends[0].guard,ends[1].guard})
	work:=r.owner.closeWorkLocked()
	r.lock.Unlock()
	closeGuards(work)
	if err!=nil { return err }
	defer r.stop(gen,true)
	// The ACK owner has finished both writes before this transition.
	for _,e:=range ends {
		if e.reader==nil || e.writer==nil || e.reader.beginOpaque()!=nil || e.writer.beginOpaque()!=nil { return errForward }
		e.reader.budget.stream=true
		e.writer.budget.stream=true
	}
	run,cancel:=context.WithDeadline(ctx,cap)
	defer cancel()
	if run.Err()!=nil { return errForward }
	done:=make(chan struct{},2)
	var workers sync.WaitGroup
	workers.Add(2)
	launch:=func(src,dst *forwardEndpoint) {
		defer workers.Done()
		_ = forwardDirection(run,r,gen,src,dst)
		done<-struct{}{}
	}
	go launch(ends[0],ends[1])
	go launch(ends[1],ends[0])
	select {
	case <-done:
	case <-run.Done():
	}
	cancel()
	r.stop(gen,false)
	workers.Wait()
	return errForward
}

// Compile-time documentation of the bounded I/O dependency.
var _ io.ReadWriter = (*tls.Conn)(nil)
