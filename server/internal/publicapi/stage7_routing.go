//go:build stage7_adapter_candidate

package publicapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"encoding/hex"
	"io"
	"sync"
	"time"

	"elonealremote/server/internal/consent"
	"elonealremote/server/internal/identity"
	"elonealremote/server/internal/presence"
	"elonealremote/server/internal/relaybuffer/stage7adapter"
)

// Signal-only closer: legacy invalidation may call Close while holding
// p.mu. The actual v2 socket owner must observe Done, close the raw
// guard outside that lock and join its worker before slot release.
// This source does not start that owner or mount a handler.
type probeCloseSignal struct {
	once sync.Once
	done chan struct{}
}

func newProbeCloseSignal() *probeCloseSignal { return &probeCloseSignal{done:make(chan struct{})} }
func (s *probeCloseSignal) Close() error { s.once.Do(func(){close(s.done)});return nil }
func (s *probeCloseSignal) cancelled() bool {
	select { case <-s.done:return true;default:return false }
}

type probeRouting struct {
	pilot *consentPilot
	pairs *stage7adapter.ControlRouting
	runUntil time.Time
}

// Same consentPilot, same engine, same known/live maps, same lock.
// Construct once for a finite candidate run, not per socket/request.
// No second trust registry, listener, or independently admitted cohort.
func newProbeRouting(p *consentPilot,runUntil time.Time) *probeRouting {
	if p==nil || p.lookup==nil || p.engine==nil { return nil }
	p.mu.Lock()
	defer p.mu.Unlock()
	now:=time.Now()
	if p.probeBound || (!runUntil.IsZero() && (!now.Before(runUntil) || runUntil.After(now.Add(120*time.Second)))) { return nil }
	r:=&probeRouting{pilot:p,runUntil:runUntil}
	r.pairs=stage7adapter.NewControlRouting(runUntil,r.snapshotLocked)
	if r.pairs==nil { return nil }
	p.probeBound=true
	return r
}

func probePeerLive(peer *consentPeer,now time.Time) bool {
	if peer==nil || !peer.probe || peer.last.IsZero() || now.Before(peer.last) ||
		!now.Before(peer.last.Add(presence.Freshness)) { return false }
	s,ok:=peer.socket.(*probeCloseSignal)
	return ok && s!=nil && !s.cancelled()
}

// Exact requester/target order comes from Engine, not from the client.
// Called only under p.mu. Snapshot contains no Authority grant.
func (r *probeRouting) snapshotLocked(request [32]byte,now time.Time) stage7adapter.RoutingSnapshot {
	if request==([32]byte{}) { return stage7adapter.RoutingSnapshot{} }
	id:=hex.EncodeToString(request[:])
	req,err:=r.pilot.engine.AcceptedRequest(id)
	if err!=nil{return stage7adapter.RoutingSnapshot{}}
	from,to:=r.pilot.live[req.RequesterID],r.pilot.live[req.TargetID]
	if from==nil || to==nil || !probePeerLive(from,now) || !probePeerLive(to,now){return stage7adapter.RoutingSnapshot{}}
	req,err=r.pilot.engine.AcceptedPair(id,from.handle,to.handle)
	if err!=nil || req.RequesterID!=from.id || req.TargetID!=to.id ||
		!now.Before(req.ExpiresAt) { return stage7adapter.RoutingSnapshot{} }
	until:=req.ExpiresAt
	for _,p:=range []*consentPeer{from,to} {
		if d:=p.last.Add(presence.Freshness);d.Before(until){until=d}
	}
	return stage7adapter.RoutingSnapshot{Request:request,Handles:[2]*consent.Connection{from.handle,to.handle},ValidUntil:until}
}

// The future sole socket owner calls this only AFTER actual v2 upgrade,
// completed challenge/PoP, existing perimeter/shared slot checks, and
// presence admission. This is the final active-registration recheck,
// not a substitute for those prerequisites. The candidate has no caller.
func (r *probeRouting) openVerified(ctx context.Context,key [32]byte,signal *probeCloseSignal) (*consentPeer,error) {
	if ctx==nil || signal==nil || signal.done==nil || signal.cancelled() || !identity.ValidPublicKey(key[:]) {
		return nil,consent.ErrConnection
	}
	q,cancel:=context.WithTimeout(ctx,3*time.Second)
	defer cancel()
	id,err:=r.pilot.lookup(q,key[:])
	if err!=nil || q.Err()!=nil || !presence.ValidID(id) { return nil,consent.ErrConnection }
	p:=r.pilot
	p.mu.Lock()
	work:=r.reconcileLocked(time.Now())
	defer func(){p.mu.Unlock();drainProbeWork(work)}()
	if q.Err()!=nil || r.pairs.DisabledLocked() || signal.cancelled() || (p.maxKnown!=0 && len(p.live)>=2) {
		return nil,consent.ErrConnection
	}
	peer,err:=p.openLocked(id,key[:],signal)
	if err!=nil { return nil,err }
	peer.probe=true
	return peer,nil
}

func drainProbeWork(work [2]io.Closer) {
	for _,c:=range work { if c!=nil { _=c.Close() } }
}

// Disable removes only v2 peers; legacy registrations remain unchanged.
// The signal-only closer is nonblocking and the real owner observes it.
func (r *probeRouting) reconcileLocked(now time.Time) [2]io.Closer {
	r.pairs.ReconcileLocked(now)
	for _,p:=range r.pilot.live {
		if p.probe && (r.pairs.DisabledLocked() || !probePeerLive(p,now)) { r.pilot.invalidate(p) }
	}
	return r.pairs.CloseWorkLocked()
}

func (r *probeRouting) reconcile() {
	r.pilot.mu.Lock()
	work:=r.reconcileLocked(time.Now())
	r.pilot.mu.Unlock()
	drainProbeWork(work)
}

// Normal v2 commands keep the existing command semantics and lookup
// logic. Attach deliberately never calls tick (it would refresh last).
// The future socket owner handles sequence completion and presence ACK.
func (r *probeRouting) ordinary(ctx context.Context,actor *consentPeer,cmd consent.Command) ([]byte,error) {
	if ctx==nil || actor==nil || !actor.probe { return nil,consent.ErrConnection }
	p:=r.pilot
	// Drain already terminal data owners before entering the existing
	// bounded DB path. Never wait for the DB before draining known work.
	r.reconcile()
	p.mu.Lock()
	eligible:=func(now time.Time) bool {
		// tickLocked samples again after lookup, before engine mutation.
		r.pairs.ReconcileLocked(now)
		return !r.pairs.DisabledLocked() && p.live[actor.id]==actor && probePeerLive(actor,now)
	}
	var body []byte
	var err error
	if !eligible(time.Now()) {
		err=consent.ErrConnection
	} else {
		body,err=p.tickLocked(ctx,actor,cmd,eligible)
	}
	if err!=nil && p.live[actor.id]==actor { p.invalidate(actor) }
	latest:=r.reconcileLocked(time.Now())
	if p.live[actor.id]!=actor || !probePeerLive(actor,time.Now()) {
		body=nil
		err=consent.ErrConnection
	}
	p.mu.Unlock()
	drainProbeWork(latest)
	return body,err
}

type probeAttachReply struct {
	token [32]byte
	generation uint64
}

// Revalidate both active registered identities without holding the
// routing lock during DB I/O. Reacquire and compare exact original
// request, handles and registered key bytes before issue. An active
// lookup is not remote authorization. No freshness extension here.
func (r *probeRouting) issue(ctx context.Context,actor *consentPeer,request [32]byte) (probeAttachReply,error) {
	var denied probeAttachReply
	if ctx==nil || actor==nil { return denied,consent.ErrConnection }
	raw,err:=stage7adapter.NewTransportToken()
	if err!=nil { return denied,err }
	p:=r.pilot
	p.mu.Lock()
	now:=time.Now()
	before:=r.snapshotLocked(request,now)
	var peers [2]*consentPeer
	var keys [2][32]byte
	valid:=before.Request==request && request!=([32]byte{}) &&
		(actor.handle==before.Handles[0] || actor.handle==before.Handles[1]) && p.live[actor.id]==actor
	if valid {
		for _,peer:=range p.live {
			for i,h:=range before.Handles {
				if peer.handle==h && len(p.known[peer.id])==32 { peers[i]=peer;copy(keys[i][:],p.known[peer.id]) }
			}
		}
		valid=peers[0]!=nil && peers[1]!=nil
	}
	work:=r.reconcileLocked(now)
	valid=valid && !r.pairs.DisabledLocked() && p.live[actor.id]==actor
	lookup:=p.lookup
	p.mu.Unlock()
	drainProbeWork(work)
	if !valid { return denied,consent.ErrRequest }

	q,cancel:=context.WithTimeout(ctx,3*time.Second)
	defer cancel()
	for i,peer:=range peers {
		id,lookupErr:=lookup(q,keys[i][:])
		if lookupErr!=nil || q.Err()!=nil || id!=peer.id {
			// Revoke only exact still-current handles, never replacements.
			p.mu.Lock()
			if p.live[peer.id]==peer { p.invalidate(peer) }
			if p.live[actor.id]==actor { p.invalidate(actor) }
			work=r.reconcileLocked(time.Now())
			p.mu.Unlock()
			drainProbeWork(work)
			return denied,consent.ErrConnection
		}
	}
	p.mu.Lock()
	now=time.Now()
	after:=r.snapshotLocked(request,now)
	valid=q.Err()==nil && after.Request==request && before.Handles==after.Handles &&
		p.live[actor.id]==actor
	for i,peer:=range peers {
		valid=valid && p.live[peer.id]==peer && bytes.Equal(p.known[peer.id],keys[i][:])
	}
	if !valid {
		if p.live[actor.id]==actor { p.invalidate(actor) }
		work=r.reconcileLocked(now);p.mu.Unlock();drainProbeWork(work)
		return denied,consent.ErrConnection
	}
	tok,gen,err:=r.pairs.IssueLocked(now,actor.handle,request,raw)
	work=r.reconcileLocked(now)
	p.mu.Unlock()
	drainProbeWork(work)
	if err!=nil { return denied,err }
	return probeAttachReply{tok,gen},nil
}

// Report the actual complete control response write once. No raw token
// is retained here. A stale completion never selects a different pair.
func (r *probeRouting) delivered(actor *consentPeer,gen uint64,success bool) bool {
	if actor==nil { return false }
	p:=r.pilot
	p.mu.Lock()
	now:=time.Now()
	ok:=p.live[actor.id]==actor && r.pairs.DeliveredLocked(now,gen,actor.handle,success)
	work:=r.reconcileLocked(now)
	p.mu.Unlock()
	drainProbeWork(work)
	return ok
}

func (r *probeRouting) close(actor *consentPeer) {
	if actor==nil || !actor.probe { return }
	p:=r.pilot
	p.mu.Lock()
	if p.live[actor.id]==actor { p.invalidate(actor) }
	work:=r.reconcileLocked(time.Now())
	p.mu.Unlock()
	drainProbeWork(work)
}

// Called only from the future shared dispatcher after actual perimeter
// validation and reservation of a shared control slot. No mount/caller
// yet. Both ordinary and attach use the same presence session sequence.
func (r *probeRouting) serveCandidate(ctx context.Context,w http.ResponseWriter,req *http.Request,
	host,server string,registry *presence.Registry) error {
	if registry==nil { return consent.ErrConnection }
	signal:=newProbeCloseSignal()
	var actor *consentPeer
	var session *presence.Session
	h:=stage7adapter.ControlHooks{
		Cancelled:signal.done,
		Authenticate:func(ctx context.Context,key,fp [32]byte)(string,error){
			if actor!=nil || session!=nil || sha256.Sum256(key[:])!=fp { return "",consent.ErrConnection }
			peer,err:=r.openVerified(ctx,key,signal)
			if err!=nil { return "",err }
			actor=peer
			session,err=registry.Begin(peer.id)
			if err!=nil { r.close(peer);return "",err }
			return peer.id,nil
		},
		CurrentUntil:func()(time.Time,error){
			p:=r.pilot
			p.mu.Lock()
			now:=time.Now()
			work:=r.reconcileLocked(now)
			var until time.Time
			if actor!=nil && session!=nil && p.live[actor.id]==actor && probePeerLive(actor,now) && !r.pairs.DisabledLocked() {
				until=actor.last.Add(presence.Freshness)
				if !r.runUntil.IsZero() && r.runUntil.Before(until){until=r.runUntil}
			}
			p.mu.Unlock()
			drainProbeWork(work)
			if until.IsZero(){return until,consent.ErrConnection}
			return until,nil
		},
		Ordinary:func(ctx context.Context,c consent.Command)([]byte,error){return r.ordinary(ctx,actor,c)},
		Issue:func(ctx context.Context,request [32]byte)([32]byte,uint64,error){
			reply,err:=r.issue(ctx,actor,request)
			return reply.token,reply.generation,err
		},
		TicketUntil:func(gen uint64)(time.Time,error){
			if actor==nil {return time.Time{},consent.ErrConnection}
			p:=r.pilot
			p.mu.Lock()
			now:=time.Now()
			until,err:=r.pairs.TicketWriteUntilLocked(now,gen,actor.handle)
			work:=r.reconcileLocked(now)
			p.mu.Unlock()
			drainProbeWork(work)
			return until,err
		},
		Delivered:func(gen uint64,success bool)bool{return r.delivered(actor,gen,success)},
		Complete:func(seq uint64,refresh bool)bool{
			if session==nil{return false}
			if refresh{return session.Heartbeat(seq) && actor!=nil && r.pilot.engine.Heartbeat(actor.handle)}
			return session.ConsumeProbeSequence(seq)
		},
		Close:func(){
			_=signal.Close()
			r.close(actor)
			if session!=nil{session.Close()}
		},
	}
	return stage7adapter.RunControlCandidate(ctx,w,req,host,server,r.runUntil,h)
}

// Unmounted candidate: the future shared dispatcher validates perimeter
// before calling. Data and control use the exact same pair/consent lock.
func (r *probeRouting) serveDataCandidate(ctx context.Context,w http.ResponseWriter,req *http.Request,host string) error {
	return r.pairs.RunDataCandidate(ctx,&r.pilot.mu,w,req,host)
}
