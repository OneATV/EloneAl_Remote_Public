package publicapi

import (
	"bytes"
	"context"
	"errors"
	"encoding/hex"
	"io"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"elonealremote/server/internal/consent"
	"elonealremote/server/internal/presence"
	"elonealremote/server/internal/relaybuffer"
)

// The opt-in network pilot is deliberately limited to two approved keys.
// The lock serializes state changes and bounded DB rechecks, never socket
// reads/writes or local user input. The engine itself remains independent.
type consentPilot struct {
	mu       sync.Mutex
	engine   *consent.Engine
	lookup   ActiveLookup
	live     map[string]*consentPeer
	known    map[string][]byte
	maxKnown int // bounded identities seen since process start
	probeBound bool // one candidate owner for this pilot; protected by mu
	productHub *relaybuffer.SessionHub // opaque E2E screen traffic
	inputHub *relaybuffer.SessionHub // independent opaque E2E control traffic
	filesHub *relaybuffer.SessionHub // separate binary file transport
    passwordHub *relaybuffer.SessionHub // pending-only E2E authorization
}

type consentPeer struct {
	id     string
	handle *consent.Connection
	socket io.Closer
	probe bool // candidate control metadata; false on every legacy open
	last   time.Time
}

func newConsentPilot(lookup ActiveLookup) *consentPilot {
	return newConsentPilotWithKnownLimit(lookup, 2)
}

func newConsentPilotWithKnownLimit(lookup ActiveLookup, maxKnown int) *consentPilot {
	return &consentPilot{
		engine: consent.New(),
		lookup: lookup,
		live:   make(map[string]*consentPeer),
		known:  make(map[string][]byte),
		maxKnown: maxKnown,
	}
}

// Product constructor owns one consent engine, one control pool and one
// multi-session opaque relay. Registration/consent alone cannot authorize
// screen capture; endpoints must still enforce independent Authority/E2E.
func newProductConsentPilot(lookup ActiveLookup, knownLimit, sessionLimit int) (*consentPilot,error) {
    if lookup==nil || knownLimit<2 || knownLimit>1024 {return nil,consent.ErrCapacity}
    hub,err:=relaybuffer.NewSessionHub(sessionLimit)
    if err!=nil{return nil,err}
    p:=newConsentPilotWithKnownLimit(lookup,knownLimit)
    // Product callers may operate several distinct Hosts concurrently.
    // Diagnostic cohorts retain their single-session routing policy.
    p.engine.EnableMultiViewer()
    inputHub,err:=relaybuffer.NewSessionHub(sessionLimit)
    if err!=nil{return nil,err}
    p.productHub=hub
    p.inputHub=inputHub
    filesHub,err:=relaybuffer.NewSessionHub(sessionLimit)
    if err!=nil{return nil,err}
    p.filesHub=filesHub
    p.passwordHub,err=relaybuffer.NewSessionHubWithWindow(sessionLimit,time.Minute)
    if err!=nil{return nil,err}
    return p,nil
}

func (p *consentPilot) open(id string, key []byte, socket *websocket.Conn) (*consentPeer, error) {
	if socket == nil {
		return nil, consent.ErrConnection
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.openLocked(id, key, socket)
}

// The caller owns p.mu. Existing legacy admission calls this unchanged
// after validating the concrete Gorilla socket. Candidate v2 uses a
// nonblocking cancellation signal as its closer, not socket I/O.
func (p *consentPilot) openLocked(id string, key []byte, socket io.Closer) (*consentPeer, error) {
	if len(key) != 32 || socket == nil || p.live[id] != nil {
		return nil, consent.ErrConnection
	}
	// The product's historical key cache is bounded, but cannot reject
	// the 129th distinct device forever after a disconnect. The durable
	// active registration lookup still authenticates every new login.
	// Historical diagnostic cohorts retain their original non-eviction.
	if p.productHub!=nil && p.known[id]==nil && len(p.known)>=p.maxKnown {
		for old:=range p.known {
			if p.live[old]==nil {delete(p.known,old);break}
		}
	}
	for knownID, knownKey := range p.known {
		if (knownID == id) != bytes.Equal(knownKey, key) {
			return nil, consent.ErrConnection
		}
	}
	if p.maxKnown>0 && p.known[id] == nil && len(p.known) >= p.maxKnown {
		return nil, consent.ErrCapacity
	}
	handle, err := p.engine.Open(id)
	if err != nil {
		return nil, err
	}
	peer := &consentPeer{id: id, handle: handle, socket: socket, last: time.Now()}
	p.known[id] = append([]byte(nil), key...)
	p.live[id] = peer
	return peer, nil
}

func (p *consentPilot) remove(peer *consentPeer) {
    if p.live[peer.id] != peer {return}
    if p.productHub!=nil {
        // Retire the exact original accepted requests BEFORE the control
        // handle is invalidated. A replacement cannot inherit their data.
        events,_:=p.engine.Events(peer.handle)
        for _,event:=range events {
            if event.State != consent.Accepted && event.State != consent.Pending {continue}
            raw,err:=hex.DecodeString(event.ID)
            if err!=nil || len(raw)!=32{continue}
            var request [32]byte
            copy(request[:],raw)
            p.productHub.Stop(request)
            if p.inputHub!=nil {p.inputHub.Stop(request)}
            if p.filesHub!=nil {p.filesHub.Stop(request)}
            if p.passwordHub!=nil {p.passwordHub.Stop(request)}
        }
    }
    delete(p.live,peer.id)
    p.engine.Close(peer.handle)
}

func (p *consentPilot) close(peer *consentPeer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.remove(peer)
}

func (p *consentPilot) invalidate(peer *consentPeer) {
	p.remove(peer)
	_ = peer.socket.Close()
}

func consentResult(err error) consent.Result {
	switch {
	case err == nil:
		return consent.OK
	case errors.Is(err, consent.ErrUnavailable):
		return consent.Unavailable
	case errors.Is(err, consent.ErrBusy):
		return consent.Busy
	case errors.Is(err, consent.ErrRate):
		return consent.RateLimited
	case errors.Is(err, consent.ErrCapacity):
		return consent.Capacity
	default:
		return consent.Rejected
	}
}

func (p *consentPilot) tick(ctx context.Context, actor *consentPeer, command consent.Command) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tickLocked(ctx, actor, command, nil)
}

// Optional candidate predicate runs under the same routing lock before
// and after the existing bounded registration lookup. Legacy passes nil.
func (p *consentPilot) tickLocked(ctx context.Context, actor *consentPeer, command consent.Command, eligible func(time.Time) bool) ([]byte, error) {
	if actor == nil || p.live[actor.id] != actor {
		return nil, consent.ErrConnection
	}
	now := time.Now()
	if eligible != nil && !eligible(now) {
		return nil, consent.ErrConnection
	}
	// The actor has just supplied a valid next frame. Other handles that
	// missed their heartbeat deadline cannot initiate or receive consent.
	for _, peer := range p.live {
		if peer != actor && now.Sub(peer.last) >= presence.Freshness {
			p.invalidate(peer)
		}
	}
	before, err := p.engine.Events(actor.handle)
	if err != nil {
		return nil, err
	}
	required := map[string]bool{actor.id: true}
	if p.maxKnown!=0 && p.productHub==nil {
		for id := range p.live {required[id]=true}
	}else if command.Type=="create" && p.live[command.TargetID]!=nil{
		required[command.TargetID]=true
	}
	for _, event := range before {
		required[event.RequesterID] = true
		required[event.TargetID] = true
	}
	// Total DB budget for both identities. No prompt or business decision
	// is processed until all required identities have been rechecked.
	q, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for id := range required {
		key := p.known[id]
		if len(key) != 32 {
			return nil, consent.ErrConnection
		}
		current, lookupErr := p.lookup(q, key)
		if lookupErr != nil || current != id || q.Err() != nil {
			if peer := p.live[id]; peer != nil && peer != actor {
				p.invalidate(peer)
			}
			// The actor is also closed by the socket owner. This is
			// intentional fail-closed behavior, including DB failures.
			return nil, consent.ErrConnection
		}
	}
	now = time.Now()
	for _, peer := range p.live {
		if peer != actor && now.Sub(peer.last) >= presence.Freshness {
			p.invalidate(peer)
		}
	}
	if q.Err() != nil || (eligible != nil && !eligible(now)) {
		return nil, consent.ErrConnection
	}
	actor.last = now
	var result consent.Request
	switch command.Type {
	case "poll":
	case "create":
		result, err = p.engine.Create(actor.handle, command.TargetID)
	case "decide":
		result, err = p.engine.Decide(actor.handle, command.RequestID, command.Decision)
	case "cancel":
		result, err = p.engine.Cancel(actor.handle, command.RequestID)
	case "end":
		result, err = p.engine.End(actor.handle, command.RequestID)
	default:
		return nil, consent.ErrFrame
	}
	// Only a real accepted/ended request has a session ID. A normal poll
	// intentionally returns an empty Request; it must not tear down control.
	if p.productHub!=nil && err==nil &&
		(result.State==consent.Pending || result.State==consent.Accepted || result.State==consent.Ended || result.State==consent.Declined || result.State==consent.Cancelled) {
        raw,decodeErr:=hex.DecodeString(result.ID)
        if decodeErr!=nil || len(raw)!=32{return nil,consent.ErrRequest}
        var request [32]byte
        copy(request[:],raw)
        switch result.State {
        case consent.Pending:
            from,to:=p.live[result.RequesterID],p.live[result.TargetID]
            if from==nil || to==nil || from==to{return nil,consent.ErrRequest}
            viewer,host:=from.handle,to.handle
            live:=func()bool{return p.engine.LivePendingPair(result.ID,viewer,host)}
            if p.passwordHub==nil || p.passwordHub.Register(request,viewer,host,live)!=nil {
                _,_=p.engine.Cancel(actor.handle,result.ID)
                return nil,consent.ErrCapacity
            }
        case consent.Accepted:
            if p.passwordHub!=nil{p.passwordHub.Stop(request)}
            from,to:=p.live[result.RequesterID],p.live[result.TargetID]
            if from==nil || to==nil || from==to {
                _ ,_=p.engine.End(actor.handle,result.ID)
                return nil,consent.ErrRequest
            }
            originalViewer,originalHost:=from.handle,to.handle
            live:=func()bool{return p.engine.LivePair(result.ID,originalViewer,originalHost)}
            if p.productHub.Register(request,originalViewer,originalHost,live)!=nil {
                _,_=p.engine.End(actor.handle,result.ID)
                return nil,consent.ErrCapacity
            }
            if p.inputHub==nil || p.inputHub.Register(request,originalViewer,originalHost,live)!=nil {
                p.productHub.Stop(request)
                _,_=p.engine.End(actor.handle,result.ID)
                return nil,consent.ErrCapacity
            }
            if p.filesHub==nil || p.filesHub.Register(request,originalViewer,originalHost,live)!=nil {
                p.productHub.Stop(request)
                p.inputHub.Stop(request)
                _,_=p.engine.End(actor.handle,result.ID)
                return nil,consent.ErrCapacity
            }
        case consent.Ended:
            p.productHub.Stop(request)
            if p.inputHub!=nil {p.inputHub.Stop(request)}
            if p.filesHub!=nil {p.filesHub.Stop(request)}
        case consent.Declined,consent.Cancelled:
            if p.passwordHub!=nil{p.passwordHub.Stop(request)}
        }
    }
	events, eventErr := p.engine.Events(actor.handle)
	if eventErr != nil {
		return nil, eventErr
	}
	return consent.EncodeAck(command, actor.id, consentResult(err), result.ID, events, time.Now())
}

func serveConsent(ctx context.Context, c *websocket.Conn, pilot *consentPilot, peer *consentPeer, session *presence.Session) {
	for seq := uint64(1); seq != 0; seq++ {
		if c.SetReadDeadline(time.Now().Add(presence.Freshness)) != nil {
			return
		}
		kind, body, err := c.ReadMessage()
		if err != nil {
			return
		}
		if kind != websocket.TextMessage {
			rejectLink(c)
			return
		}
		command, err := consent.DecodeCommand(body, seq)
		if err != nil {
			rejectLink(c)
			return
		}
		// This sequence is consumed by dispatch. A failed write closes
		// the link; it never retries the command.
		reply, err := pilot.tick(ctx, peer, command)
		if err != nil {
			rejectLink(c)
			return
		}
		if c.SetWriteDeadline(time.Now().Add(5*time.Second)) != nil || c.WriteMessage(websocket.TextMessage, reply) != nil || !session.Heartbeat(seq) || !pilot.engine.Heartbeat(peer.handle) {
			return
		}
	}
}
