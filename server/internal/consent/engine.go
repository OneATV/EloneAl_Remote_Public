// Package consent implements diagnostic request state, never access permissions.
// It is not a transport or authentication layer.
package consent

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sort"
	"sync"
	"time"

	"elonealremote/server/internal/deviceid"
	"elonealremote/server/internal/presence"
)

const (
	TTL         = 60 * time.Second
	SessionTTL  = 30 * time.Minute // Retained legacy one-use replay horizon, not an active session deadline.
	LiveFreshness = presence.Freshness // Rolling activity window for both original links.
	retention   = time.Minute
	rateWindow  = time.Minute
	rateLimit   = 3
	maxDevices  = 1024
	maxRequests = 1024
	maxViewerSessions = 5 // product Operator only; Hosts remain exclusive
)

type State string

const (
	Pending   State = "pending"
	Accepted  State = "accepted"
	Ended     State = "ended"
	Declined  State = "declined"
	Cancelled State = "cancelled"
	Expired   State = "expired"
)

var (
	ErrConnection  = errors.New("invalid consent connection")
	ErrUnavailable = errors.New("consent target unavailable")
	ErrBusy        = errors.New("consent participant busy")
	ErrRate        = errors.New("consent request rate exceeded")
	ErrCapacity    = errors.New("consent capacity exceeded")
	ErrRequest     = errors.New("consent request unavailable")
	ErrDecision    = errors.New("invalid consent decision")
)

// Connection is an opaque handle to exactly one authenticated link instance.
// Only trusted transport code may call Open after authenticating a device.
type Connection struct {
	id string
	lastHeartbeat time.Time // Updated only after an authenticated completed control message.
}

type Request struct {
	ID          string
	RequesterID string
	TargetID    string
	State       State
	ExpiresAt   time.Time
}

type entry struct {
	request Request
	from    *Connection
	to      *Connection
	ended   time.Time
}

type quota struct {
	start time.Time
	count int
}

type Engine struct {
	mu       sync.Mutex
	now      func() time.Time
	live     map[string]*Connection
	requests map[string]*entry
	quotas   map[string]quota
	multiViewer bool // enabled ONLY for the product runtime
}

func New() *Engine {
	return &Engine{
		now:      time.Now,
		live:     make(map[string]*Connection),
		requests: make(map[string]*entry),
		quotas:   make(map[string]quota),
	}
}

// EnableMultiViewer permits an already-connected product Operator to start
// up to five independent outgoing sessions. Default diagnostic behavior
// retains its original one-active-request-per-device invariant.
func (e *Engine) EnableMultiViewer() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.multiViewer = true
}

// Open must follow successful admission and proof of possession.
func (e *Engine) Open(id string) (*Connection, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !deviceid.Valid(id) || e.live[id] != nil {
		return nil, ErrConnection
	}
	if len(e.live) >= maxDevices {
		return nil, ErrCapacity
	}
	c := &Connection{id: id, lastHeartbeat: e.now()}
	e.live[id] = c
	return c, nil
}

func (e *Engine) current(c *Connection) bool {
	return c != nil && e.live[c.id] == c
}

func finish(r *entry, state State, now time.Time) {
	r.request.State = state
	r.ended = now
}

// sweep runs under the engine lock. Expiry takes precedence over later actions.
func (e *Engine) sweep(now time.Time) {
	for id, r := range e.requests {
		if r.request.State == Pending && !now.Before(r.request.ExpiresAt) {
			finish(r, Expired, r.request.ExpiresAt)
		}
		if r.request.State == Accepted && !now.Before(r.request.ExpiresAt) {
			finish(r, Ended, r.request.ExpiresAt)
		}
		if r.request.State != Pending && r.request.State != Accepted && now.Sub(r.ended) >= retention {
			delete(e.requests, id)
		}
	}
	for id, q := range e.quotas {
		if now.Sub(q.start) >= rateWindow {
			delete(e.quotas, id)
		}
	}
}

// Heartbeat is invoked only after a complete authenticated control message
// and its response have been committed. Each participant must remain alive.
// A stopped, expired or replaced request is never resurrected by heartbeat.
func (e *Engine) Heartbeat(c *Connection) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	e.sweep(now)
	if !e.current(c) || now.Before(c.lastHeartbeat) {
		return false
	}
	c.lastHeartbeat = now
	for _, r := range e.requests {
		if r.request.State != Accepted || (r.from != c && r.to != c) {
			continue
		}
		until := r.from.lastHeartbeat.Add(LiveFreshness)
		if other := r.to.lastHeartbeat.Add(LiveFreshness); other.Before(until) {
			until = other
		}
		if until.After(r.request.ExpiresAt) {
			r.request.ExpiresAt = until
		}
	}
	return true
}

// LivePair checks the ORIGINAL currently authenticated control instances.
// Presence and membership are never inferred from device IDs supplied by
// a data transport. The returned fact is signaling state, NOT E2E permission.
// This is safe for a product Relay's encrypted-byte routing; endpoint media
// still needs an independent Authority permission before creating data.
func (e *Engine) LivePair(id string, from, to *Connection) bool {
    e.mu.Lock()
    defer e.mu.Unlock()
    now := e.now()
    e.sweep(now)
    r := e.requests[id]
    return r != nil && r.request.State == Accepted && r.from == from &&
        r.to == to && from != to && e.current(from) && e.current(to) &&
        now.Before(r.request.ExpiresAt)
}

// A password verification channel may exist while an invitation is pending.
// It is NOT a media or input grant, and is bound to the original authenticated
// viewer/host control connections and their current freshness.
func (e *Engine) LivePendingPair(id string, from,to *Connection) bool {
 e.mu.Lock()
 defer e.mu.Unlock()
 now:=e.now()
 e.sweep(now)
 r:=e.requests[id]
 return r!=nil && r.request.State==Pending && r.from==from && r.to==to &&
  from!=to && e.current(from) && e.current(to) &&
  now.Before(r.request.ExpiresAt) &&
  now.Sub(from.lastHeartbeat)<LiveFreshness &&
  now.Sub(to.lastHeartbeat)<LiveFreshness
}

// Close invalidates pending requests. A stale handle cannot close a new link.
// The transport must call this on disconnect, replacement or revocation.
func (e *Engine) Close(c *Connection) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	e.sweep(now)
	if !e.current(c) {
		return
	}
	delete(e.live, c.id)
	for _, r := range e.requests {
		if r.from == c || r.to == c {
			switch r.request.State {
			case Pending:
				finish(r, Cancelled, now)
			case Accepted:
				finish(r, Ended, now)
			}
		}
	}
}

// Create consumes one per-identity attempt, including rejected target lookups.
// Reconnecting does not reset the quota. No requester ID is supplied by a peer.
func (e *Engine) Create(from *Connection, targetID string) (Request, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	e.sweep(now)
	if !e.current(from) {
		return Request{}, ErrConnection
	}
	q, exists := e.quotas[from.id]
	if !exists {
		if len(e.quotas) >= maxDevices {
			return Request{}, ErrCapacity
		}
		q.start = now
	}
	limit:=rateLimit
	if e.multiViewer {limit=8} // five live Hosts plus bounded retries per minute
	if q.count >= limit {
		return Request{}, ErrRate
	}
	q.count++
	e.quotas[from.id] = q
	to := e.live[targetID]
	if !deviceid.Valid(targetID) || to == nil || to == from {
		return Request{}, ErrUnavailable
	}
	viewerSessions := 0
	for _, r := range e.requests {
		if r.request.State != Pending && r.request.State != Accepted {continue}
		// No Host can accept another controller while a pending/active session
		// exists. A device currently acting as Host cannot initiate another
		// request. A product viewer may own several accepted outgoing sessions.
		if r.to == to || r.from == to || r.to == from {
			return Request{}, ErrBusy
		}
		if r.from == from {
			if !e.multiViewer || r.request.State == Pending {
				return Request{}, ErrBusy
			}
			viewerSessions++
		}
	}
	if viewerSessions >= maxViewerSessions {
		return Request{}, ErrBusy
	}
	if len(e.requests) >= maxRequests {
		return Request{}, ErrCapacity
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return Request{}, err
	}
	id := hex.EncodeToString(random[:])
	if _, exists := e.requests[id]; exists {
		return Request{}, ErrCapacity
	}
	r := Request{
		ID:          id,
		RequesterID: from.id,
		TargetID:    to.id,
		State:       Pending,
		ExpiresAt:   now.Add(TTL),
	}
	e.requests[id] = &entry{request: r, from: from, to: to}
	return r, nil
}

// Decide is for an explicit target-side action only. Transport must revalidate
// both participants before calling it. Acceptance grants no capability.
func (e *Engine) Decide(actor *Connection, id string, decision State) (Request, error) {
	if decision != Accepted && decision != Declined {
		return Request{}, ErrDecision
	}
	return e.transition(actor, id, decision)
}

func (e *Engine) Cancel(actor *Connection, id string) (Request, error) {
	return e.transition(actor, id, Cancelled)
}

// End terminates only an accepted diagnostic state, by either authenticated
// participant. This is not a disconnect of either device's server link.
// A stale handle, unrelated party or repeated end is always rejected.
func (e *Engine) End(actor *Connection, id string) (Request, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	e.sweep(now)
	if !e.current(actor) {
		return Request{}, ErrConnection
	}
	r := e.requests[id]
	if r == nil || r.request.State != Accepted || !e.current(r.from) || !e.current(r.to) ||
		(actor != r.from && actor != r.to) {
		return Request{}, ErrRequest
	}
	finish(r, Ended, now)
	return r.request, nil
}

func (e *Engine) transition(actor *Connection, id string, state State) (Request, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	e.sweep(now)
	if !e.current(actor) {
		return Request{}, ErrConnection
	}
	r := e.requests[id]
	if r == nil || r.request.State != Pending || !e.current(r.from) || !e.current(r.to) {
		return Request{}, ErrRequest
	}
	if (state == Cancelled && actor != r.from) || (state != Cancelled && actor != r.to) {
		return Request{}, ErrRequest
	}
	if state == Accepted {
		// An accepted invitation remains active only while BOTH original
		// authenticated links send heartbeats. This is an inactivity window,
		// not a fixed maximum duration or a media/input permission.
		r.request.State = Accepted
		r.request.ExpiresAt = now.Add(LiveFreshness)
	} else {
		finish(r, state, now)
	}
	return r.request, nil
}

// Events returns detached snapshots only for this exact connection.
// Transport must revalidate participants and paginate before putting these on
// the wire. A reconnect never inherits events from a previous connection.
func (e *Engine) Events(c *Connection) ([]Request, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sweep(e.now())
	if !e.current(c) {
		return nil, ErrConnection
	}
	out := make([]Request, 0)
	for _, r := range e.requests {
		if r.from == c || r.to == c {
			out = append(out, r.request)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
