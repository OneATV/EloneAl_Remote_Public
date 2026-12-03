// Package sessionauth owns candidate attended-session admission state.
// The deployed diagnostic constructor always denies; positive policy is not admitted.
package sessionauth

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"time"
)

const (
	Freshness       = 10 * time.Second
	setupLifetime   = 60 * time.Second
	retiredLifetime = 2 * time.Minute
)

var ErrDenied = errors.New("session authorization denied")

type Token [32]byte

type Endpoint struct {
	ID   string
	Leaf Token
}
type Context struct {
	Deployment, Request Token
	Viewer, Host        Endpoint
}

// Principal must be constructed by the authenticated authority transport,
// never from a role or certificate claim supplied by the relay.
type Principal struct{ Endpoint Endpoint }

// PolicyStamp must come from current independent authority-owned state,
// including both installations' current generations and policy/epoch.
// Active routing registration is not a sufficient policy implementation.
type PolicyStamp struct{ Epoch, Policy, ViewerGeneration, HostGeneration uint64 }
type Policy func(context.Context, Context) (PolicyStamp, error)

// Claim durably consumes the deployment/request identity before a first
// participant is admitted. A duplicate or uncertain outcome must deny.
type Claim func(context.Context, Context) error

type Reply struct {
	Context            Context
	Attempt, Challenge Token
	Ready              bool
	Lease              time.Duration
}
type participant struct {
	joined    bool
	challenge Token
	last      time.Time
}
type entry struct {
	context Context
	attempt Token
	policy  PolicyStamp
	peers   [2]participant
	setup   time.Time
	retired time.Time
}
type Authorizer struct {
	mu      sync.Mutex
	policy  Policy
	claim   Claim
	// Positive SQL candidate serializes final observation with policy meta.
	finalize func(context.Context, Context, PolicyStamp, func() error) error
	now     func() time.Time
	limit   int
	entries map[Token]*entry
	multiViewer bool // product attended mode only; legacy admission stays exclusive
}

func New(policy Policy, limit int) (*Authorizer, error) {
	if policy == nil || limit <= 0 {
		return nil, ErrDenied
	}
	return &Authorizer{policy: policy, now: time.Now, limit: limit, entries: make(map[Token]*entry)}, nil
}
// NewDurable is the candidate product constructor. New without a claim
// remains suitable only for isolated component tests.
func NewDurable(policy Policy, claim Claim, limit int) (*Authorizer, error) {
	if claim == nil {
		return nil, ErrDenied
	}
	a, err := New(policy, limit)
	if err != nil {
		return nil, err
	}
	a.claim = claim
	return a, nil
}

func validID(id string) bool {
	if len(id) != 9 || id[0] == '0' {
		return false
	}
	for _, b := range []byte(id) {
		if b < '0' || b > '9' {
			return false
		}
	}
	return true
}
func nonzero(t Token) bool { return t != (Token{}) }
func valid(c Context) bool {
	return nonzero(c.Deployment) && nonzero(c.Request) && validID(c.Viewer.ID) && validID(c.Host.ID) && c.Viewer.ID != c.Host.ID && nonzero(c.Viewer.Leaf) && nonzero(c.Host.Leaf) && c.Viewer.Leaf != c.Host.Leaf
}
func role(c Context, p Principal) (int, bool) {
	switch p.Endpoint {
	case c.Viewer:
		return 0, true
	case c.Host:
		return 1, true
	}
	return 0, false
}
func fresh(t time.Time, now time.Time) bool {
	return !t.IsZero() && !now.Before(t) && now.Before(t.Add(Freshness))
}
func stampValid(s PolicyStamp) bool {
	return s.Epoch != 0 && s.Policy != 0 && s.ViewerGeneration != 0 && s.HostGeneration != 0
}
func token() (Token, error) {
	var t Token
	if _, err := rand.Read(t[:]); err != nil || !nonzero(t) {
		return Token{}, ErrDenied
	}
	return t, nil
}
func (a *Authorizer) retire(e *entry, now time.Time) {
	if e.retired.IsZero() {
		e.retired = now
		e.peers = [2]participant{}
	}
}
func (a *Authorizer) sweep(now time.Time) {
	for id, e := range a.entries {
		if e.retired.IsZero() {
			if (!e.peers[0].joined || !e.peers[1].joined) && !now.Before(e.setup) {
				a.retire(e, now)
			}
			for _, p := range e.peers {
				if p.joined && !fresh(p.last, now) {
					a.retire(e, now)
					break
				}
			}
		}
		if !e.retired.IsZero() && !now.Before(e.retired.Add(retiredLifetime)) {
			delete(a.entries, id)
		}
	}
}
func (a *Authorizer) check(ctx context.Context, c Context) (PolicyStamp, error) {
	q, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	s, err := a.policy(q, c)
	if err != nil || q.Err() != nil || !stampValid(s) {
		return PolicyStamp{}, ErrDenied
	}
	return s, nil
}

// Join records one authenticated local intent. A caller cannot join twice,
// impersonate the other participant, or create a lease without its peer.
// The transport must require fresh, local, one-use intent on each endpoint.
func (a *Authorizer) Join(ctx context.Context, c Context, p Principal) (Reply, error) {
	if a == nil || a.policy == nil || a.now == nil || !valid(c) {
		return Reply{}, ErrDenied
	}
	i, ok := role(c, p)
	if !ok {
		return Reply{}, ErrDenied
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	a.sweep(now)
	e := a.entries[c.Request]
	if e != nil && (e.context != c || !e.retired.IsZero() || e.peers[i].joined) {
		return Reply{}, ErrDenied
	}
	if e == nil {
		if len(a.entries) >= a.limit {
			return Reply{}, ErrDenied
		}
		activeViewer := 0
		for _, other := range a.entries {
			if !other.retired.IsZero() {continue}
			// An active Host can never be reused by another controller. An
			// existing Host must not become a viewer of another session.
			if other.context.Host.ID == c.Host.ID ||
				other.context.Viewer.ID == c.Host.ID ||
				other.context.Host.ID == c.Viewer.ID {
				return Reply{}, ErrDenied
			}
			if other.context.Viewer.ID == c.Viewer.ID {
				if !a.multiViewer {return Reply{}, ErrDenied}
				activeViewer++
			}
		}
		if activeViewer >= 5 {return Reply{}, ErrDenied}
	}
	s, err := a.check(ctx, c)
	now = a.now()
	a.sweep(now)
	if err != nil || (e != nil && (e.policy != s || !e.retired.IsZero())) {
		if e != nil {
			a.retire(e, now)
		}
		return Reply{}, ErrDenied
	}
	if e == nil {
		if a.claim != nil {
			q, cancel := context.WithTimeout(ctx, 2*time.Second)
			err := a.claim(q, c)
			failed := err != nil || q.Err() != nil
			cancel()
			if failed {
				return Reply{}, ErrDenied
			}
			// A durable claim does not authorize the session; recheck policy
			// after the write before returning an observation.
			after, err := a.check(ctx, c)
			if err != nil || after != s {
				return Reply{}, ErrDenied
			}
			now = a.now()
		}
		attempt, err := token()
		if err != nil {
			return Reply{}, err
		}
		e = &entry{context: c, attempt: attempt, policy: s, setup: now.Add(setupLifetime)}
		a.entries[c.Request] = e
	}
	return a.finalObservation(ctx,e,i)
}

// Renew consumes the exact role-local, one-use authority challenge. Policy
// is checked on each call. A stale, replayed or mismatched request is denied.
func (a *Authorizer) Renew(ctx context.Context, c Context, p Principal, attempt, challenge Token) (Reply, error) {
	if a == nil || a.policy == nil || a.now == nil || !valid(c) || !nonzero(attempt) || !nonzero(challenge) {
		return Reply{}, ErrDenied
	}
	i, ok := role(c, p)
	if !ok {
		return Reply{}, ErrDenied
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	a.sweep(now)
	e := a.entries[c.Request]
	if e == nil || e.context != c || !e.retired.IsZero() || e.attempt != attempt || !e.peers[i].joined || e.peers[i].challenge != challenge {
		return Reply{}, ErrDenied
	}
	s, err := a.check(ctx, c)
	now = a.now()
	a.sweep(now)
	if err != nil || e.policy != s || !e.retired.IsZero() {
		a.retire(e, now)
		return Reply{}, ErrDenied
	}
	return a.finalObservation(ctx,e,i)
}

// Caller owns a.mu. The SQL finalizer holds a shared meta lock until the
// observation has been recorded and its read transaction committed. An
// administrator's exclusive meta lock orders quarantine against this point.
func (a *Authorizer) finalObservation(ctx context.Context,e *entry,i int)(Reply,error){
	if a.finalize==nil {return a.advance(e,i,a.now())}
	q,cancel:=context.WithTimeout(ctx,2*time.Second)
	defer cancel()
	var reply Reply
	err:=a.finalize(q,e.context,e.policy,func()error{
		now:=a.now()
		a.sweep(now)
		if q.Err()!=nil || !e.retired.IsZero(){return ErrDenied}
		var err error
		reply,err=a.advance(e,i,now)
		return err
	})
	if err!=nil || q.Err()!=nil || !nonzero(reply.Attempt){
		a.retire(e,a.now())
		return Reply{},ErrDenied
	}
	// The finalizer's commit latency must not create a new freshness window.
	if reply.Ready {
		left:=Freshness
		for _,p:=range e.peers {
			if n:=p.last.Add(Freshness).Sub(a.now());n<left{left=n}
		}
		if left<time.Millisecond {a.retire(e,a.now());return Reply{},ErrDenied}
		if left<reply.Lease {reply.Lease=left}
	}
	return reply,nil
}
func (a *Authorizer) advance(e *entry, i int, now time.Time) (Reply, error) {
	next, err := token()
	if err != nil {
		a.retire(e, now)
		return Reply{}, err
	}
	e.peers[i] = participant{joined: true, challenge: next, last: now}
	r := Reply{Context: e.context, Attempt: e.attempt, Challenge: next}
	if fresh(e.peers[0].last, now) && fresh(e.peers[1].last, now) {
		r.Ready = true
		r.Lease = Freshness
		for _, p := range e.peers {
			if left := p.last.Add(Freshness).Sub(now); left < r.Lease {
				r.Lease = left
			}
		}
	}
	return r, nil
}

// Stop is independent of policy lookup. A matching authenticated participant
// may retire an attempt even when the eligibility store is unavailable.
func (a *Authorizer) Stop(c Context, p Principal, attempt Token) error {
	if a == nil || a.policy == nil || a.now == nil || !valid(c) || !nonzero(attempt) {
		return ErrDenied
	}
	if _, ok := role(c, p); !ok {
		return ErrDenied
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	a.sweep(now)
	e := a.entries[c.Request]
	if e == nil || e.context != c || e.attempt != attempt {
		return ErrDenied
	}
	a.retire(e, now)
	return nil
}
