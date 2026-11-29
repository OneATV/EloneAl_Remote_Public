// Package relaybuffer provides a bounded, in-memory, network-disconnected
// prototype of two one-way opaque queues. It does NOT authorize any session,
// decrypt data, authenticate endpoints, or provide a live relay.
//
// In particular, the Endpoint handles returned by NewPair are process-local
// queue ownership markers, NOT cryptographic identities or SessionGrants.
// No server route or production handler imports this package.
package relaybuffer

import (
	"errors"
	"sync"
)

const (
	// MaxItemBytes is a conservative prototype bound for an opaque fragment.
	// A future transport must agree on the exact TLS/ERDP framing separately.
	MaxItemBytes   = 36 + 64*1024
	MaxQueuedItems = 4
	MaxQueuedBytes = 2 * MaxItemBytes
)

var (
	ErrInvalidEndpoint = errors.New("invalid local relay endpoint")
	ErrClosed          = errors.New("relay pair is terminally closed")
	ErrInvalidItem     = errors.New("empty or oversized opaque fragment")
	ErrBackpressure    = errors.New("relay queue capacity exceeded")
	ErrEmpty           = errors.New("relay queue has no pending fragment")
)

type direction struct {
	items [][]byte
	bytes int
}

// Pair has a single mutex for both directions and the terminal state.
// No public constructor accepts arbitrary peer names or network identifiers.
// A successful NewPair never grants any ability to view a remote desktop.
// Future live integration requires a separately reviewed E2E authorization
// boundary BEFORE either handle can be handed to an authenticated socket.
type Pair struct {
	mu          sync.Mutex
	closed      bool
	left, right *Endpoint
	leftToRight direction
	rightToLeft direction
}

// Endpoint is an opaque process-local identity of a single queue participant.
// It cannot be constructed as a valid handle without NewPair.
type Endpoint struct {
	pair *Pair
	left bool
}

// NewPair allocates two tightly bound endpoints with empty queues.
// There is no network access, authorization or media side effect.
func NewPair() (*Endpoint, *Endpoint) {
	p := &Pair{}
	p.left = &Endpoint{pair: p, left: true}
	p.right = &Endpoint{pair: p, left: false}
	return p.left, p.right
}

func (p *Pair) owns(e *Endpoint) bool {
	return e != nil && (p.left == e || p.right == e)
}

func (p *Pair) outbound(e *Endpoint) *direction {
	if e == p.left {
		return &p.leftToRight
	}
	return &p.rightToLeft
}

func (p *Pair) inbound(e *Endpoint) *direction {
	if e == p.left {
		return &p.rightToLeft
	}
	return &p.leftToRight
}

func wipe(d *direction) {
	for _, item := range d.items {
		clear(item) // Best effort; does not wipe returned or OS-copied buffers.
	}
	d.items = nil
	d.bytes = 0
}

func (p *Pair) closeLocked() {
	if !p.closed {
		p.closed = true
		wipe(&p.leftToRight)
		wipe(&p.rightToLeft)
	}
}

// TrySend copies one nonempty, bounded opaque fragment into the opposite
// queue. A size violation or backpressure terminates both directions; it
// never drops a frame and continues with a silently altered stream.
// It does not parse ERDP, inspect application content, or verify E2E.
func (e *Endpoint) TrySend(fragment []byte) error {
	if e == nil || e.pair == nil {
		return ErrInvalidEndpoint
	}
	p := e.pair
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.owns(e) {
		return ErrInvalidEndpoint
	}
	if p.closed {
		return ErrClosed
	}
	if len(fragment) == 0 || len(fragment) > MaxItemBytes {
		p.closeLocked()
		return ErrInvalidItem
	}
	q := p.outbound(e)
	if len(q.items) >= MaxQueuedItems || len(fragment) > MaxQueuedBytes-q.bytes {
		p.closeLocked()
		return ErrBackpressure
	}
	copyOfFragment := make([]byte, len(fragment))
	copy(copyOfFragment, fragment)
	q.items = append(q.items, copyOfFragment)
	q.bytes += len(copyOfFragment)
	return nil
}

// TryReceive transfers ownership of the next fragment to the receiver.
// The returned byte slice must never be treated as authenticated plaintext.
// The API does not block, read a socket, or retry on Empty/Closed.
func (e *Endpoint) TryReceive() ([]byte, error) {
	if e == nil || e.pair == nil {
		return nil, ErrInvalidEndpoint
	}
	p := e.pair
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.owns(e) {
		return nil, ErrInvalidEndpoint
	}
	if p.closed {
		return nil, ErrClosed
	}
	q := p.inbound(e)
	if len(q.items) == 0 {
		return nil, ErrEmpty
	}
	value := q.items[0]
	q.items[0] = nil // Don't retain a second alias after transfer.
	q.items = q.items[1:]
	q.bytes -= len(value)
	return value, nil
}

// Stop irrevocably closes the pair and discards/wipes queued fragments.
// Calls from a forged local endpoint are ignored; concurrent operations
// are serialized so no send can succeed AFTER Stop has returned.
func (e *Endpoint) Stop() {
	if e == nil || e.pair == nil {
		return
	}
	p := e.pair
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.owns(e) {
		p.closeLocked()
	}
}
