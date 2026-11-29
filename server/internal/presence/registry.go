// Package presence tracks authenticated device links in memory, not permissions.
package presence

import (
	"errors"
	"sync"
	"time"
)

const (
	Freshness  = 15 * time.Second
	maxRecords = 1024
)

type State struct {
	Online            bool       `json:"online"`
	ConnectedAt       *time.Time `json:"connected_at"`
	LastHeartbeatAt   *time.Time `json:"last_heartbeat_at"`
	DisconnectedAt    *time.Time `json:"disconnected_at"`
	ConnectionSeconds int64      `json:"connection_seconds"`
}

type record struct {
	started   time.Time
	heartbeat time.Time
	closed    time.Time
	active    bool
	seq       uint64
}

type Registry struct {
	mu      sync.Mutex
	records map[string]*record
	now     func() time.Time
}

type Session struct {
	registry *Registry
	id       string
	record   *record
}

func New() *Registry {
	return &Registry{records: make(map[string]*record), now: time.Now}
}

func ValidID(id string) bool {
	if len(id) != 9 || id[0] == '0' {
		return false
	}
	for i := range len(id) {
		if id[i] < '0' || id[i] > '9' {
			return false
		}
	}
	return true
}

// Begin is called only by a successfully authenticated link.
func (r *Registry) Begin(id string) (*Session, error) {
	if !ValidID(id) {
		return nil, errors.New("invalid device ID")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.records[id]
	if old != nil && old.active {
		return nil, errors.New("device already connected")
	}
	if old == nil && len(r.records) >= maxRecords {
		return nil, errors.New("presence capacity reached")
	}
	rec := &record{started: r.now(), active: true}
	r.records[id] = rec
	return &Session{registry: r, id: id, record: rec}, nil
}

func (s *Session) Heartbeat(seq uint64) bool {
	return s.consume(seq, true)
}

func (s *Session) consume(seq uint64, refresh bool) bool {
	r := s.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	rec := s.record
	if r.records[s.id] != rec || !rec.active || seq == 0 || seq != rec.seq+1 {
		return false
	}
	rec.seq = seq
	if refresh { rec.heartbeat = r.now() }
	return true
}

func (s *Session) Close() {
	r := s.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	rec := s.record
	if r.records[s.id] == rec && rec.active {
		rec.active = false
		rec.closed = r.now()
	}
}

func utc(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	v := t.UTC()
	return &v
}

// Snapshot returns detached values at one observation time.
func (r *Registry) Snapshot() (time.Time, map[string]State) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	out := make(map[string]State, len(r.records))
	for id, rec := range r.records {
		last := rec.heartbeat
		if last.IsZero() {
			last = rec.started
		}
		online := rec.active && now.Sub(last) < Freshness
		state := State{
			Online:          online,
			ConnectedAt:     utc(rec.started),
			LastHeartbeatAt: utc(rec.heartbeat),
			DisconnectedAt:  utc(rec.closed),
		}
		if online {
			state.ConnectionSeconds = int64(now.Sub(rec.started) / time.Second)
		}
		out[id] = state
	}
	return now.UTC(), out
}
