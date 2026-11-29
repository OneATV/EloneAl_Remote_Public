package authoritystate

import (
	"errors"
	"sync"
)

var (
	ErrStoreUnavailable = errors.New("local authority store unavailable")
	ErrRecordExists     = errors.New("authority record already exists")
	ErrRecordMissing    = errors.New("authority record not found")
	ErrStoreCapacity    = errors.New("local authority store capacity exceeded")
)

// MemoryStore is a bounded, disconnected reference for atomic denying-state
// storage operations. It is not durable and cannot issue eligibility evidence.
// Do not copy after first use, or use as a production fallback for MySQL.
type MemoryStore struct {
	mu      sync.Mutex
	limit   int
	records map[InstallationID]Record
}

// The local test capacity is caller-selected, not a product quota.
func NewMemoryStore(limit int) (*MemoryStore, error) {
	if limit < 1 {
		return nil, ErrStoreCapacity
	}
	return &MemoryStore{limit: limit, records: make(map[InstallationID]Record)}, nil
}

// CreateUnknown never replaces a record, including at capacity. No positive
// eligibility or installation allocation is performed.
func (s *MemoryStore) CreateUnknown(id InstallationID) (Record, error) {
	record, err := NewRecord(id)
	if err != nil {
		return Record{}, err
	}
	if s == nil {
		return Record{}, ErrStoreUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.records == nil {
		return Record{}, ErrStoreUnavailable
	}
	if _, exists := s.records[id]; exists {
		return Record{}, ErrRecordExists
	}
	if len(s.records) >= s.limit {
		return Record{}, ErrStoreCapacity
	}
	s.records[id] = record
	return record, nil
}

func (s *MemoryStore) Read(id InstallationID) (Record, error) {
	if id == (InstallationID{}) {
		return Record{}, ErrInstallation
	}
	if s == nil {
		return Record{}, ErrStoreUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readLocked(id)
}

func (s *MemoryStore) readLocked(id InstallationID) (Record, error) {
	if s.records == nil {
		return Record{}, ErrStoreUnavailable
	}
	r, exists := s.records[id]
	if !exists {
		return Record{}, ErrRecordMissing
	}
	if r.Installation != id {
		return Record{}, ErrInstallation
	}
	if err := r.Validate(); err != nil {
		return Record{}, err
	}
	return r, nil
}

// Apply holds one lock across lookup, identity/revision validation and commit.
// The caller must independently authenticate and authorize the operation.
// No delete, upsert, import, reset or positive-state transition is exposed.
func (s *MemoryStore) Apply(id InstallationID, expectedRevision uint64, event Event) (Record, error) {
	if id == (InstallationID{}) {
		return Record{}, ErrInstallation
	}
	if s == nil {
		return Record{}, ErrStoreUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, err := s.readLocked(id)
	if err != nil {
		return Record{}, err
	}
	next, err := NextRecord(current, id, expectedRevision, event)
	if err != nil {
		return Record{}, err
	}
	s.records[id] = next
	return next, nil
}
