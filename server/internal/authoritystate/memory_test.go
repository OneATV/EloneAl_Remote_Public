package authoritystate

import (
	"sync"
	"testing"
)

func testMemory(t *testing.T, limit int) *MemoryStore {
	t.Helper()
	s, err := NewMemoryStore(limit)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMemoryCapacityAndDuplicate(t *testing.T) {
	if s, err := NewMemoryStore(0); s != nil || err != ErrStoreCapacity {
		t.Fatalf("invalid capacity accepted: %v", err)
	}
	s := testMemory(t, 1)
	id := InstallationID{1}
	initial, err := s.CreateUnknown(id)
	if err != nil || initial != (Record{id, NewUnknown()}) {
		t.Fatalf("create: %+v, %v", initial, err)
	}
	if _, err := s.Apply(id, 1, BeginRecovery); err != nil {
		t.Fatal(err)
	}
	if got, err := s.CreateUnknown(id); err != ErrRecordExists || got != (Record{}) {
		t.Fatalf("duplicate: %+v, %v", got, err)
	}
	if got, err := s.CreateUnknown(InstallationID{2}); err != ErrStoreCapacity || got != (Record{}) {
		t.Fatalf("capacity: %+v, %v", got, err)
	}
	if got, err := s.Read(id); err != nil || got.Snapshot != (Snapshot{Pending, Recovery, 2}) {
		t.Fatalf("duplicate replaced record: %+v, %v", got, err)
	}
}

func TestMemoryRejectsUnavailableAndMissing(t *testing.T) {
	id := InstallationID{1}
	for _, s := range []*MemoryStore{nil, {}} {
		if _, err := s.CreateUnknown(id); err != ErrStoreUnavailable {
			t.Fatalf("uninitialized create: %v", err)
		}
		if _, err := s.Read(id); err != ErrStoreUnavailable {
			t.Fatalf("uninitialized read: %v", err)
		}
		if _, err := s.Apply(id, 1, MarkUncertain); err != ErrStoreUnavailable {
			t.Fatalf("uninitialized apply: %v", err)
		}
	}
	s := testMemory(t, 1)
	if _, err := s.Read(id); err != ErrRecordMissing {
		t.Fatalf("missing read: %v", err)
	}
	if _, err := s.Apply(id, 1, MarkUncertain); err != ErrRecordMissing {
		t.Fatalf("missing update: %v", err)
	}
	if _, err := s.CreateUnknown(InstallationID{}); err != ErrInstallation {
		t.Fatalf("zero identity: %v", err)
	}
	if _, err := s.Read(InstallationID{}); err != ErrInstallation {
		t.Fatalf("zero read: %v", err)
	}
	if _, err := s.Apply(InstallationID{}, 1, MarkUncertain); err != ErrInstallation {
		t.Fatalf("zero update: %v", err)
	}
}

func TestMemoryFailedUpdateAndRecordIsolation(t *testing.T) {
	s := testMemory(t, 2)
	a, _ := s.CreateUnknown(InstallationID{1})
	b, _ := s.CreateUnknown(InstallationID{2})
	if _, err := s.Apply(a.Installation, 2, MarkUncertain); err != ErrStale {
		t.Fatalf("stale update: %v", err)
	}
	if _, err := s.Apply(a.Installation, 1, ConfirmEnrollment); err != ErrTransition {
		t.Fatalf("invalid event: %v", err)
	}
	if got, _ := s.Read(a.Installation); got != a {
		t.Fatal("failed update mutated record")
	}
	if _, err := s.Apply(a.Installation, 1, BeginRecovery); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Read(b.Installation); got != b {
		t.Fatal("other installation mutated")
	}
}

func TestMemoryConcurrentRevision(t *testing.T) {
	s := testMemory(t, 1)
	id := InstallationID{1}
	if _, err := s.CreateUnknown(id); err != nil {
		t.Fatal(err)
	}
	const workers = 32
	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := s.Apply(id, 1, MarkUncertain)
			results <- err
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		switch err {
		case nil:
			winners++
		case ErrStale:
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if got, err := s.Read(id); winners != 1 || err != nil || got.Snapshot != (Snapshot{Unknown, NoIntent, 2}) {
		t.Fatalf("winners=%d record=%+v err=%v", winners, got, err)
	}
}

func TestMemoryConcurrentCreate(t *testing.T) {
	s := testMemory(t, 1)
	id := InstallationID{1}
	var wg sync.WaitGroup
	results := make(chan error, 16)
	for i := 0; i < cap(results); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.CreateUnknown(id)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		} else if err != ErrRecordExists {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if winners != 1 {
		t.Fatalf("create winners: %d", winners)
	}
}
