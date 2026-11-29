package authoritystate

import (
	"math"
	"testing"
)

func TestNewRecord(t *testing.T) {
	id := InstallationID{1}
	got, err := NewRecord(id)
	want := Record{Installation: id, Snapshot: NewUnknown()}
	if err != nil || got != want || got.Validate() != nil {
		t.Fatalf("got %+v, %v; want %+v", got, err, want)
	}
	if got, err := NewRecord(InstallationID{}); err != ErrInstallation || got != (Record{}) {
		t.Fatalf("zero identity accepted: %+v, %v", got, err)
	}
}

func TestRecordValidation(t *testing.T) {
	if err := (Record{Snapshot: NewUnknown()}).Validate(); err != ErrInstallation {
		t.Fatalf("missing installation: %v", err)
	}
	if err := (Record{Installation: InstallationID{1}}).Validate(); err != ErrInvalid {
		t.Fatalf("invalid snapshot: %v", err)
	}
}

func TestNextRecordPreservesInstallation(t *testing.T) {
	id := InstallationID{1}
	initial, err := NewRecord(id)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := NextRecord(initial, id, 1, BeginRecovery)
	if err != nil || pending != (Record{id, Snapshot{Pending, Recovery, 2}}) {
		t.Fatalf("unexpected pending: %+v, %v", pending, err)
	}
	unknown, err := NextRecord(pending, id, 2, MarkUncertain)
	if err != nil || unknown != (Record{id, Snapshot{Unknown, NoIntent, 3}}) {
		t.Fatalf("unexpected unknown: %+v, %v", unknown, err)
	}
	if initial != (Record{id, NewUnknown()}) {
		t.Fatal("initial record changed")
	}
}

func TestNextRecordRejectsCrossInstallation(t *testing.T) {
	a, _ := NewRecord(InstallationID{1})
	b, _ := NewRecord(InstallationID{2})
	for _, tc := range []struct {
		current Record
		id      InstallationID
	}{
		{a, b.Installation}, {b, a.Installation}, {a, InstallationID{}},
	} {
		got, err := NextRecord(tc.current, tc.id, 1, MarkUncertain)
		if err != ErrInstallation || got != (Record{}) {
			t.Fatalf("cross-installation update accepted: %+v, %v", got, err)
		}
	}
}

func TestNextRecordRejectsInvalidAndStale(t *testing.T) {
	id := InstallationID{1}
	for _, tc := range []struct {
		record   Record
		revision uint64
		event    Event
		want     error
	}{
		{Record{}, 1, MarkUncertain, ErrInstallation},
		{Record{Installation: id}, 0, MarkUncertain, ErrInvalid},
		{Record{id, NewUnknown()}, 2, MarkUncertain, ErrStale},
		{Record{id, NewUnknown()}, 1, ConfirmEnrollment, ErrTransition},
		{Record{id, Snapshot{Unknown, NoIntent, math.MaxUint64}}, math.MaxUint64, MarkUncertain, ErrExhausted},
	} {
		got, err := NextRecord(tc.record, id, tc.revision, tc.event)
		if err != tc.want || got != (Record{}) || got.Validate() == nil {
			t.Fatalf("got %+v, %v; want %v", got, err, tc.want)
		}
	}
}
