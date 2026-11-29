package authoritystate

import (
	"math"
	"testing"
)

func TestNewUnknown(t *testing.T) {
	got := NewUnknown()
	if got != (Snapshot{State: Unknown, Revision: 1}) || got.Validate() != nil {
		t.Fatalf("invalid initial record: %+v", got)
	}
}

func TestValidation(t *testing.T) {
	for _, s := range []Snapshot{
		{}, {State: 99, Revision: 1}, {State: Pending, Revision: 1},
		{State: Pending, Intent: 99, Revision: 1},
		{State: Unenrolled, Intent: Recovery, Revision: 1},
		{State: Unknown, Intent: Enrollment, Revision: 1},
	} {
		if s.Validate() != ErrInvalid {
			t.Fatalf("accepted invalid record: %+v", s)
		}
	}
}

func TestEnrollmentAndRecovery(t *testing.T) {
	// Synthetic U only; no real issuance path exists.
	s := Snapshot{State: Unenrolled, Revision: 4}
	for _, step := range []struct {
		event Event
		want  Snapshot
	}{
		{BeginEnrollment, Snapshot{Pending, Enrollment, 5}},
		{ConfirmEnrollment, Snapshot{Enrolled, NoIntent, 6}},
		{BeginRecovery, Snapshot{Pending, Recovery, 7}},
		{MarkUncertain, Snapshot{Unknown, NoIntent, 8}},
		{BeginRecovery, Snapshot{Pending, Recovery, 9}},
	} {
		got, err := Next(s, s.Revision, step.event)
		if err != nil || got != step.want || got.Validate() != nil {
			t.Fatalf("event %v: got %+v, %v; want %+v", step.event, got, err, step.want)
		}
		s = got
	}
}

func TestTransitionMatrix(t *testing.T) {
	for _, s := range []Snapshot{
		{Unknown, NoIntent, 1}, {Unenrolled, NoIntent, 1}, {Enrolled, NoIntent, 1},
		{Pending, Enrollment, 1}, {Pending, Recovery, 1},
	} {
		for _, e := range []Event{0, BeginEnrollment, BeginRecovery, ConfirmEnrollment, MarkUncertain, 255} {
			allowed := e == MarkUncertain ||
				(e == BeginEnrollment && s.State == Unenrolled) ||
				(e == BeginRecovery && (s.State == Unknown || s.State == Enrolled)) ||
				(e == ConfirmEnrollment && s.State == Pending && s.Intent == Enrollment)
			got, err := Next(s, 1, e)
			if allowed {
				if err != nil || got.Validate() != nil || got.State == Unenrolled || got.Revision != 2 {
					t.Fatalf("invalid success: %+v, event %v: %+v, %v", s, e, got, err)
				}
			} else if err != ErrTransition || got != (Snapshot{}) {
				t.Fatalf("invalid rejection: %+v, event %v: %+v, %v", s, e, got, err)
			}
		}
	}
}

func TestInvalidStaleAndExhaustedRevision(t *testing.T) {
	for _, c := range []struct {
		s        Snapshot
		expected uint64
		want     error
	}{
		{Snapshot{}, 0, ErrInvalid},
		{NewUnknown(), 0, ErrStale},
		{NewUnknown(), 2, ErrStale},
		{Snapshot{State: Unknown, Revision: math.MaxUint64}, math.MaxUint64, ErrExhausted},
	} {
		got, err := Next(c.s, c.expected, MarkUncertain)
		if err != c.want || got != (Snapshot{}) || got.Validate() == nil {
			t.Fatalf("unexpected failure result: %+v, %v; want %v", got, err, c.want)
		}
	}
}
