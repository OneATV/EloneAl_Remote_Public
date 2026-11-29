// Package authoritystate models local storage transitions only. A snapshot is
// untrusted data, not eligibility evidence or a session grant. No service,
// database, network, key material or positive eligibility issuance is here.
package authoritystate

import (
	"errors"
	"math"
)

type State uint8

const (
	Unknown State = iota
	Unenrolled
	Enrolled
	Pending
)

type Intent uint8

const (
	NoIntent Intent = iota
	Enrollment
	Recovery
)

// Snapshot is a candidate logical storage record, not a wire or SQL format.
// Revision is a per-record optimistic concurrency value, not rollback proof.
type Snapshot struct {
	State    State
	Intent   Intent
	Revision uint64
}

var (
	ErrInvalid    = errors.New("invalid authority state")
	ErrStale      = errors.New("stale authority revision")
	ErrTransition = errors.New("invalid authority transition")
	ErrExhausted  = errors.New("authority revision exhausted")
)

func NewUnknown() Snapshot {
	return Snapshot{State: Unknown, Revision: 1}
}

func (s Snapshot) Validate() error {
	if s.Revision == 0 {
		return ErrInvalid
	}
	switch s.State {
	case Unknown, Unenrolled, Enrolled:
		if s.Intent == NoIntent {
			return nil
		}
	case Pending:
		if s.Intent == Enrollment || s.Intent == Recovery {
			return nil
		}
	}
	return ErrInvalid
}

type Event uint8

const (
	BeginEnrollment Event = iota + 1
	BeginRecovery
	ConfirmEnrollment
	MarkUncertain
)

// Next calculates a candidate denying-state update. It does not authenticate
// events or commit anything. The future store must verify identity, operation
// ownership, continuity and perform an atomic compare-and-swap transaction.
// Errors return an invalid zero snapshot. No event produces Unenrolled.
func Next(current Snapshot, expectedRevision uint64, event Event) (Snapshot, error) {
	if err := current.Validate(); err != nil {
		return Snapshot{}, err
	}
	if expectedRevision != current.Revision {
		return Snapshot{}, ErrStale
	}
	if current.Revision == math.MaxUint64 {
		return Snapshot{}, ErrExhausted
	}
	next := Snapshot{Revision: current.Revision + 1}
	switch event {
	case BeginEnrollment:
		if current.State != Unenrolled {
			return Snapshot{}, ErrTransition
		}
		next.State, next.Intent = Pending, Enrollment
	case BeginRecovery:
		if current.State != Enrolled && current.State != Unknown {
			return Snapshot{}, ErrTransition
		}
		next.State, next.Intent = Pending, Recovery
	case ConfirmEnrollment:
		if current.State != Pending || current.Intent != Enrollment {
			return Snapshot{}, ErrTransition
		}
		next.State = Enrolled
	case MarkUncertain:
		next.State = Unknown
	default:
		return Snapshot{}, ErrTransition
	}
	return next, nil
}
