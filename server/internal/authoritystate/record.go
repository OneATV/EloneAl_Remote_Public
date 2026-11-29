package authoritystate

import "errors"

// InstallationID is a candidate local storage key in the authority's own
// namespace, not a routing ID, public key, credential or wire representation.
// Allocation, uniqueness, provisioning and recovery remain external obligations.
type InstallationID [16]byte

var ErrInstallation = errors.New("invalid or mismatched authority installation")

// Record binds a logical snapshot to its installation. It is still untrusted
// storage data and cannot establish current eligibility or authorize media.
type Record struct {
	Installation InstallationID
	Snapshot     Snapshot
}

// NewRecord accepts a caller-supplied installation key and creates only X.
// It neither allocates an identity nor inserts a record into durable storage.
func NewRecord(id InstallationID) (Record, error) {
	if id == (InstallationID{}) {
		return Record{}, ErrInstallation
	}
	return Record{Installation: id, Snapshot: NewUnknown()}, nil
}

func (r Record) Validate() error {
	if r.Installation == (InstallationID{}) {
		return ErrInstallation
	}
	return r.Snapshot.Validate()
}

// NextRecord binds a proposed denying update to the expected installation
// and revision. The expected identity must come from the trusted operation
// context, not from the loaded record or an unauthenticated request. The future
// store must authenticate the operation and compare both keys atomically;
// this pure calculation provides neither a transaction nor rollback proof.
func NextRecord(current Record, expectedID InstallationID, expectedRevision uint64, event Event) (Record, error) {
	if err := current.Validate(); err != nil {
		return Record{}, err
	}
	if expectedID == (InstallationID{}) || current.Installation != expectedID {
		return Record{}, ErrInstallation
	}
	next, err := Next(current.Snapshot, expectedRevision, event)
	if err != nil {
		return Record{}, err
	}
	return Record{Installation: current.Installation, Snapshot: next}, nil
}
