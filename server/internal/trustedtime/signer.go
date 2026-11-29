// Package trustedtime contains disconnected candidate wire primitives.
// No listener creation, deployment key loader or executable caller.
package trustedtime

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
)

const (
	requestSize = 98
	unsignedSize = 114
	responseSize = 178
	maxError = uint64(100_000_000)
	maxRTT = uint64(500_000_000)
	domain = "EloneAl-Remote/trusted-time/v1\n"
)

var errDenied = errors.New("trusted time denied")

// Must be implemented by an independently validated, health-checked
// time source. A system clock reading alone does not satisfy this
// contract. No executable caller or actual provenance producer.
type observation struct {
	unixNanos uint64
	errorNanos uint64
}

type source interface {
	sample() (observation, error)
}

type signer struct {
	key ed25519.PrivateKey
	deployment [32]byte
	keyID [32]byte
	clock source
}

func newSigner(key ed25519.PrivateKey, deployment [32]byte, clock source) (*signer, error) {
	if len(key) != ed25519.PrivateKeySize || deployment == ([32]byte{}) || clock == nil {
		return nil, errDenied
	}
	// Reject a malformed seed/public suffix; retain an owned copy.
	owned := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	if !bytes.Equal(owned, key) {
		clear(owned)
		return nil, errDenied
	}
	return &signer{key: owned, deployment: deployment,
		keyID: sha256.Sum256(owned[ed25519.SeedSize:]), clock: clock}, nil
}

// The future transport must enforce exact request framing, client EOF,
// original deadline, rate/concurrency limits and owner lifetime before
// calling. This method is deliberately not a network service.
func (s *signer) reply(request []byte, live func() bool) ([responseSize]byte, error) {
	var out [responseSize]byte
	if live == nil || !live() { return out, errDenied }
	if len(request) != requestSize || request[0] != 1 || request[1] != 1 ||
		!bytes.Equal(request[2:34], s.deployment[:]) ||
		!bytes.Equal(request[34:66], s.keyID[:]) ||
		[32]byte(request[66:98]) == ([32]byte{}) {
		return out, errDenied
	}
	// Freeze request before acquisition; never sign caller-supplied time.
	copy(out[:requestSize], request)
	at, err := s.clock.sample()
	if err != nil || at.errorNanos == 0 || at.errorNanos > maxError ||
		at.unixNanos <= at.errorNanos ||
		at.unixNanos > uint64(math.MaxInt64)-maxError-maxRTT {
		return [responseSize]byte{}, errDenied
	}
	binary.BigEndian.PutUint64(out[98:106], at.unixNanos)
	binary.BigEndian.PutUint64(out[106:114], at.errorNanos)
	var message [len(domain)+unsignedSize]byte
	copy(message[:], domain)
	copy(message[len(domain):], out[:unsignedSize])
	// Sampling may block on the local health source. Recheck the
	// original exchange immediately before and after signing.
	if !live() { return [responseSize]byte{}, errDenied }
	copy(out[unsignedSize:], ed25519.Sign(s.key, message[:]))
	if !live() { return [responseSize]byte{}, errDenied }
	return out, nil
}

