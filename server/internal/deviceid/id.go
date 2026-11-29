// Package deviceid defines the display ID format for one-time support.
//
// IDs are non-secret routing identifiers. They NEVER authenticate a device,
// grant access, or replace proof of possession, consent, or session credentials.
package deviceid

import (
	"crypto/rand"
	"fmt"
	"math/big"
)

const (
	Length  = 9
	firstID = int64(100000000)
	idCount = int64(900000000)
)

// Generate produces a cryptographically random nine-digit public ID.
// Persist it through a UNIQUE database constraint and retry on collisions.
// Callers MUST NOT assume uniqueness merely because Generate returned an ID.
func Generate() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(idCount))
	if err != nil {
		return "", fmt.Errorf("generate device ID: %w", err)
	}
	return fmt.Sprintf("%09d", n.Int64()+firstID), nil
}

// Valid checks the canonical ASCII form; spaces are presentation only.
func Valid(id string) bool {
	if len(id) != Length || id[0] < '1' || id[0] > '9' {
		return false
	}
	for i := 1; i < Length; i++ {
		if id[i] < '0' || id[i] > '9' {
			return false
		}
	}
	return true
}
