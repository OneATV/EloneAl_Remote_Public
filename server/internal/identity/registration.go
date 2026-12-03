// Package identity validates proof of possession for quick-device registration.
// Transport authentication is NOT yet implemented. Call only from a loopback
// diagnostic listener; never expose registration publicly without TLS, rate
// limits, abuse protection and verified server identity.
package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	ChallengeLifetime = 60 * time.Second
	MaxChallenges     = 1024
)

var (
	ErrKeyNotAllowed  = errors.New("public key is not approved for pilot")
	ErrInvalidKey     = errors.New("invalid public key")
	ErrInvalidProof   = errors.New("invalid or expired device proof")
	ErrChallengeLimit = errors.New("too many pending challenges")
)

type Registry interface {
    Register(context.Context, []byte) (id string, created bool, err error)
}
type TemporaryRegistry interface {
    RegisterTemporary(context.Context, []byte) (id string, created bool, err error)
}

type challenge struct {
	key     [ed25519.PublicKeySize]byte
	nonce   [32]byte
	expires time.Time
}

type Service struct {
	registry            Registry
	serverID            string
	mu                  sync.Mutex
	pending             map[string]challenge
	now                 func() time.Time
	allowedFingerprints map[[32]byte]struct{}
}

func NewService(reg Registry, serverID string) (*Service, error) {
	if reg == nil || serverID == "" || len(serverID) > 253 {
		return nil, errors.New("identity service requires registry and server name")
	}
	for _, c := range serverID {
		if c == '\n' || c == '\r' || c == 0 {
			return nil, errors.New("invalid server name")
		}
	}
	return &Service{
		registry: reg,
		serverID: serverID,
		pending:  make(map[string]challenge),
		now:      time.Now,
	}, nil
}

// NewPilotService uses its own challenge namespace and explicitly approved keys.
func NewPilotService(reg Registry, serverID, fingerprint string, additional ...string) (*Service, error) {
	keys, err := ParsePilotFingerprints(fingerprint, additional...)
	if err != nil {
		return nil, err
	}
	s, err := NewService(reg, serverID)
	if err != nil {
		return nil, err
	}
	s.allowedFingerprints = keys
	return s, nil
}

type Challenge struct {
	ID        string
	Nonce     string
	ServerID  string
	ExpiresIn int
}

func (s *Service) Issue(publicKey []byte) (Challenge, error) {
	if !ValidPublicKey(publicKey) {
		return Challenge{}, ErrInvalidKey
	}
	if s.allowedFingerprints != nil {
		if _, ok := s.allowedFingerprints[sha256.Sum256(publicKey)]; !ok {
			return Challenge{}, ErrKeyNotAllowed
		}
	}
	var key [ed25519.PublicKeySize]byte
	copy(key[:], publicKey)

	var nonce [32]byte
	var idBytes [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Challenge{}, fmt.Errorf("generate challenge nonce: %w", err)
	}
	if _, err := rand.Read(idBytes[:]); err != nil {
		return Challenge{}, fmt.Errorf("generate challenge ID: %w", err)
	}
	id := hex.EncodeToString(idBytes[:])

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, v := range s.pending {
		if !now.Before(v.expires) {
			delete(s.pending, k)
		}
	}
	if len(s.pending) >= MaxChallenges {
		return Challenge{}, ErrChallengeLimit
	}
	s.pending[id] = challenge{key: key, nonce: nonce, expires: now.Add(ChallengeLifetime)}

	return Challenge{
		ID: id, Nonce: base64.RawURLEncoding.EncodeToString(nonce[:]),
		ServerID: s.serverID, ExpiresIn: int(ChallengeLifetime.Seconds()),
	}, nil
}

// Message builds the exact bytes signed by the device with Ed25519.
// The domain separator, server identity, public key, ID and nonce are bound.
// The device must validate the actual TLS server certificate separately.
func Message(serverID, challengeID, nonce, publicKey string) []byte {
	return []byte("EloneAl-Remote/quick-register/v1\n" +
		serverID + "\n" + challengeID + "\n" + nonce + "\n" + publicKey)
}

func (s *Service) Complete(ctx context.Context, id string, publicKey, signature []byte) (string, bool, error) {
    return s.CompleteWithTemporary(ctx,id,publicKey,signature,false)
}

func (s *Service) CompleteWithTemporary(ctx context.Context, id string, publicKey, signature []byte, temporary bool) (string, bool, error) {
	// Consume first. A replay or invalid signature cannot reuse the challenge.
	s.mu.Lock()
	item, ok := s.pending[id]
	delete(s.pending, id)
	now := s.now()
	s.mu.Unlock()
	if !ok || !now.Before(item.expires) || len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return "", false, ErrInvalidProof
	}
	var actualKey [ed25519.PublicKeySize]byte
	copy(actualKey[:], publicKey)
	if actualKey != item.key {
		return "", false, ErrInvalidProof
	}
	nonce := base64.RawURLEncoding.EncodeToString(item.nonce[:])
	pub := base64.RawURLEncoding.EncodeToString(publicKey)
	message := Message(s.serverID, id, nonce, pub)
	if !ed25519.Verify(ed25519.PublicKey(publicKey), message, signature) {
		return "", false, ErrInvalidProof
	}
    if temporary {
        temp,ok:=s.registry.(TemporaryRegistry)
        if !ok{return "",false,errors.New("temporary ID registration unavailable")}
        return temp.RegisterTemporary(ctx,publicKey)
    }
    return s.registry.Register(ctx,publicKey)
}
