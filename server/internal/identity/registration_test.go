package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

type fakeRegistry struct {
	calls int
}

func (f *fakeRegistry) Register(_ context.Context, key []byte) (string, bool, error) {
	f.calls++
	return "847291563", f.calls == 1, nil
}

func TestRegistrationAndSingleUse(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeRegistry{}
	s, err := NewService(fake, "test.example")
	if err != nil {
		t.Fatal(err)
	}
	ch, err := s.Issue(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubText := base64.RawURLEncoding.EncodeToString(pub)
	proof := ed25519.Sign(priv, Message(ch.ServerID, ch.ID, ch.Nonce, pubText))
	id, created, err := s.Complete(context.Background(), ch.ID, pub, proof)
	if err != nil || id != "847291563" || !created || fake.calls != 1 {
		t.Fatalf("registration id=%q created=%t error=%v calls=%d", id, created, err, fake.calls)
	}
	_, _, err = s.Complete(context.Background(), ch.ID, pub, proof)
	if !errors.Is(err, ErrInvalidProof) || fake.calls != 1 {
		t.Fatalf("replayed proof should be rejected: %v", err)
	}
}

func TestForgedProofConsumesChallenge(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeRegistry{}
	s, _ := NewService(fake, "test.example")
	ch, _ := s.Issue(pub)
	proof := ed25519.Sign(priv, Message(ch.ServerID, ch.ID, ch.Nonce, base64.RawURLEncoding.EncodeToString(pub)))
	proof[0] ^= 1
	_, _, err = s.Complete(context.Background(), ch.ID, pub, proof)
	if !errors.Is(err, ErrInvalidProof) || fake.calls != 0 {
		t.Fatalf("forged proof incorrectly accepted: %v", err)
	}
	proof[0] ^= 1
	_, _, err = s.Complete(context.Background(), ch.ID, pub, proof)
	if !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("consumed challenge incorrectly reused: %v", err)
	}
}

func TestExpiredChallenge(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeRegistry{}
	s, _ := NewService(fake, "test.example")
	now := time.Now()
	s.now = func() time.Time { return now }
	ch, _ := s.Issue(pub)
	s.now = func() time.Time { return now.Add(ChallengeLifetime + time.Second) }
	proof := ed25519.Sign(priv, Message(ch.ServerID, ch.ID, ch.Nonce, base64.RawURLEncoding.EncodeToString(pub)))
	_, _, err = s.Complete(context.Background(), ch.ID, pub, proof)
	if !errors.Is(err, ErrInvalidProof) || fake.calls != 0 {
		t.Fatalf("expired challenge incorrectly accepted: %v", err)
	}
}

func TestWrongKeyCannotUseChallenge(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	fake := &fakeRegistry{}
	s, _ := NewService(fake, "test.example")
	ch, _ := s.Issue(pub)
	proof := ed25519.Sign(otherPriv, Message(ch.ServerID, ch.ID, ch.Nonce, base64.RawURLEncoding.EncodeToString(otherPub)))
	_, _, err := s.Complete(context.Background(), ch.ID, otherPub, proof)
	if !errors.Is(err, ErrInvalidProof) || fake.calls != 0 {
		t.Fatalf("wrong key accepted: %v", err)
	}
}
