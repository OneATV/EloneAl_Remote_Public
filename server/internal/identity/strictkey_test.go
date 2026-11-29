package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"filippo.io/edwards25519"
)

func TestStrictPublicKeys(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !ValidPublicKey(pub) {
		t.Fatal("valid key rejected")
	}
	torsion := make([]byte, 32)
	p, err := new(edwards25519.Point).SetBytes(torsion)
	if err != nil {
		t.Fatal(err)
	}
	q, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil {
		t.Fatal(err)
	}
	mixed := new(edwards25519.Point).Add(q, p).Bytes()
	for _, key := range [][]byte{nil, torsion, edwards25519.NewIdentityPoint().Bytes(), mixed} {
		if ValidPublicKey(key) {
			t.Fatalf("invalid key accepted: %x", key)
		}
	}
}

func TestPilotApprovedKeyAndInvalidLength(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	fp := sha256.Sum256(pub)
	s, err := NewPilotService(&fakeRegistry{}, "test.example", hex.EncodeToString(fp[:]))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Issue(other); !errors.Is(err, ErrKeyNotAllowed) {
		t.Fatal("unapproved key not rejected", err)
	}
	ch, err := s.Issue(pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Complete(context.Background(), ch.ID, pub, nil); !errors.Is(err, ErrInvalidProof) {
		t.Fatal(err)
	}
	if _, ok := s.pending[ch.ID]; ok {
		t.Fatal("malformed signature did not consume challenge")
	}
}

func TestTwoApprovedKeys(t *testing.T) {
	pub1, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub3, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fp1, fp2 := sha256.Sum256(pub1), sha256.Sum256(pub2)
	a, b := hex.EncodeToString(fp1[:]), hex.EncodeToString(fp2[:])
	s, err := NewPilotService(&fakeRegistry{}, "test.example", a, b)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range [][]byte{pub1, pub2} {
		if _, err := s.Issue(key); err != nil {
			t.Fatal("approved key rejected", err)
		}
	}
	if _, err := s.Issue(pub3); !errors.Is(err, ErrKeyNotAllowed) {
		t.Fatal("unapproved key accepted", err)
	}
	for _, extra := range [][]string{{a}, {""}, {"*"}, {b, b}} {
		if _, err := NewPilotService(&fakeRegistry{}, "test.example", a, extra...); err == nil {
			t.Fatal("invalid additional key configuration accepted")
		}
	}
}

func TestMultipleApprovedKeys(t *testing.T) {
	var fingerprints []string
	var publicKeys []ed25519.PublicKey
	for i := 0; i < 4; i++ {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		fp := sha256.Sum256(pub)
		fingerprints = append(fingerprints, hex.EncodeToString(fp[:]))
		publicKeys = append(publicKeys, pub)
	}
	s, err := NewPilotService(&fakeRegistry{}, "test.example", fingerprints[0], fingerprints[1:3]...)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range publicKeys[:3] {
		if _, err := s.Issue(key); err != nil {
			t.Fatal("approved key rejected", err)
		}
	}
	if _, err := s.Issue(publicKeys[3]); !errors.Is(err, ErrKeyNotAllowed) {
		t.Fatal("unapproved key accepted", err)
	}
	if _, err := ParsePilotFingerprints(fingerprints[0], make([]string, MaxPilotKeys)...); err == nil {
		t.Fatal("oversized pilot accepted")
	}
}
