package identity

import (
	"crypto/ed25519"
	"testing"
)

func TestTLSEnrollmentProof(t *testing.T) {
	reg := ed25519.NewKeyFromSeed(make([]byte, 32))
	seed := make([]byte, 32)
	seed[0] = 1
	tls := ed25519.NewKeyFromSeed(seed)
	var proof TLSEnrollmentProof
	copy(proof.RegistrationPublic[:], reg.Public().(ed25519.PublicKey))
	copy(proof.TLSPublic[:], tls.Public().(ed25519.PublicKey))
	deployment, challenge := [32]byte{8}, [32]byte{9}
	const id = "123456789"
	msg, err := tlsEnrollmentMessage(id, deployment, challenge, proof)
	if err != nil {
		t.Fatal(err)
	}
	copy(proof.RegistrationSignature[:], ed25519.Sign(reg, msg))
	copy(proof.TLSSignature[:], ed25519.Sign(tls, msg))
	if err := VerifyTLSEnrollment(id, deployment, challenge, proof.RegistrationPublic, proof); err != nil {
		t.Fatal(err)
	}
	if VerifyTLSEnrollment("987654321", deployment, challenge, proof.RegistrationPublic, proof) == nil ||
		VerifyTLSEnrollment(id, [32]byte{7}, challenge, proof.RegistrationPublic, proof) == nil ||
		VerifyTLSEnrollment(id, deployment, [32]byte{7}, proof.RegistrationPublic, proof) == nil ||
		VerifyTLSEnrollment(id, deployment, challenge, [32]byte{7}, proof) == nil {
		t.Fatal("wrong enrollment context accepted")
	}
	bad := proof
	bad.TLSSignature[0] ^= 1
	if VerifyTLSEnrollment(id, deployment, challenge, proof.RegistrationPublic, bad) == nil {
		t.Fatal("wrong TLS signature accepted")
	}
	bad = proof
	bad.RegistrationSignature[0] ^= 1
	if VerifyTLSEnrollment(id, deployment, challenge, proof.RegistrationPublic, bad) == nil {
		t.Fatal("wrong registration signature accepted")
	}
	bad = proof
	bad.TLSPublic = bad.RegistrationPublic
	if VerifyTLSEnrollment(id, deployment, challenge, proof.RegistrationPublic, bad) == nil {
		t.Fatal("same key accepted")
	}
	bad = proof
	bad.TLSPublic = [32]byte{1}
	if VerifyTLSEnrollment(id, deployment, challenge, proof.RegistrationPublic, bad) == nil {
		t.Fatal("invalid subgroup key accepted")
	}
}
