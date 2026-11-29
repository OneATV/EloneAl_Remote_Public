package identity

import (
	"crypto/ed25519"
	"errors"

	"elonealremote/server/internal/deviceid"
)

const tlsEnrollmentDomain = "EloneAlRemote/TLS-enrollment/1\x00"

var ErrTLSEnrollment = errors.New("invalid TLS enrollment proof")

// TLSEnrollmentProof proves possession of separate registered and TLS keys.
// The authority must independently identify the active registration, consume
// a fresh one-use challenge, enforce policy and issue a certificate separately.
// This function is not a challenge store, certificate issuer or session grant.
type TLSEnrollmentProof struct {
	RegistrationPublic    [32]byte
	TLSPublic             [32]byte
	RegistrationSignature [64]byte
	TLSSignature          [64]byte
}

func tlsEnrollmentMessage(id string, deployment, challenge [32]byte, proof TLSEnrollmentProof) ([]byte, error) {
	if !deviceid.Valid(id) || deployment == [32]byte{} || challenge == [32]byte{} ||
		proof.RegistrationPublic == [32]byte{} || proof.TLSPublic == [32]byte{} ||
		proof.RegistrationPublic == proof.TLSPublic {
		return nil, ErrTLSEnrollment
	}
	message := make([]byte, 0, len(tlsEnrollmentDomain)+137)
	message = append(message, tlsEnrollmentDomain...)
	message = append(message, id...)
	message = append(message, deployment[:]...)
	message = append(message, challenge[:]...)
	message = append(message, proof.RegistrationPublic[:]...)
	message = append(message, proof.TLSPublic[:]...)
	return message, nil
}

// VerifyTLSEnrollment checks both signatures against exact authority-owned
// context. expectedRegistration must come from the current trusted registry,
// not the proof or the routing server. Replay prevention is caller-owned.
func VerifyTLSEnrollment(id string, deployment, challenge, expectedRegistration [32]byte, proof TLSEnrollmentProof) error {
	if proof.RegistrationPublic != expectedRegistration ||
		!ValidPublicKey(proof.RegistrationPublic[:]) || !ValidPublicKey(proof.TLSPublic[:]) {
		return ErrTLSEnrollment
	}
	message, err := tlsEnrollmentMessage(id, deployment, challenge, proof)
	if err != nil {
		return err
	}
	if !ed25519.Verify(proof.RegistrationPublic[:], message, proof.RegistrationSignature[:]) ||
		!ed25519.Verify(proof.TLSPublic[:], message, proof.TLSSignature[:]) {
		return ErrTLSEnrollment
	}
	return nil
}
