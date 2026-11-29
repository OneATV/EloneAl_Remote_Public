package identity

import (
	"bytes"
	"crypto/ed25519"

	"filippo.io/edwards25519"
)

// ValidPublicKey requires a canonical, nonidentity point in the prime-order subgroup.
// Multiplication by the cofactor removes torsion; multiplying back by the
// inverse of 8 modulo the prime subgroup order must recover the input.
func ValidPublicKey(key []byte) bool {
	if len(key) != ed25519.PublicKeySize {
		return false
	}
	p, err := new(edwards25519.Point).SetBytes(key)
	if err != nil || !bytes.Equal(p.Bytes(), key) || p.Equal(edwards25519.NewIdentityPoint()) == 1 {
		return false
	}
	// (3*l + 1)/8, where l is the Ed25519 prime subgroup order.
	inverse8, err := new(edwards25519.Scalar).SetCanonicalBytes([]byte{
		121, 47, 220, 226, 41, 229, 6, 97, 208, 218, 28, 125, 179, 157, 211, 7,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6,
	})
	if err != nil {
		return false
	}
	q := new(edwards25519.Point).MultByCofactor(p)
	return new(edwards25519.Point).ScalarMult(inverse8, q).Equal(p) == 1
}
