package identity

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"
	"time"

	"elonealremote/server/internal/deviceid"
)

const (
	trustedLeafLifetime = 365 * 24 * time.Hour
	trustedLeafRenewBefore = 30 * 24 * time.Hour
	trustedLeafSkew     = 30 * time.Second
)

var ErrTLSCertificate = errors.New("TLS certificate issuance rejected")

// TLSCertificateIssuer is a native X.509 building block for er-authority.
// It is not a registration store, challenge consumer or policy engine.
// No routing process or existing HTTP handler instantiates it.
type TLSCertificateIssuer struct {
	root   *x509.Certificate
	signer crypto.Signer
}

type IssuedTLSCertificate struct {
	DER         []byte
	Fingerprint [32]byte
	DNSName     string
	ExpiresAt   time.Time
}

// NewTLSCertificateIssuer uses an independently provisioned dedicated CA,
// not a public Web PKI root or a CA supplied by the enrollment request.
func NewTLSCertificateIssuer(rootDER []byte, signer crypto.Signer) (*TLSCertificateIssuer, error) {
	if signer == nil || len(rootDER) == 0 || len(rootDER) > 16*1024 {
		return nil, ErrTLSCertificate
	}
	root, err := x509.ParseCertificate(bytes.Clone(rootDER))
	if err != nil || !root.BasicConstraintsValid || !root.IsCA ||
		!root.MaxPathLenZero || root.KeyUsage&x509.KeyUsageCertSign == 0 ||
		!bytes.Equal(root.RawIssuer, root.RawSubject) ||
		root.CheckSignatureFrom(root) != nil {
		return nil, ErrTLSCertificate
	}
	pub, ok := root.PublicKey.(ed25519.PublicKey)
	if !ok || !ValidPublicKey(pub) {
		return nil, ErrTLSCertificate
	}
	signerPub, ok := signer.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(pub, signerPub) {
		return nil, ErrTLSCertificate
	}
	return &TLSCertificateIssuer{root: root, signer: signer}, nil
}

// Issue is the final certificate construction step only. The authority
// caller MUST independently establish current eligibility, approve this
// exact ID and both keys, consume its single-use challenge, and serialize
// issuance against revocation/recovery. expectedTLS must be independently
// bound to the registered identity: automatic enrollment verifies the registered
// key's fresh signature over the separate TLS key and persists that binding.
// A request-supplied key without that verification is insufficient.
// Neither this function nor a certificate grants remote session rights.
func (i *TLSCertificateIssuer) Issue(id string, deployment, challenge, expectedRegistration, expectedTLS [32]byte, proof TLSEnrollmentProof, now time.Time) (IssuedTLSCertificate, error) {
	if i == nil || i.root == nil || i.signer == nil || !deviceid.Valid(id) ||
		proof.TLSPublic != expectedTLS || now.IsZero() ||
		VerifyTLSEnrollment(id, deployment, challenge, expectedRegistration, proof) != nil {
		return IssuedTLSCertificate{}, ErrTLSCertificate
	}
	now = now.UTC().Truncate(time.Second)
	if now.Before(i.root.NotBefore) || !now.Before(i.root.NotAfter) {
		return IssuedTLSCertificate{}, ErrTLSCertificate
	}
	notBefore := now.Add(-trustedLeafSkew)
	if notBefore.Before(i.root.NotBefore) {
		notBefore = i.root.NotBefore
	}
	notAfter := now.Add(trustedLeafLifetime)
	if notAfter.After(i.root.NotAfter) {
		return IssuedTLSCertificate{}, ErrTLSCertificate
	}
	// Uniform nonzero serial in [1, 2^128-1].
	limit := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return IssuedTLSCertificate{}, err
	}
	serial.Add(serial, big.NewInt(1))
	name := "er-" + id + ".invalid"
	leaf := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{name},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, i.root, ed25519.PublicKey(expectedTLS[:]), i.signer)
	if err != nil {
		return IssuedTLSCertificate{}, err
	}
	if len(der) == 0 || len(der) > 16*1024 {
		return IssuedTLSCertificate{}, ErrTLSCertificate
	}
	return IssuedTLSCertificate{
		DER:         der,
		Fingerprint: sha256.Sum256(der),
		DNSName:     name,
		ExpiresAt:   notAfter,
	}, nil
}
