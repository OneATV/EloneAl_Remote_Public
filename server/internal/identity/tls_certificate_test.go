package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestTrustedTLSCertificate(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "EloneAl synthetic test CA"},
		NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(3 * trustedLeafLifetime),
		IsCA: true,
		BasicConstraintsValid: true,
		MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewTLSCertificateIssuer(caDER, caKey)
	if err != nil {
		t.Fatal(err)
	}
	regPub, regKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tlsPub, tlsKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var proof TLSEnrollmentProof
	copy(proof.RegistrationPublic[:], regPub)
	copy(proof.TLSPublic[:], tlsPub)
	deployment, challenge := [32]byte{8}, [32]byte{9}
	const id = "123456789"
	msg, err := tlsEnrollmentMessage(id, deployment, challenge, proof)
	if err != nil {
		t.Fatal(err)
	}
	copy(proof.RegistrationSignature[:], ed25519.Sign(regKey, msg))
	copy(proof.TLSSignature[:], ed25519.Sign(tlsKey, msg))
	out, err := issuer.Issue(id, deployment, challenge, proof.RegistrationPublic, proof.TLSPublic, proof, now)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(out.DER)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.IsCA || !bytes.Equal(leaf.PublicKey.(ed25519.PublicKey), tlsPub) ||
		out.Fingerprint != sha256.Sum256(out.DER) ||
		out.DNSName != "er-123456789.invalid" ||
		!out.ExpiresAt.Equal(now.Add(365*24*time.Hour)) ||
		!leaf.NotAfter.Equal(out.ExpiresAt) {
		t.Fatal("unexpected certificate profile")
	}
	roots := x509.NewCertPool()
	roots.AddCert(issuer.root)
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots: roots, CurrentTime: now, DNSName: out.DNSName,
			KeyUsages: []x509.ExtKeyUsage{usage},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, DNSName: "er-987654321.invalid"}); err == nil {
		t.Fatal("wrong host name accepted")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now.Add(366*24*time.Hour), DNSName: out.DNSName}); err == nil {
		t.Fatal("expired leaf accepted")
	}
	if _, err := NewTLSCertificateIssuer(caDER, tlsKey); err == nil {
		t.Fatal("wrong CA key accepted")
	}
	if _, err := issuer.Issue(id, deployment, challenge, proof.RegistrationPublic, [32]byte{7}, proof, now); err == nil {
		t.Fatal("unapproved TLS key accepted")
	}
	if _, err := issuer.Issue(id, deployment, [32]byte{7}, proof.RegistrationPublic, proof.TLSPublic, proof, now); err == nil {
		t.Fatal("wrong challenge accepted")
	}
	if _, err := issuer.Issue(id, deployment, challenge, proof.RegistrationPublic, proof.TLSPublic, proof, now.Add(3*trustedLeafLifetime-5*time.Minute)); err == nil {
		t.Fatal("leaf would outlive CA")
	}
}
