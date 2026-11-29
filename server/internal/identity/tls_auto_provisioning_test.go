package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestAutoTLSProvisioning(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "auto TLS test"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(3*trustedLeafLifetime),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, caPub, caKey)
	if err != nil { t.Fatal(err) }
	issuer, err := NewTLSCertificateIssuer(der, caKey)
	if err != nil { t.Fatal(err) }
	type record struct {
		reg, key [32]byte
		regPriv, tlsPriv ed25519.PrivateKey
		leaf IssuedTLSCertificate
		revoked bool
	}
	records := map[string]*record{}
	for _, id := range []string{"123456789", "234567891", "345678912"} {
		r := &record{}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil { t.Fatal(err) }
		copy(r.reg[:], pub)
		r.regPriv = priv
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil { t.Fatal(err) }
		copy(r.key[:], pub)
		r.tlsPriv = priv
		records[id] = r
	}
	deployment := [32]byte{9}
	active := func(_ context.Context, id string, reg [32]byte) bool {
		r := records[id]
		return r != nil && !r.revoked && r.reg == reg
	}
	newBackend := func() *AutoTLSProvisioning {
		p := &AutoTLSProvisioning{issuer: issuer, deployment: deployment, pending: make(map[string]tlsPending), now: func() time.Time { return now }, active: active}
		p.bind = func(ctx context.Context, id string, reg [32]byte, issue func([]byte, []byte, []byte) (IssuedTLSCertificate, error)) (IssuedTLSCertificate, error) {
			if !active(ctx, id, reg) { return IssuedTLSCertificate{}, ErrTLSProvisioning }
			r := records[id]
			var oldDeployment, oldKey []byte
			if len(r.leaf.DER) != 0 { oldDeployment, oldKey = deployment[:], r.key[:] }
			leaf, err := issue(oldDeployment, oldKey, r.leaf.DER)
			if err == nil { r.leaf = leaf }
			return leaf, err
		}
		return p
	}
	sign := func(id string, nonce [32]byte, tlsPriv ed25519.PrivateKey) TLSEnrollmentProof {
		t.Helper()
		r := records[id]
		proof := TLSEnrollmentProof{RegistrationPublic: r.reg}
		copy(proof.TLSPublic[:], tlsPriv.Public().(ed25519.PublicKey))
		msg, err := tlsEnrollmentMessage(id, deployment, nonce, proof)
		if err != nil { t.Fatal(err) }
		copy(proof.RegistrationSignature[:], ed25519.Sign(r.regPriv, msg))
		copy(proof.TLSSignature[:], ed25519.Sign(tlsPriv, msg))
		return proof
	}
	p := newBackend()
	id := "123456789"
	r := records[id]
	if _, err := p.Challenge(id, records["234567891"].reg); err == nil { t.Fatal("foreign registration accepted") }
	if _, err := p.Challenge("987654321", r.reg); err == nil { t.Fatal("unknown device accepted") }
	for id, r := range records {
		n, err := p.Challenge(id, r.reg)
		if err != nil { t.Fatal(err) }
		proof := sign(id, n, r.tlsPriv)
		bad := proof
		bad.TLSSignature[0] ^= 1
		if _, err := p.Complete(id, r.reg, n, bad); err == nil { t.Fatal("bad signature accepted") }
		leaf, err := p.Complete(id, r.reg, n, proof)
		if err != nil || !leaf.ExpiresAt.Equal(now.Add(trustedLeafLifetime)) { t.Fatal("issuance failed", err) }
		if _, err := p.Complete(id, r.reg, n, proof); err == nil { t.Fatal("replay accepted") }
	}
	old := bytes.Clone(r.leaf.DER)
	p = newBackend()
	n, err := p.Challenge(id, r.reg)
	if err != nil { t.Fatal(err) }
	leaf, err := p.Complete(id, r.reg, n, sign(id, n, r.tlsPriv))
	if err != nil || !bytes.Equal(old, leaf.DER) { t.Fatal("restart rotated valid leaf", err) }
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	n, err = p.Challenge(id, r.reg)
	if err != nil { t.Fatal(err) }
	if _, err := p.Complete(id, r.reg, n, sign(id, n, other)); err == nil { t.Fatal("TLS key substitution accepted") }
	now = leaf.ExpiresAt.Add(-trustedLeafRenewBefore)
	n, err = p.Challenge(id, r.reg)
	if err != nil { t.Fatal(err) }
	leaf, err = p.Complete(id, r.reg, n, sign(id, n, r.tlsPriv))
	if err != nil || bytes.Equal(old, leaf.DER) { t.Fatal("renewal failed", err) }
	n, err = p.Challenge(id, r.reg)
	if err != nil { t.Fatal(err) }
	r.revoked = true
	if _, err := p.Complete(id, r.reg, n, sign(id, n, r.tlsPriv)); err == nil { t.Fatal("revocation race accepted") }
	if _, err := p.Challenge(id, r.reg); err == nil { t.Fatal("revoked device accepted") }
}
