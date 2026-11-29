package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type provisioningTestKeys struct {
	reg ed25519.PrivateKey
	tls ed25519.PrivateKey
}

func TestTLSProvisioning(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "synthetic provisioning CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(3 * trustedLeafLifetime),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, caPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewTLSCertificateIssuer(der, caKey)
	if err != nil {
		t.Fatal(err)
	}
	approved := [2]ApprovedTLSDevice{{ID: "123456789"}, {ID: "987654321"}}
	var keys [2]provisioningTestKeys
	for i := range approved {
		regPub, reg, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tlsPub, tls, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		copy(approved[i].Registration[:], regPub)
		copy(approved[i].TLS[:], tlsPub)
		keys[i] = provisioningTestKeys{reg: reg, tls: tls}
	}
	deployment := [32]byte{8}
	p, err := NewTLSProvisioning(issuer, deployment, approved)
	if err != nil {
		t.Fatal(err)
	}
	p.now = func() time.Time { return now }
	sign := func(i int, nonce [32]byte) TLSEnrollmentProof {
		t.Helper()
		a := approved[i]
		proof := TLSEnrollmentProof{RegistrationPublic: a.Registration, TLSPublic: a.TLS}
		msg, err := tlsEnrollmentMessage(a.ID, deployment, nonce, proof)
		if err != nil {
			t.Fatal(err)
		}
		copy(proof.RegistrationSignature[:], ed25519.Sign(keys[i].reg, msg))
		copy(proof.TLSSignature[:], ed25519.Sign(keys[i].tls, msg))
		return proof
	}
	a, b := approved[0], approved[1]
	if _, err := p.Challenge(a.ID, b.Registration); err == nil {
		t.Fatal("foreign registration accepted")
	}
	if _, err := p.Challenge("111111111", a.Registration); err == nil {
		t.Fatal("unknown ID accepted")
	}
	nonce, err := p.Challenge(a.ID, a.Registration)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Challenge(a.ID, a.Registration); err == nil {
		t.Fatal("pending challenge overwritten")
	}
	proof := sign(0, nonce)
	bad := proof
	bad.TLSSignature[0] ^= 1
	if _, err := p.Complete(a.ID, a.Registration, nonce, bad); err == nil {
		t.Fatal("invalid proof accepted")
	}
	if _, err := p.Complete(a.ID, a.Registration, nonce, proof); err == nil {
		t.Fatal("failed proof challenge reused")
	}
	nonce, err = p.Challenge(a.ID, a.Registration)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(ChallengeLifetime)
	if _, err := p.Complete(a.ID, a.Registration, nonce, sign(0, nonce)); err == nil {
		t.Fatal("expired challenge accepted")
	}
	var issued [2]IssuedTLSCertificate
	for i, d := range approved {
		n, err := p.Challenge(d.ID, d.Registration)
		if err != nil {
			t.Fatal(err)
		}
		s := sign(i, n)
		issued[i], err = p.Complete(d.ID, d.Registration, n, s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Complete(d.ID, d.Registration, n, s); err == nil {
			t.Fatal("successful proof replayed")
		}
	}
	left, right, err := p.CurrentPair(a.ID, a.Registration, b.ID)
	if err != nil || left.Fingerprint != issued[0].Fingerprint || right.Fingerprint != issued[1].Fingerprint {
		t.Fatal("wrong current pair", err)
	}
	left.DER[0] ^= 1
	again, _, err := p.CurrentPair(a.ID, a.Registration, b.ID)
	if err != nil || again.DER[0] != issued[0].DER[0] {
		t.Fatal("stored certificate mutated")
	}
	if _, _, err := p.CurrentPair(a.ID, b.Registration, b.ID); err == nil {
		t.Fatal("foreign pair lookup accepted")
	}
	// An ordinary reconnect must not rotate the leaf or its fingerprint.
	now = now.Add(24 * time.Hour)
	reconnect, err := p.Challenge(a.ID, a.Registration)
	if err != nil {
		t.Fatal(err)
	}
	same, err := p.Complete(a.ID, a.Registration, reconnect, sign(0, reconnect))
	if err != nil || same.Fingerprint != issued[0].Fingerprint {
		t.Fatal("valid certificate unnecessarily replaced", err)
	}
	// Renewal begins 30 days before expiry, with the same approved key.
	now = issued[0].ExpiresAt.Add(-trustedLeafRenewBefore)
	renew, err := p.Challenge(a.ID, a.Registration)
	if err != nil {
		t.Fatal(err)
	}
	newLeaf, err := p.Complete(a.ID, a.Registration, renew, sign(0, renew))
	if err != nil || newLeaf.Fingerprint == issued[0].Fingerprint ||
		!newLeaf.ExpiresAt.Equal(now.Add(trustedLeafLifetime)) {
		t.Fatal("certificate renewal failed", err)
	}
	now = issued[1].ExpiresAt
	if _, _, err := p.CurrentPair(a.ID, a.Registration, b.ID); err == nil {
		t.Fatal("expired certificates accepted")
	}
	n, err := p.Challenge(b.ID, b.Registration)
	if err != nil {
		t.Fatal(err)
	}
	p.Revoke(b.ID)
	if _, err := p.Complete(b.ID, b.Registration, n, sign(1, n)); err == nil {
		t.Fatal("revoked issuance accepted")
	}
	if _, err := p.Challenge(b.ID, b.Registration); err == nil {
		t.Fatal("revoked challenge accepted")
	}
	duplicate := approved
	duplicate[1].TLS = duplicate[0].Registration
	if _, err := NewTLSProvisioning(issuer, deployment, duplicate); err == nil {
		t.Fatal("shared key accepted")
	}

	// Actual HTTP dispatch with synthetic TLS state; no listener.
	h, err := NewTLSProvisioningHandler(p, func(_ context.Context, id string, reg [32]byte) bool {
		return id == a.ID && reg == a.Registration
	})
	if err != nil {
		t.Fatal(err)
	}
	post := func(path string, body []byte, secure bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://authority.invalid"+path, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/octet-stream")
		if secure {
			r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
		} else {
			r.TLS = nil
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	body := append([]byte(a.ID), a.Registration[:]...)
	if got := post("/v1/tls/challenge", body, false); got.Code != http.StatusForbidden {
		t.Fatal("plain HTTP accepted")
	}
	if got := post("/v1/tls/challenge", body[:40], true); got.Code != http.StatusBadRequest {
		t.Fatal("malformed challenge accepted")
	}
	foreign := append([]byte(b.ID), b.Registration[:]...)
	if got := post("/v1/tls/challenge", foreign, true); got.Code != http.StatusForbidden {
		t.Fatal("ineligible identity accepted")
	}
	w := post("/v1/tls/challenge", body, true)
	if w.Code != http.StatusOK || w.Body.Len() != 32 {
		t.Fatal("challenge HTTP failed", w.Code)
	}
	var httpNonce [32]byte
	copy(httpNonce[:], w.Body.Bytes())
	httpProof := sign(0, httpNonce)
	complete := append(append([]byte(nil), body...), httpNonce[:]...)
	complete = append(complete, httpProof.TLSPublic[:]...)
	complete = append(complete, httpProof.RegistrationSignature[:]...)
	complete = append(complete, httpProof.TLSSignature[:]...)
	w = post("/v1/tls/complete", complete, true)
	if w.Code != http.StatusOK {
		t.Fatal("certificate HTTP failed", w.Code)
	}
	if _, err := x509.ParseCertificate(w.Body.Bytes()); err != nil {
		t.Fatal(err)
	}
	if w := post("/v1/tls/complete", complete, true); w.Code != http.StatusForbidden {
		t.Fatal("HTTP proof replay accepted")
	}
}
