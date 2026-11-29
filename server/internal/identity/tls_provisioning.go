package identity

import (
	"crypto/rand"
	"errors"
	"sync"
	"time"

	"elonealremote/server/internal/deviceid"
)

var ErrTLSProvisioning = errors.New("TLS provisioning denied")

// ApprovedTLSDevice is supplied by the trusted authority administrator, never
// by the enrollment requester or routing service. Fixed two-device prototype
// only; this is not a general enrollment policy or a durable eligibility store.
type ApprovedTLSDevice struct {
	ID           string
	Registration [32]byte
	TLS          [32]byte
}

type tlsPending struct {
	nonce   [32]byte
	expires time.Time
}

type tlsDevice struct {
	approval ApprovedTLSDevice
	pending  tlsPending
	revoked  bool
	leaf     IssuedTLSCertificate
}

// TLSProvisioning serializes challenges, certificate issuance and denial for
// exactly two independently approved devices. It has no HTTP or network
// caller. A service restart must not be treated as continuity or permission
// to restore revoked approvals. The authority owner must establish current
// eligibility before constructing it; no managed-state/SQL bypass.
type TLSProvisioning struct {
	mu         sync.Mutex
	issuer     *TLSCertificateIssuer
	deployment [32]byte
	devices    map[string]*tlsDevice
	now        func() time.Time
}

func NewTLSProvisioning(issuer *TLSCertificateIssuer, deployment [32]byte, approved [2]ApprovedTLSDevice) (*TLSProvisioning, error) {
	if issuer == nil || issuer.root == nil || issuer.signer == nil || deployment == [32]byte{} {
		return nil, ErrTLSProvisioning
	}
	p := &TLSProvisioning{
		issuer: issuer, deployment: deployment,
		devices: make(map[string]*tlsDevice, 2), now: time.Now,
	}
	keys := make(map[[32]byte]bool, 4)
	for _, a := range approved {
		if !deviceid.Valid(a.ID) || p.devices[a.ID] != nil {
			return nil, ErrTLSProvisioning
		}
		for _, key := range [][32]byte{a.Registration, a.TLS} {
			if keys[key] || !ValidPublicKey(key[:]) {
				return nil, ErrTLSProvisioning
			}
			keys[key] = true
		}
		p.devices[a.ID] = &tlsDevice{approval: a}
	}
	return p, nil
}

// Challenge returns only a public nonce, never a grant or credential.
// Bootstrap HTTPS may request it by exact approved public identity before
// proof of possession. The authority must enforce source/rate limits and
// current eligibility; no existing pending challenge is overwritten.
func (p *TLSProvisioning) Challenge(id string, registration [32]byte) ([32]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	d := p.devices[id]
	now := p.now()
	if d == nil || d.revoked || d.approval.Registration != registration ||
		(!d.pending.expires.IsZero() && now.Before(d.pending.expires)) {
		return [32]byte{}, ErrTLSProvisioning
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [32]byte{} {
		return [32]byte{}, ErrTLSProvisioning
	}
	d.pending = tlsPending{nonce: nonce, expires: now.Add(ChallengeLifetime)}
	return nonce, nil
}

// Complete consumes the exact pending challenge before signature verification.
// Exact approved registration and both signatures authenticate the bootstrap
// proof. The authority must independently check current eligibility before
// dispatch, never accept the requester-supplied key as trusted.
func (p *TLSProvisioning) Complete(id string, registration, nonce [32]byte, proof TLSEnrollmentProof) (IssuedTLSCertificate, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	d := p.devices[id]
	if d == nil || d.revoked || d.approval.Registration != registration {
		return IssuedTLSCertificate{}, ErrTLSProvisioning
	}
	now := p.now()
	item := d.pending
	if nonce == [32]byte{} || item.nonce != nonce {
		return IssuedTLSCertificate{}, ErrTLSProvisioning
	}
	d.pending = tlsPending{}
	if !now.Before(item.expires) {
		return IssuedTLSCertificate{}, ErrTLSProvisioning
	}
	// Authenticate every completion, including when returning an existing leaf.
	if proof.TLSPublic != d.approval.TLS ||
		VerifyTLSEnrollment(id, p.deployment, nonce, d.approval.Registration, proof) != nil {
		return IssuedTLSCertificate{}, ErrTLSProvisioning
	}
	// Keep stable leaf fingerprints during ordinary reconnects. A current
	// authority decision remains mandatory, independent of certificate age.
	if len(d.leaf.DER) != 0 && now.Add(trustedLeafRenewBefore).Before(d.leaf.ExpiresAt) &&
		!now.Before(p.issuer.root.NotBefore) {
		leaf := d.leaf
		leaf.DER = append([]byte(nil), leaf.DER...)
		return leaf, nil
	}
	leaf, err := p.issuer.Issue(id, p.deployment, nonce, d.approval.Registration, d.approval.TLS, proof, now)
	if err != nil {
		return IssuedTLSCertificate{}, ErrTLSProvisioning
	}
	d.leaf = leaf
	// Never share the stored DER slice with an external caller.
	leaf.DER = append([]byte(nil), leaf.DER...)
	return leaf, nil
}

// CurrentPair returns only fresh public certificate information for the two
// approved devices. The trusted authority must check current eligibility
// and authenticated requester before disclosing it. Not an access grant;
// callers must not use cached metadata as live authorization.
func (p *TLSProvisioning) CurrentPair(id string, registration [32]byte, peer string) (IssuedTLSCertificate, IssuedTLSCertificate, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	a, b := p.devices[id], p.devices[peer]
	now := p.now()
	if a == nil || b == nil || a == b || a.revoked || b.revoked ||
		a.approval.Registration != registration ||
		!now.Before(a.leaf.ExpiresAt) || !now.Before(b.leaf.ExpiresAt) {
		return IssuedTLSCertificate{}, IssuedTLSCertificate{}, ErrTLSProvisioning
	}
	left, right := a.leaf, b.leaf
	left.DER = append([]byte(nil), left.DER...)
	right.DER = append([]byte(nil), right.DER...)
	return left, right, nil
}

// Revoke is terminal in this instance. This only denies new issuance and
// metadata; existing certificates and established TLS streams require
// independent live revocation/expiry enforcement by their owners.
func (p *TLSProvisioning) Revoke(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if d := p.devices[id]; d != nil {
		d.revoked = true
		d.pending = tlsPending{}
		d.leaf = IssuedTLSCertificate{}
	}
}
