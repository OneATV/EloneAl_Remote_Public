package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"errors"
	"sync"
	"time"

	"elonealremote/server/internal/deviceid"
)

// AutoTLSProvisioning issues certificates for active, cryptographically
// authenticated registrations. It does not provide session authorization.
type AutoTLSProvisioning struct {
	mu sync.Mutex
	pending map[string]tlsPending
	issuer *TLSCertificateIssuer
	deployment [32]byte
	active func(context.Context, string, [32]byte) bool
	bind func(context.Context, string, [32]byte, func([]byte, []byte, []byte) (IssuedTLSCertificate, error)) (IssuedTLSCertificate, error)
	now func() time.Time
}

func CheckAutoTLSStore(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return ErrTLSProvisioning
	}
	rows, err := db.QueryContext(ctx, "SELECT d.status, d.identity_public_key, c.deployment_id, c.tls_public_key, c.leaf_der FROM quick_devices d LEFT JOIN quick_device_tls c ON c.public_device_id = d.public_device_id LIMIT 0")
	if err != nil {
		return err
	}
	return rows.Close()
}

func NewAutoTLSProvisioning(issuer *TLSCertificateIssuer, deployment [32]byte, db *sql.DB) (*AutoTLSProvisioning, error) {
	if issuer == nil || issuer.root == nil || issuer.signer == nil || deployment == [32]byte{} || db == nil {
		return nil, ErrTLSProvisioning
	}
	p := &AutoTLSProvisioning{issuer: issuer, deployment: deployment, pending: make(map[string]tlsPending), now: time.Now}
	p.active = func(ctx context.Context, id string, reg [32]byte) bool {
		var status string
		var key []byte
		err := db.QueryRowContext(ctx, "SELECT status, identity_public_key FROM quick_devices WHERE public_device_id = ? AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP(6))", id).Scan(&status, &key)
		return err == nil && status == "active" && bytes.Equal(key, reg[:])
	}
	p.bind = func(ctx context.Context, id string, reg [32]byte, issue func([]byte, []byte, []byte) (IssuedTLSCertificate, error)) (IssuedTLSCertificate, error) {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return IssuedTLSCertificate{}, err
		}
		defer tx.Rollback()
		var status string
		var key []byte
		err = tx.QueryRowContext(ctx, "SELECT status, identity_public_key FROM quick_devices WHERE public_device_id = ? AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP(6)) FOR UPDATE", id).Scan(&status, &key)
		if err != nil || status != "active" || !bytes.Equal(key, reg[:]) {
			return IssuedTLSCertificate{}, ErrTLSProvisioning
		}
		var oldDeployment, oldKey, oldDER []byte
		err = tx.QueryRowContext(ctx, "SELECT deployment_id, tls_public_key, leaf_der FROM quick_device_tls WHERE public_device_id = ? FOR UPDATE", id).Scan(&oldDeployment, &oldKey, &oldDER)
		found := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return IssuedTLSCertificate{}, err
		}
		leaf, err := issue(oldDeployment, oldKey, oldDER)
		if err != nil {
			return IssuedTLSCertificate{}, err
		}
		// Extract the key from the issuer's output, not unverified request data.
		crt, err := x509.ParseCertificate(leaf.DER)
		if err != nil {
			return IssuedTLSCertificate{}, err
		}
		tlsKey, ok := crt.PublicKey.(ed25519.PublicKey)
		if !ok {
			return IssuedTLSCertificate{}, ErrTLSProvisioning
		}
		if !found {
			_, err = tx.ExecContext(ctx, "INSERT INTO quick_device_tls (public_device_id, deployment_id, tls_public_key, leaf_der) VALUES (?, ?, ?, ?)", id, deployment[:], []byte(tlsKey), leaf.DER)
		} else if !bytes.Equal(oldDER, leaf.DER) {
			_, err = tx.ExecContext(ctx, "UPDATE quick_device_tls SET leaf_der = ? WHERE public_device_id = ?", leaf.DER, id)
		}
		if err != nil {
			return IssuedTLSCertificate{}, err
		}
		if err := tx.Commit(); err != nil {
			return IssuedTLSCertificate{}, err
		}
		return leaf, nil
	}
	return p, nil
}

func (p *AutoTLSProvisioning) Active(ctx context.Context, id string, reg [32]byte) bool {
	return deviceid.Valid(id) && ValidPublicKey(reg[:]) && p.active(ctx, id, reg)
}

func (p *AutoTLSProvisioning) Challenge(id string, reg [32]byte) ([32]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if !p.Active(ctx, id, reg) {
		return [32]byte{}, ErrTLSProvisioning
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	for k, pending := range p.pending {
		if !now.Before(pending.expires) {
			delete(p.pending, k)
		}
	}
	if _, found := p.pending[id]; found {
		return [32]byte{}, ErrTLSProvisioning
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [32]byte{} {
		return [32]byte{}, ErrTLSProvisioning
	}
	p.pending[id] = tlsPending{nonce: nonce, expires: now.Add(ChallengeLifetime)}
	return nonce, nil
}

func (p *AutoTLSProvisioning) Complete(id string, reg, nonce [32]byte, proof TLSEnrollmentProof) (IssuedTLSCertificate, error) {
	if !deviceid.Valid(id) || nonce == [32]byte{} {
		return IssuedTLSCertificate{}, ErrTLSProvisioning
	}
	// Verify proof before consuming so an unauthenticated caller cannot
	// destroy a valid pending nonce. The exact nonce is then consumed once.
	if VerifyTLSEnrollment(id, p.deployment, nonce, reg, proof) != nil {
		return IssuedTLSCertificate{}, ErrTLSProvisioning
	}
	p.mu.Lock()
	item, found := p.pending[id]
	if !found || item.nonce != nonce || !p.now().Before(item.expires) {
		p.mu.Unlock()
		return IssuedTLSCertificate{}, ErrTLSProvisioning
	}
	delete(p.pending, id)
	p.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return p.bind(ctx, id, reg, func(oldDeployment, oldKey, oldDER []byte) (IssuedTLSCertificate, error) {
		now := p.now()
		// First binding is authorized by the current registration key's
		// verified signature over this TLS key. Subsequent renewal must use
		// that persisted key; implicit replacement/recovery is prohibited.
		if oldKey != nil {
			if !bytes.Equal(oldDeployment, p.deployment[:]) || !bytes.Equal(oldKey, proof.TLSPublic[:]) {
				return IssuedTLSCertificate{}, ErrTLSProvisioning
			}
			crt, err := x509.ParseCertificate(oldDER)
			if err != nil {
				return IssuedTLSCertificate{}, ErrTLSProvisioning
			}
			pub, ok := crt.PublicKey.(ed25519.PublicKey)
			if !ok || !bytes.Equal(pub, oldKey) || crt.CheckSignatureFrom(p.issuer.root) != nil ||
				crt.VerifyHostname("er-"+id+".invalid") != nil {
				return IssuedTLSCertificate{}, ErrTLSProvisioning
			}
			if now.Add(trustedLeafRenewBefore).Before(crt.NotAfter) && !now.Before(crt.NotBefore) {
				roots := x509.NewCertPool()
				roots.AddCert(p.issuer.root)
				if _, err := crt.Verify(x509.VerifyOptions{Roots: roots, DNSName: "er-"+id+".invalid", CurrentTime: now}); err != nil {
					return IssuedTLSCertificate{}, ErrTLSProvisioning
				}
				return IssuedTLSCertificate{DER: bytes.Clone(oldDER), Fingerprint: sha256.Sum256(oldDER), DNSName: "er-"+id+".invalid", ExpiresAt: crt.NotAfter}, nil
			}
		}
		return p.issuer.Issue(id, p.deployment, nonce, reg, proof.TLSPublic, proof, now)
	})
}
