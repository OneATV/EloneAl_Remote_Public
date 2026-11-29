package identity

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"sync"
	"time"
)

// TLSBootstrapEligibility must consult the independent current authority.
// It must deny unknown or revoked registration and unavailable state. This
// is certificate issuance eligibility only, never live session authorization.
type TLSBootstrapEligibility func(context.Context, string, [32]byte) bool

// NewTLSProvisioningHandler is a candidate dedicated authority HTTPS handler.
// Public challenge issuance is bounded; completion authenticates both keys.
// The automatic backend serializes issuance with the active registry row.
// No session permission, relay or remote access is exposed.
type tlsProvisioner interface {
	Challenge(string, [32]byte) ([32]byte, error)
	Complete(string, [32]byte, [32]byte, TLSEnrollmentProof) (IssuedTLSCertificate, error)
}

func NewTLSProvisioningHandler(p tlsProvisioner, current TLSBootstrapEligibility) (http.Handler, error) {
	if p == nil || current == nil {
		return nil, ErrTLSProvisioning
	}
	var mu sync.Mutex
	var window time.Time
	count := 0
	slots := make(chan struct{}, 2)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 ||
			r.Method != http.MethodPost || r.URL.RawQuery != "" ||
			r.Header.Get("Content-Type") != "application/octet-stream" ||
			len(r.Header.Values("Origin")) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var size int
		switch r.URL.Path {
		case "/v1/tls/challenge":
			size = 41
		case "/v1/tls/complete":
			size = 233
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		mu.Lock()
		now := time.Now()
		if window.IsZero() || now.Sub(window) >= time.Minute {
			window, count = now, 0
		}
		allowed := count < 24
		if allowed {
			count++
		}
		mu.Unlock()
		if !allowed {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.ContentLength != int64(size) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(size)))
		if err != nil || len(body) != size {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		id := string(body[:9])
		var reg [32]byte
		copy(reg[:], body[9:41])
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if !current(ctx, id, reg) || ctx.Err() != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var out []byte
		if size == 41 {
			nonce, err := p.Challenge(id, reg)
			if err != nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			out = nonce[:]
		} else {
			var nonce [32]byte
			var proof TLSEnrollmentProof
			proof.RegistrationPublic = reg
			copy(nonce[:], body[41:73])
			copy(proof.TLSPublic[:], body[73:105])
			copy(proof.RegistrationSignature[:], body[105:169])
			copy(proof.TLSSignature[:], body[169:233])
			leaf, err := p.Complete(id, reg, nonce, proof)
			if err != nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			out = leaf.DER
		}
		if ctx.Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(out)
	}), nil
}
