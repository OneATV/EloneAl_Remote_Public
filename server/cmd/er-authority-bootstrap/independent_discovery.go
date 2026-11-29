package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const discoveryPort = "43872"
const discoveryPath = "/v1/deployment"

type independentDiscovery struct {
	host string
	cert tls.Certificate
	body []byte
}

// The discovery hostname is derived from the selected relay DNS name, never
// from a relay response. Its TLS key must be inaccessible to the relay.
func discoveryHost(relay string) (string, error) {
	u, err := httpsOrigin(relay)
	if err != nil {
		return "", err
	}
	return "authority." + strings.ToLower(u.Hostname()), nil
}

// Absence of both files preserves diagnostic mode. A partial or invalid
// installation is fatal instead of silently selecting a different certificate.
func loadIndependentDiscovery(dir string, cfg trustConfig, body []byte) (*independentDiscovery, error) {
	certPath := filepath.Join(dir, "discovery-cert.pem")
	keyPath := filepath.Join(dir, "discovery-key.pem")
	_, ce := os.Lstat(certPath)
	_, ke := os.Lstat(keyPath)
	if os.IsNotExist(ce) && os.IsNotExist(ke) {
		return nil, nil
	}
	if ce != nil || ke != nil {
		return nil, errors.New("incomplete independent discovery credentials")
	}
	host, err := discoveryHost(cfg.RelayOrigin)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(cfg.AuthorityOrigin)
	if err != nil || u.Port() != discoveryPort {
		return nil, errors.New("independent discovery requires authority port 43872")
	}
	certPEM, err := readProtected(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := readProtected(keyPath)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	// Require a distinct, explicit, non-wildcard SAN. Do not accept the
	// ordinary relay hostname or a shared wildcard as the discovery identity.
	if leaf.IsCA || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != host || len(leaf.IPAddresses) != 0 || leaf.VerifyHostname(host) != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, errors.New("invalid independent discovery certificate identity or validity")
	}
	cert.Leaf = leaf
	return &independentDiscovery{host: host, cert: cert, body: append([]byte(nil), body...)}, nil
}

// A separate SNI selects a separate server certificate. This route never
// falls through to the private enrollment or pins API.
func (d *independentDiscovery) wrap(next http.Handler) http.Handler {
	if d == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.ServerName != d.host {
			if r.URL.Path == discoveryPath {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if r.TLS.Version != tls.VersionTLS13 || r.TLS.DidResume || r.Host != d.host+":"+discoveryPort || r.Method != http.MethodGet || r.URL.Path != discoveryPath || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(d.body)
	})
}

func (d *independentDiscovery) configure(base *tls.Config) {
	if d == nil {
		return
	}
	// Snapshot the existing TLS configuration for discovery and disable client
	// certificate requests: this route returns public metadata only.
	separate := base.Clone()
	separate.Certificates = []tls.Certificate{d.cert}
	separate.ClientAuth = tls.NoClientCert
	separate.ClientCAs = nil
	separate.GetConfigForClient = nil
	separate.GetCertificate = nil
	separate.SessionTicketsDisabled = true
	base.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if hello.ServerName == d.host {
			return separate, nil
		}
		return nil, nil
	}
}
