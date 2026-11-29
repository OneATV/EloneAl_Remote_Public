package publicapi

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// NewPilotHandler enables only two enrollment routes for one explicitly
// approved TCP peer. The enrollment service must independently restrict keys.
// Never trust forwarded headers; this listener terminates TLS directly.
func NewPilotHandler(serverID, version, peer string, enrollment http.Handler) (http.Handler, error) {
	return NewPilotHandlerWithLink(serverID, version, peer, enrollment, nil)
}

// NewPilotHandlerWithLink preserves the original single-source pilot behavior.
func NewPilotHandlerWithLink(serverID, version, peer string, enrollment, link http.Handler) (http.Handler, error) {
	return NewPilotHandlerWithLinkPeers(serverID, version, []string{peer}, enrollment, link)
}

// NewPilotHandlerWithLinkPeers accepts at most two exact private IPv4 sources.
// No ranges, wildcards, forwarded headers or public addresses are permitted.
func NewPilotHandlerWithLinkPeers(serverID, version string, peers []string, enrollment, link http.Handler) (http.Handler, error) {
	return NewPilotHandlerWithLinkPeersTrustedSource(serverID, version, peers, enrollment, link, "", nil)
}

// NewPilotHandlerWithLinkPeersTrustedSource permits a *separate*, explicitly
// configured private source to use enrollment without a pinned fingerprint.
// The older pinned enrollment handler still handles every other approved peer.
// No source address from HTTP headers can influence this decision.
func NewPilotHandlerWithLinkPeersTrustedSource(serverID, version string, peers []string, enrollment, link http.Handler, trustedPeer string, trustedEnrollment http.Handler) (http.Handler, error) {
	if (trustedPeer == "") != (trustedEnrollment == nil) {
		return nil, errors.New("trusted enrollment requires both exact source and handler")
	}
	if enrollment == nil || len(peers) < 1 || len(peers) > 2 {
		return nil, errors.New("pilot requires enrollment handler and one or two private IPv4 sources")
	}
	approved := make(map[netip.Addr]struct{}, len(peers))
	for _, peer := range peers {
		ip, err := netip.ParseAddr(peer)
		if err != nil || !ip.Is4() || !ip.IsPrivate() {
			return nil, errors.New("pilot source must be an exact private IPv4 address")
		}
		if _, duplicate := approved[ip]; duplicate {
			return nil, errors.New("duplicate pilot source address")
		}
		approved[ip] = struct{}{}
	}
	var trusted netip.Addr
	if trustedPeer != "" {
		var err error
		trusted, err = netip.ParseAddr(trustedPeer)
		if err != nil || !trusted.Is4() || !trusted.IsPrivate() {
			return nil, errors.New("trusted enrollment requires an exact private IPv4 source")
		}
		if _, present := approved[trusted]; !present {
			return nil, errors.New("trusted source is not in the approved peer set")
		}
	}
	source := func(r *http.Request) (netip.Addr, bool) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || r.TLS == nil || r.TLS.Version < tls.VersionTLS13 {
			return netip.Addr{}, false
		}
		actual, err := netip.ParseAddr(host)
		if err != nil {
			return netip.Addr{}, false
		}
		actual = actual.Unmap()
		_, ok := approved[actual]
		return actual, ok
	}
	allowed := func(r *http.Request) bool {
		_, ok := source(r)
		return ok
	}
	trustedSource := func(r *http.Request) bool {
		actual, ok := source(r)
		return ok && trusted.IsValid() && actual == trusted
	}

	return newPilotRoutes(serverID, version, enrollment, link, allowed, trustedSource, trustedEnrollment), nil
}

// NewPerimeterPilotHandler moves source-IP admission exclusively to the
// deployment's router/firewall. This opt-in is NOT safe on an internet-facing
// listener: TLS + signed enrollment authenticate identity, not membership in
// the local network. The concrete listener still binds one explicit IP.
// No source address, Forwarded or X-Forwarded-* header participates in policy.
func NewPerimeterPilotHandler(serverID, version string, enrollment, link http.Handler) (http.Handler, error) {
	if enrollment == nil || link == nil {
		return nil, errors.New("perimeter pilot requires enrollment and authenticated link handlers")
	}
	allowed := func(r *http.Request) bool {
		return r.TLS != nil && r.TLS.Version >= tls.VersionTLS13
	}
	return newPilotRoutes(serverID, version, enrollment, link, allowed, nil, nil), nil
}

// Both legacy and perimeter mode share the same bounded, explicit public
// routes. The perimeter variant has no IP gate; both require TLS 1.3.
func newPilotRoutes(serverID, version string, enrollment, link http.Handler,
	allowed func(*http.Request) bool,
	trustedSource func(*http.Request) bool, trustedEnrollment http.Handler,
) http.Handler {
	var mu sync.Mutex
	var window time.Time
	used := 0
	take := func() bool {
		mu.Lock()
		defer mu.Unlock()
		now := time.Now()
		if window.IsZero() || now.Sub(window) >= time.Minute {
			window = now
			used = 0
		}
		if used >= 12 {
			return false
		}
		used++
		return true
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hello", func(w http.ResponseWriter, r *http.Request) {
		writeHello(w, serverID, version, allowed(r))
	})
	handle := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !allowed(r) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if !take() {
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if trustedSource != nil && trustedSource(r) {
			trustedEnrollment.ServeHTTP(w, r)
			return
		}
		enrollment.ServeHTTP(w, r)
	}
	mux.HandleFunc("POST /v1/devices/challenge", handle)
	mux.HandleFunc("POST /v1/devices/register", handle)
	if link != nil {
		mux.HandleFunc("GET /v1/devices/connect", func(w http.ResponseWriter, r *http.Request) {
			if !allowed(r) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			link.ServeHTTP(w, r)
		})
	}
	return mux
}

func writeHello(w http.ResponseWriter, serverID, version string, registration bool) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(Hello{
		Name: "eloneal-remote", Version: version, ServerIdentity: serverID,
		RemoteAccessEnabled: false, RegistrationEnabled: registration,
	})
}
