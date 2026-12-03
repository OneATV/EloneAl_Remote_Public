package publicapi

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPilotRestrictions(t *testing.T) {
	calls := 0
	h, err := NewPilotHandler("test.example", "0.1.0-alpha.6", "192.168.56.145",
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusOK)
		}))
	if err != nil {
		t.Fatal(err)
	}
	call := func(scheme, path, peer string) int {
		r := httptest.NewRequest(http.MethodPost, scheme+"://test.example"+path, nil)
		if r.TLS != nil {
			r.TLS.Version = tls.VersionTLS13
		}
		r.RemoteAddr = peer + ":12345"
		r.Header.Set("X-Forwarded-For", "192.168.56.145")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	const path = "/v1/devices/challenge"
	if call("https", path, "192.168.56.146") != 403 || call("http", path, "192.168.56.145") != 403 {
		t.Fatal("unapproved peer or cleartext accepted")
	}
	if call("https", "/readyz", "192.168.56.145") != 404 {
		t.Fatal("internal API leaked")
	}
	for i := 0; i < 12; i++ {
		if got := call("https", path, "192.168.56.145"); got != 200 {
			t.Fatalf("approved request %d: %d", i, got)
		}
	}
	if call("https", path, "192.168.56.145") != 429 || calls != 12 {
		t.Fatal("rate limit failed")
	}
}

func TestPresenceNeverOnPublicListener(t *testing.T) {
	pilot, err := NewPilotHandlerWithLink("test.example", "0.1.0-alpha.8", "192.168.56.145",
		http.NotFoundHandler(), http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []http.Handler{NewHandler("test.example", "0.1.0-alpha.8"), pilot} {
		r := httptest.NewRequest(http.MethodGet, "https://test.example/v1/diagnostics/devices", nil)
		r.RemoteAddr = "192.168.56.145:12345"
		r.TLS.Version = tls.VersionTLS13
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNotFound {
			t.Fatalf("presence route exposed: %d", w.Code)
		}
	}
}

func TestPilotSecondPrivateSource(t *testing.T) {
	calls := 0
	h, err := NewPilotHandlerWithLinkPeers("test.example", "0.1.0-alpha.9",
		[]string{"192.168.56.145", "10.100.0.19"},
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusNoContent)
		}),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusNoContent)
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	check := func(method, path, peer string, version uint16, want int, registration bool) {
		t.Helper()
		r := httptest.NewRequest(method, "https://test.example"+path, nil)
		r.TLS.Version = version
		r.RemoteAddr = peer + ":12345"
		r.Header.Set("X-Forwarded-For", "192.168.56.145")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s from %s (TLS %x): got %d, want %d", method, path, peer, version, w.Code, want)
		}
		if path == "/v1/hello" {
			var hello Hello
			if err := json.Unmarshal(w.Body.Bytes(), &hello); err != nil {
				t.Fatal(err)
			}
			if hello.RegistrationEnabled != registration || hello.RemoteAccessEnabled {
				t.Fatalf("unexpected hello for %s: %+v", peer, hello)
			}
		}
	}
	for _, peer := range []string{"192.168.56.145", "10.100.0.19"} {
		check(http.MethodGet, "/v1/hello", peer, tls.VersionTLS13, 200, true)
		check(http.MethodPost, "/v1/devices/challenge", peer, tls.VersionTLS13, 204, false)
		check(http.MethodGet, "/v1/devices/connect", peer, tls.VersionTLS13, 204, false)
	}
	check(http.MethodGet, "/v1/hello", "10.100.0.20", tls.VersionTLS13, 200, false)
	check(http.MethodPost, "/v1/devices/register", "10.100.0.20", tls.VersionTLS13, 403, false)
	check(http.MethodGet, "/v1/devices/connect", "10.100.0.20", tls.VersionTLS13, 403, false)
	check(http.MethodGet, "/v1/hello", "10.100.0.19", tls.VersionTLS12, 200, false)
	check(http.MethodPost, "/v1/devices/challenge", "10.100.0.19", tls.VersionTLS12, 403, false)
	check(http.MethodGet, "/readyz", "10.100.0.19", tls.VersionTLS13, 404, false)
	if calls != 4 {
		t.Fatalf("expected four authorized handler invocations, got %d", calls)
	}
}

func TestPilotSourceConfigurationFailClosed(t *testing.T) {
	cases := map[string][]string{
		"missing":     {},
		"too many":    {"192.168.56.145", "10.100.0.19", "10.100.0.20"},
		"duplicate":   {"192.168.56.145", "192.168.56.145"},
		"public":      {"192.168.56.145", "8.8.8.8"},
		"loopback":    {"192.168.56.145", "127.0.0.1"},
		"link local":  {"192.168.56.145", "169.254.1.1"},
		"ipv6":        {"192.168.56.145", "fd00::19"},
		"mapped ipv6": {"192.168.56.145", "::ffff:10.100.0.19"},
		"subnet":      {"192.168.56.145", "10.100.0.0/24"},
		"wildcard":    {"192.168.56.145", "0.0.0.0"},
		"empty":       {"192.168.56.145", ""},
		"space":       {"192.168.56.145", " 10.100.0.19"},
	}
	for name, peers := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := NewPilotHandlerWithLinkPeers("test.example", "alpha.9", peers, http.NotFoundHandler(), nil); err == nil {
				t.Fatalf("invalid pilot peers %q accepted", peers)
			}
		})
	}
	if _, err := NewPilotHandlerWithLinkPeers("test.example", "alpha.9", []string{"192.168.56.145"}, nil, nil); err == nil {
		t.Fatal("nil enrollment handler accepted")
	}
}

func TestTrustedPrivateSourceEnrollmentIsIsolated(t *testing.T) {
	legacyCalls := 0
	selfCalls := 0
	h, err := NewPilotHandlerWithLinkPeersTrustedSource(
		"test.example", "0.1.0-alpha.9",
		[]string{"192.168.56.145", "10.100.0.19"},
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			legacyCalls++
			w.WriteHeader(http.StatusNoContent)
		}),
		http.NotFoundHandler(),
		"10.100.0.19",
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			selfCalls++
			w.WriteHeader(http.StatusAccepted)
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	call := func(source string, tlsVersion uint16, want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "https://test.example/v1/devices/challenge", nil)
		r.TLS.Version = tlsVersion
		r.RemoteAddr = source + ":12345"
		r.Header.Set("X-Forwarded-For", "10.100.0.19")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("source %q TLS %x got %d want %d", source, tlsVersion, w.Code, want)
		}
	}
	call("192.168.56.145", tls.VersionTLS13, 204)
	call("10.100.0.19", tls.VersionTLS13, 202)
	call("10.100.0.20", tls.VersionTLS13, 403)
	call("192.168.56.145", tls.VersionTLS12, 403)
	if legacyCalls != 1 || selfCalls != 1 {
		t.Fatalf("enrollment routing leaked: legacy=%d self=%d", legacyCalls, selfCalls)
	}
	legacy := http.NotFoundHandler()
	for _, tc := range []struct {
		name string
		source string
		self http.Handler
	}{
		{"missing peer", "", legacy},
		{"missing handler", "10.100.0.19", nil},
		{"unlisted peer", "10.100.0.20", legacy},
		{"public peer", "8.8.8.8", legacy},
		{"range", "10.100.0.0/24", legacy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewPilotHandlerWithLinkPeersTrustedSource(
				"test.example", "alpha.9",
				[]string{"192.168.56.145", "10.100.0.19"}, legacy, nil, tc.source, tc.self)
			if err == nil {
				t.Fatal("invalid private source configuration accepted")
			}
		})
	}
}
