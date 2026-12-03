package publicapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"elonealremote/server/internal/httpapi"
	"elonealremote/server/internal/identity"
	"elonealremote/server/internal/presence"
)

func TestPerimeterPilotRoutesNoSourceIPAllowlist(t *testing.T) {
	enrolled := 0
	links := 0
	handler, err := NewPerimeterPilotHandler("test.example", "alpha.9",
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			enrolled++
			w.WriteHeader(http.StatusNoContent)
		}),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			links++
			w.WriteHeader(http.StatusNoContent)
		}))
	if err != nil {
		t.Fatal(err)
	}
	check := func(method, path, peer string, tlsVersion uint16, want int) {
		t.Helper()
		req := httptest.NewRequest(method, "https://test.example"+path, nil)
		req.RemoteAddr = net.JoinHostPort(peer, "1337")
		req.TLS.Version = tlsVersion
		req.Header.Set("X-Forwarded-For", "10.100.0.19")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s, source %s TLS %x: got %d, want %d", method, path, peer, tlsVersion, rec.Code, want)
		}
		if path == "/v1/hello" {
			var hello Hello
			if err := json.Unmarshal(rec.Body.Bytes(), &hello); err != nil {
				t.Fatal(err)
			}
			if hello.RegistrationEnabled != (tlsVersion >= tls.VersionTLS13) || hello.RemoteAccessEnabled {
				t.Fatalf("incorrect hello flags: %+v", hello)
			}
		}
	}
	for _, peer := range []string{"192.168.56.145", "10.100.0.19", "10.100.0.70", "198.51.100.3", "2001:db8::1"} {
		check("GET", "/v1/hello", peer, tls.VersionTLS13, http.StatusOK)
		check("POST", "/v1/devices/challenge", peer, tls.VersionTLS13, http.StatusNoContent)
		check("GET", "/v1/devices/connect", peer, tls.VersionTLS13, http.StatusNoContent)
	}
	check("POST", "/v1/devices/register", "198.51.100.3", tls.VersionTLS12, http.StatusForbidden)
	check("GET", "/v1/hello", "198.51.100.3", tls.VersionTLS12, http.StatusOK)
	check("GET", "/readyz", "192.168.56.145", tls.VersionTLS13, http.StatusNotFound)
	if enrolled != 5 || links != 5 {
		t.Fatalf("incorrect routing: enrollment %d link %d", enrolled, links)
	}
	plain := httptest.NewRequest(http.MethodPost, "http://test.example/v1/devices/register", nil)
	plain.TLS = nil
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, plain)
	if w.Code != http.StatusForbidden {
		t.Fatalf("plain HTTP permitted: %d", w.Code)
	}
}

func TestPerimeterPilotStillRateLimitsAndValidatesHandlers(t *testing.T) {
	if _, err := NewPerimeterPilotHandler("test.example", "v1", nil, http.NotFoundHandler()); err == nil {
		t.Fatal("nil enrollment accepted")
	}
	if _, err := NewPerimeterPilotHandler("test.example", "v1", http.NotFoundHandler(), nil); err == nil {
		t.Fatal("nil link accepted")
	}
	handler, err := NewPerimeterPilotHandler("test.example", "v1", http.NotFoundHandler(), http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 13; i++ {
		req := httptest.NewRequest(http.MethodPost, "https://test.example/v1/devices/challenge", nil)
		req.TLS.Version = tls.VersionTLS13
		req.RemoteAddr = net.JoinHostPort("10.100.0.19", "1337")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if i < 12 && rec.Code != http.StatusNotFound {
			t.Fatalf("request %d unexpectedly rejected: %d", i, rec.Code)
		}
		if i == 12 && (rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "60") {
			t.Fatalf("rate limit missing on request %d: %d", i, rec.Code)
		}
	}
}

func TestPerimeterLinksRequireRegisteredDeviceAndProof(t *testing.T) {
	goodPub, goodPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	badPub, badPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		source string
		registered bool
		correctSignature bool
	}{
		{"registered LAN device", "192.168.56.146", true, true},
		{"registered VPN device", "10.100.0.70", true, true},
		{"registered public source (router MUST block)", "198.51.100.2", true, true},
		{"unregistered VPN key", "10.100.0.19", false, true},
		{"forged signature on registered key", "192.168.56.145", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			link, err := NewLinkHandlerWithConsentPerimeter(ctx, "test.example",
				func(_ context.Context, key []byte) (string, error) {
					if string(key) == string(goodPub) {
						return "241420740", nil
					}
					return "", errors.New("not registered")
				}, presence.New(), 32)
			if err != nil {
				t.Fatal(err)
			}
			perimeter, err := NewPerimeterPilotHandler("test.example", "alpha.9",
				http.NotFoundHandler(), link)
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.RemoteAddr = net.JoinHostPort(tc.source, "44551")
				perimeter.ServeHTTP(w, r)
			}))
			defer srv.Close()
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())
			dialer := websocket.Dialer{
				TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
				Subprotocols: []string{linkProtocol}, HandshakeTimeout: 3 * time.Second,
			}
			c, _, err := dialer.Dial("wss"+strings.TrimPrefix(srv.URL, "https")+"/v1/devices/connect", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
			var challenge map[string]string
			if err := c.ReadJSON(&challenge); err != nil || challenge["type"] != "challenge" {
				t.Fatalf("missing nonce: %+v %v", challenge, err)
			}
			pub, priv := goodPub, goodPriv
			if !tc.registered {
				pub, priv = badPub, badPriv
			}
			key := base64.RawURLEncoding.EncodeToString(pub)
			nonce := challenge["nonce"]
			if !tc.correctSignature {
				nonce = "wrong-nonce"
			}
			signature := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv,
				linkTranscript("test.example", nonce, key)))
			if err := c.WriteJSON(linkProof{Type: "proof", PublicKey: key, Signature: signature}); err != nil {
				t.Fatal(err)
			}
			var answer struct {
				Type string `json:"type"`
				ID string `json:"device_id"`
			}
			err = c.ReadJSON(&answer)
			if tc.registered && tc.correctSignature {
				if err != nil || answer.Type != "authenticated" || answer.ID != "241420740" {
					t.Fatalf("registered device refused: %+v %v", answer, err)
				}
			} else if err == nil && answer.Type == "authenticated" {
				t.Fatal("unregistered or wrong-signature device was authenticated")
			}
		})
	}
	for _, bad := range []int{-1, 0, 1, 65} {
		if _, err := NewLinkHandlerWithConsentPerimeter(context.Background(), "test.example",
			func(context.Context, []byte) (string, error) { return "241420740", nil },
			presence.New(), bad); err == nil {
			t.Fatalf("invalid history capacity %d accepted", bad)
		}
	}
}


type perimeterTestRegistry struct{ registered int }
func (r *perimeterTestRegistry) Register(_ context.Context, key []byte) (string, bool, error) {
	r.registered++
	return "123456789", true, nil
}

func TestPerimeterEnrollmentRequiresFreshSignedProof(t *testing.T) {
	store := &perimeterTestRegistry{}
	service, err := identity.NewService(store, "test.example")
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewPerimeterPilotHandler("test.example", "alpha.9",
		httpapi.NewHandlerWithRegistration(service, nil),
		http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	pub, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, wrongSecret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.RawURLEncoding.EncodeToString(pub)
	post := func(path, src string, data any, want int) map[string]any {
		t.Helper()
		body, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "https://test.example"+path, bytes.NewReader(body))
		req.TLS.Version = tls.VersionTLS13
		req.RemoteAddr = net.JoinHostPort(src, "12345")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("POST %s from %s: got %d want %d, %s", path, src, rec.Code, want, rec.Body.String())
		}
		var result map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	challenge := post("/v1/devices/challenge", "192.168.56.146",
		map[string]string{"public_key": key}, http.StatusOK)
	id, ok := challenge["challenge_id"].(string)
	if !ok {
		t.Fatal("missing challenge ID")
	}
	nonce, ok := challenge["nonce"].(string)
	if !ok {
		t.Fatal("missing nonce")
	}
	message := identity.Message("test.example", id, nonce, key)
	wrongSig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(wrongSecret, message))
	post("/v1/devices/register", "10.100.0.35",
		map[string]string{"challenge_id": id, "public_key": key, "signature": wrongSig},
		http.StatusUnauthorized)
	if store.registered != 0 {
		t.Fatal("wrong proof registered a device")
	}
	// The wrong signature consumed the challenge; replay cannot register.
	rightSig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(secret, message))
	post("/v1/devices/register", "10.100.0.19",
		map[string]string{"challenge_id": id, "public_key": key, "signature": rightSig},
		http.StatusUnauthorized)
	challenge = post("/v1/devices/challenge", "198.51.100.22",
		map[string]string{"public_key": key}, http.StatusOK)
	id = challenge["challenge_id"].(string)
	nonce = challenge["nonce"].(string)
	rightSig = base64.RawURLEncoding.EncodeToString(ed25519.Sign(secret,
		identity.Message("test.example", id, nonce, key)))
	okResult := post("/v1/devices/register", "10.100.0.70",
		map[string]string{"challenge_id": id, "public_key": key, "signature": rightSig},
		http.StatusCreated)
	if okResult["device_id"] != "123456789" || store.registered != 1 {
		t.Fatalf("signed enrollment did not succeed: %+v", okResult)
	}
}

func TestPerimeterWSSRetainsTwoSocketLimit(t *testing.T) {
	var pubs [3]ed25519.PublicKey
	var privs [3]ed25519.PrivateKey
	for i := range pubs {
		var err error
		pubs[i], privs[i], err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	link, err := NewLinkHandlerWithConsentPerimeter(ctx, "test.example",
		func(_ context.Context, key []byte) (string, error) {
			for i, candidate := range pubs {
				if string(candidate) == string(key) {
					return fmt.Sprintf("%09d", 241420740+i), nil
				}
			}
			return "", errors.New("not registered")
		}, presence.New(), 32)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewPerimeterPilotHandler("test.example", "alpha.9",
		http.NotFoundHandler(), link)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	dialer := websocket.Dialer{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
		Subprotocols: []string{linkProtocol}, HandshakeTimeout: 3 * time.Second,
	}
	address := "wss"+strings.TrimPrefix(srv.URL, "https")+"/v1/devices/connect"
	var active []*websocket.Conn
	defer func() { for _, c := range active { _ = c.Close() } }()
	for i := 0; i < 2; i++ {
		c, _, err := dialer.Dial(address, nil)
		if err != nil {
			t.Fatal(err)
		}
		active = append(active, c)
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		var ch map[string]string
		if err := c.ReadJSON(&ch); err != nil {
			t.Fatal(err)
		}
		key := base64.RawURLEncoding.EncodeToString(pubs[i])
		signature := base64.RawURLEncoding.EncodeToString(ed25519.Sign(privs[i],
			linkTranscript("test.example", ch["nonce"], key)))
		if err := c.WriteJSON(linkProof{Type: "proof", PublicKey: key, Signature: signature}); err != nil {
			t.Fatal(err)
		}
		var welcome map[string]any
		if err := c.ReadJSON(&welcome); err != nil || welcome["type"] != "authenticated" {
			t.Fatalf("legitimate connection %d rejected: %+v %v", i, welcome, err)
		}
	}
	third, response, err := dialer.Dial(address, nil)
	if third != nil {
		_ = third.Close()
	}
	if response != nil && response.Body != nil {
		defer response.Body.Close()
	}
	if err == nil || response == nil || response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("third connection admitted: %v %v", response, err)
	}
}
