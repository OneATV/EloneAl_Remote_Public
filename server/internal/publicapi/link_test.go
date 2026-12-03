package publicapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"elonealremote/server/internal/presence"
)

func TestLinkProofBindsNonceAndServer(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fp := sha256.Sum256(pub)
	key := base64.RawURLEncoding.EncodeToString(pub)
	proof := linkProof{Type: "proof", PublicKey: key,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, linkTranscript("test.example", "nonce-a", key)))}
	if _, ok := verifyLinkProof(proof, "test.example", "nonce-a", fp[:]); !ok {
		t.Fatal("valid proof rejected")
	}
	if _, ok := verifyLinkProof(proof, "test.example", "nonce-b", fp[:]); ok {
		t.Fatal("replayed proof accepted")
	}
	if _, ok := verifyLinkProof(proof, "other.example", "nonce-a", fp[:]); ok {
		t.Fatal("different server accepted")
	}
	fp[0] ^= 1
	if _, ok := verifyLinkProof(proof, "test.example", "nonce-a", fp[:]); ok {
		t.Fatal("unapproved key accepted")
	}
}

func TestAuthenticatedLinkAndRevocation(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fp := sha256.Sum256(pub)
	var revoked atomic.Bool
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	live := presence.New()
	handler, err := NewLinkHandler(ctx, "test.example", hex.EncodeToString(fp[:]), func(context.Context, []byte) (string, error) {
		if revoked.Load() {
			return "", errors.New("revoked")
		}
		return "847291563", nil
	}, live)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()
	dialer := websocket.Dialer{Subprotocols: []string{linkProtocol}, HandshakeTimeout: time.Second}
	c, _, err := dialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var ch map[string]string
	if err := c.ReadJSON(&ch); err != nil || ch["type"] != "challenge" || ch["server_identity"] != "test.example" {
		t.Fatalf("challenge: %v %v", ch, err)
	}
	key := base64.RawURLEncoding.EncodeToString(pub)
	proof := linkProof{Type: "proof", PublicKey: key,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, linkTranscript(ch["server_identity"], ch["nonce"], key)))}
	if err := c.WriteJSON(proof); err != nil {
		t.Fatal(err)
	}
	var welcome struct {
		Type     string `json:"type"`
		ID       string `json:"device_id"`
		Interval int    `json:"heartbeat_seconds"`
	}
	if err := c.ReadJSON(&welcome); err != nil || welcome.Type != "authenticated" || welcome.ID != "847291563" || welcome.Interval != 5 {
		t.Fatalf("authentication: %+v %v", welcome, err)
	}
	if err := c.WriteJSON(linkHeartbeat{Type: "heartbeat", Seq: 1}); err != nil {
		t.Fatal(err)
	}
	var ack linkHeartbeat
	if err := c.ReadJSON(&ack); err != nil || ack.Type != "ack" || ack.Seq != 1 {
		t.Fatalf("heartbeat: %+v %v", ack, err)
	}
	awaitState := func(predicate func(presence.State) bool) {
		t.Helper()
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			_, states := live.Snapshot()
			if predicate(states["847291563"]) {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("presence state not reached")
	}
	awaitState(func(s presence.State) bool { return s.Online && s.LastHeartbeatAt != nil })
	revoked.Store(true)
	if err := c.WriteJSON(linkHeartbeat{Type: "heartbeat", Seq: 2}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.ReadMessage(); !websocket.IsCloseError(err, websocket.ClosePolicyViolation) {
		t.Fatalf("revoked device not rejected: %v", err)
	}
	awaitState(func(s presence.State) bool { return !s.Online && s.DisconnectedAt != nil })
}

func TestPrivateTrustedPeerLinkRequiresVerifiedRegistration(t *testing.T) {
	pinA, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pinB, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	unknown, unknownSecret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	first := sha256.Sum256(pinA)
	second := sha256.Sum256(pinB)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	handler, err := NewLinkHandlerWithConsentTrustedPeer(
		ctx, "test.example", hex.EncodeToString(first[:]),
		func(_ context.Context, key []byte) (string, error) {
			if string(key) != string(device) {
				return "", errors.New("identity not registered")
			}
			return "123456789", nil
		}, presence.New(), 2, true, "10.100.0.19", hex.EncodeToString(second[:]),
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		source  string
		key     ed25519.PublicKey
		secret  ed25519.PrivateKey
		allowed bool
	}{
		{"trusted registered device", "10.100.0.19", device, secret, true},
		{"untrusted source with forwarded spoof", "192.168.56.145", device, secret, false},
		{"trusted unregistered device", "10.100.0.19", unknown, unknownSecret, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Simulate a router-observed source address without giving any
			// spoofable client header authority over the WSS admission.
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.RemoteAddr = tc.source + ":13579"
				handler.ServeHTTP(w, r)
			}))
			defer srv.Close()
			dialer := websocket.Dialer{
				Subprotocols: []string{linkProtocol},
				HandshakeTimeout: 2 * time.Second,
			}
			headers := make(http.Header)
			headers.Set("X-Forwarded-For", "10.100.0.19")
			c, _, dialErr := dialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), headers)
			if dialErr != nil {
				t.Fatal(dialErr)
			}
			defer c.Close()
			if err := c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			var ch map[string]string
			if err := c.ReadJSON(&ch); err != nil {
				t.Fatal(err)
			}
			pub := base64.RawURLEncoding.EncodeToString(tc.key)
			proof := linkProof{
				Type: "proof",
				PublicKey: pub,
				Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(
					tc.secret, linkTranscript("test.example", ch["nonce"], pub))),
			}
			if err := c.WriteJSON(proof); err != nil {
				t.Fatal(err)
			}
			var welcome struct {
				Type string `json:"type"`
				ID string `json:"device_id"`
			}
			err := c.ReadJSON(&welcome)
			if tc.allowed {
				if err != nil || welcome.Type != "authenticated" || welcome.ID != "123456789" {
					t.Fatalf("trusted existing registration rejected: %+v %v", welcome, err)
				}
			} else if err == nil && welcome.Type == "authenticated" {
				t.Fatal("unauthorized identity accepted")
			}
		})
	}
	for _, invalid := range []string{"8.8.8.8", "10.100.0.0/24", "::ffff:10.100.0.19"} {
		if _, err := NewLinkHandlerWithConsentTrustedPeer(ctx, "test.example",
			hex.EncodeToString(first[:]), func(context.Context, []byte) (string,error) {
				return "123456789", nil
			}, presence.New(), 2, true, invalid, hex.EncodeToString(second[:])); err == nil {
			t.Fatalf("invalid trusted link source %q accepted", invalid)
		}
	}
}
