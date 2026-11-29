package publicapi

import (
	"bytes"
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

	"elonealremote/server/internal/consent"
	"elonealremote/server/internal/presence"
)

type consentStand struct {
	address string
	keys    [2]ed25519.PrivateKey
	revoked [2]atomic.Bool
	live    *presence.Registry
}

var standIDs = [2]string{"241420740", "550591858"}

func newConsentStand(t *testing.T, enabled bool) *consentStand {
	t.Helper()
	s := &consentStand{live: presence.New()}
	var fps [2]string
	for i := range s.keys {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s.keys[i] = key
		fp := sha256.Sum256(pub)
		fps[i] = hex.EncodeToString(fp[:])
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	handler, err := NewLinkHandlerWithConsent(ctx, "test.example", fps[0], func(ctx context.Context, key []byte) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		for i, priv := range s.keys {
			if bytes.Equal(key, priv.Public().(ed25519.PublicKey)) && !s.revoked[i].Load() {
				return standIDs[i], nil
			}
		}
		return "", errors.New("inactive identity")
	}, s.live, 2, enabled, fps[1])
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	s.address = "ws" + strings.TrimPrefix(server.URL, "http")
	return s
}

func (s *consentStand) proof(t *testing.T, i int, protocol, signedProtocol string) *websocket.Conn {
	t.Helper()
	dial := websocket.Dialer{Subprotocols: []string{protocol}, HandshakeTimeout: time.Second}
	c, _, err := dial.Dial(s.address, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if c.Subprotocol() != protocol {
		t.Fatal("unexpected negotiated protocol")
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var challenge map[string]string
	if err := c.ReadJSON(&challenge); err != nil || challenge["type"] != "challenge" || challenge["server_identity"] != "test.example" {
		t.Fatalf("challenge: %v %v", challenge, err)
	}
	key := base64.RawURLEncoding.EncodeToString(s.keys[i].Public().(ed25519.PublicKey))
	proof := linkProof{Type: "proof", PublicKey: key,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.keys[i], proofTranscript(signedProtocol, "test.example", challenge["nonce"], key)))}
	if err := c.WriteJSON(proof); err != nil {
		t.Fatal(err)
	}
	return c
}

func (s *consentStand) connect(t *testing.T, i int, protocol string) *websocket.Conn {
	t.Helper()
	c := s.proof(t, i, protocol, protocol)
	var welcome map[string]any
	if err := c.ReadJSON(&welcome); err != nil || welcome["type"] != "authenticated" || welcome["device_id"] != standIDs[i] {
		t.Fatalf("welcome: %v %v", welcome, err)
	}
	return c
}

type consentReply struct {
	Type      string          `json:"type"`
	Seq       uint64          `json:"seq"`
	Result    consent.Result  `json:"result"`
	RequestID string          `json:"request_id"`
	Pending   *consent.Event  `json:"pending"`
	Terminal  []consent.Event `json:"terminal"`
}

func tick(t *testing.T, c *websocket.Conn, seq uint64, kind string, fields map[string]string) consentReply {
	t.Helper()
	message := map[string]any{"type": kind, "seq": seq}
	for k, v := range fields {
		message[k] = v
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := c.WriteJSON(message); err != nil {
		t.Fatal(err)
	}
	var a consentReply
	if err := c.ReadJSON(&a); err != nil || a.Type != "ack" || a.Seq != seq {
		t.Fatalf("ack: %+v %v", a, err)
	}
	return a
}

func pollConsent(t *testing.T, c *websocket.Conn, seq uint64) consentReply {
	t.Helper()
	return tick(t, c, seq, "poll", map[string]string{"after": ""})
}

func requirePolicyClose(t *testing.T, c *websocket.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := c.ReadMessage(); !websocket.IsCloseError(err, websocket.ClosePolicyViolation) {
		t.Fatalf("expected policy close, got %v", err)
	}
}

func TestConsentOptInAndProofDomain(t *testing.T) {
	disabled := newConsentStand(t, false)
	dial := websocket.Dialer{Subprotocols: []string{consent.Protocol}, HandshakeTimeout: time.Second}
	c, resp, err := dial.Dial(disabled.address, nil)
	if c != nil {
		_ = c.Close()
	}
	if resp != nil && resp.Body != nil {
		defer resp.Body.Close()
	}
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disabled consent allowed: %v", err)
	}
	enabled := newConsentStand(t, true)
	wrong := enabled.proof(t, 0, consent.Protocol, linkProtocol)
	requirePolicyClose(t, wrong)
}

func TestConsentMixedProtocol(t *testing.T) {
	s := newConsentStand(t, true)
	a := s.connect(t, 0, consent.Protocol)
	b := s.connect(t, 1, linkProtocol)
	if err := b.WriteJSON(linkHeartbeat{Type: "heartbeat", Seq: 1}); err != nil {
		t.Fatal(err)
	}
	var ack linkHeartbeat
	if err := b.ReadJSON(&ack); err != nil || ack.Type != "ack" || ack.Seq != 1 {
		t.Fatalf("legacy heartbeat: %+v %v", ack, err)
	}
	if got := tick(t, a, 1, "create", map[string]string{"target_id": standIDs[1]}); got.Result != consent.Unavailable || got.Pending != nil {
		t.Fatalf("legacy peer got consent: %+v", got)
	}
}

func TestConsentExchangeAndSequenceReplay(t *testing.T) {
	s := newConsentStand(t, true)
	a := s.connect(t, 0, consent.Protocol)
	b := s.connect(t, 1, consent.Protocol)
	if got := pollConsent(t, b, 1); got.Result != consent.OK || got.Pending != nil {
		t.Fatalf("initial poll: %+v", got)
	}
	r := tick(t, a, 1, "create", map[string]string{"target_id": standIDs[1]})
	if r.Result != consent.OK || len(r.RequestID) != 64 {
		t.Fatalf("create: %+v", r)
	}
	for seq := uint64(2); seq <= 3; seq++ {
		got := pollConsent(t, b, seq)
		if got.Pending == nil || got.Pending.RequestID != r.RequestID || got.Pending.RequesterID != standIDs[0] || got.Pending.TargetID != standIDs[1] || got.Pending.State != consent.Pending {
			t.Fatalf("pending poll: %+v", got)
		}
	}
	fields := map[string]string{"request_id": r.RequestID, "decision": "accepted"}
	if got := tick(t, a, 2, "decide", fields); got.Result != consent.Rejected {
		t.Fatalf("requester decided: %+v", got)
	}
	if got := tick(t, b, 4, "decide", fields); got.Result != consent.OK || got.RequestID != r.RequestID {
		t.Fatalf("target decision: %+v", got)
	}
	got := pollConsent(t, a, 3)
	if got.Pending != nil || len(got.Terminal) != 1 || got.Terminal[0].State != consent.Accepted {
		t.Fatalf("terminal: %+v", got)
	}
	if got := tick(t, b, 5, "decide", fields); got.Result != consent.Rejected {
		t.Fatalf("terminal decision replay succeeded: %+v", got)
	}
	if err := b.WriteJSON(map[string]any{"type": "poll", "seq": 5, "after": ""}); err != nil {
		t.Fatal(err)
	}
	requirePolicyClose(t, b)
}

func TestConsentDisconnectCancels(t *testing.T) {
	s := newConsentStand(t, true)
	a := s.connect(t, 0, consent.Protocol)
	b := s.connect(t, 1, consent.Protocol)
	r := tick(t, a, 1, "create", map[string]string{"target_id": standIDs[1]})
	if r.Result != consent.OK {
		t.Fatalf("create: %+v", r)
	}
	_ = b.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, states := s.live.Snapshot()
		if !states[standIDs[1]].Online {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("peer did not disconnect")
		}
		time.Sleep(time.Millisecond)
	}
	got := pollConsent(t, a, 2)
	if got.Pending != nil || len(got.Terminal) != 1 || got.Terminal[0].RequestID != r.RequestID || got.Terminal[0].State != consent.Cancelled {
		t.Fatalf("disconnect outcome: %+v", got)
	}
}

func TestConsentPeerRevocationFailsClosed(t *testing.T) {
	s := newConsentStand(t, true)
	a := s.connect(t, 0, consent.Protocol)
	b := s.connect(t, 1, consent.Protocol)
	r := tick(t, a, 1, "create", map[string]string{"target_id": standIDs[1]})
	if r.Result != consent.OK {
		t.Fatalf("create: %+v", r)
	}
	if got := pollConsent(t, b, 1); got.Pending == nil {
		t.Fatalf("missing invitation: %+v", got)
	}
	s.revoked[0].Store(true)
	if err := b.WriteJSON(map[string]any{"type": "decide", "seq": 2, "request_id": r.RequestID, "decision": "accepted"}); err != nil {
		t.Fatal(err)
	}
	requirePolicyClose(t, b)
}
