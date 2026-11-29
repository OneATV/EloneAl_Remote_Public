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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"elonealremote/server/internal/presence"
)

func TestTwoApprovedLinks(t *testing.T) {
	testApprovedLinks(t, 2, 2)
}

func TestThreeApprovedLinks(t *testing.T) {
	testApprovedLinks(t, 3, 3)
}

func TestConfiguredSocketLimit(t *testing.T) {
	testApprovedLinks(t, 3, 2)
}

func testApprovedLinks(t *testing.T, approved, limit int) {
	t.Helper()
	pubs := make([]ed25519.PublicKey, approved)
	privs := make([]ed25519.PrivateKey, approved)
	fps := make([]string, approved)
	for i := range pubs {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		fp := sha256.Sum256(pub)
		pubs[i], privs[i], fps[i] = pub, priv, hex.EncodeToString(fp[:])
	}
	idFor := func(i int) string { return fmt.Sprintf("%09d", 241420740+i) }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	live := presence.New()
	handler, err := NewLinkHandlerWithLimit(ctx, "test.example", fps[0],
		func(_ context.Context, key []byte) (string, error) {
			for i, pub := range pubs {
				if bytes.Equal(key, pub) {
					return idFor(i), nil
				}
			}
			return "", errors.New("unknown identity")
		}, live, limit, fps[1:]...)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()
	dial := websocket.Dialer{Subprotocols: []string{linkProtocol}, HandshakeTimeout: time.Second}
	address := "ws" + strings.TrimPrefix(srv.URL, "http")
	connect := func(pub ed25519.PublicKey, priv ed25519.PrivateKey, id string) *websocket.Conn {
		t.Helper()
		c, _, err := dial.Dial(address, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		var ch map[string]string
		if err := c.ReadJSON(&ch); err != nil || ch["type"] != "challenge" {
			t.Fatalf("challenge: %v %v", ch, err)
		}
		key := base64.RawURLEncoding.EncodeToString(pub)
		proof := linkProof{Type: "proof", PublicKey: key,
			Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, linkTranscript("test.example", ch["nonce"], key)))}
		if err := c.WriteJSON(proof); err != nil {
			t.Fatal(err)
		}
		var reply map[string]any
		if err := c.ReadJSON(&reply); err != nil || reply["type"] != "authenticated" || reply["device_id"] != id {
			t.Fatalf("authentication: %v %v", reply, err)
		}
		if err := c.WriteJSON(linkHeartbeat{Type: "heartbeat", Seq: 1}); err != nil {
			t.Fatal(err)
		}
		var ack linkHeartbeat
		if err := c.ReadJSON(&ack); err != nil || ack.Type != "ack" || ack.Seq != 1 {
			t.Fatalf("heartbeat: %v %v", ack, err)
		}
		return c
	}
	for i := 0; i < limit; i++ {
		connect(pubs[i], privs[i], idFor(i))
	}
	_, states := live.Snapshot()
	for i := 0; i < limit; i++ {
		if !states[idFor(i)].Online {
			t.Fatalf("approved device %d is not online", i)
		}
	}
	excess, response, err := dial.Dial(address, nil)
	if excess != nil {
		excess.Close()
	}
	if response != nil && response.Body != nil {
		defer response.Body.Close()
	}
	if err == nil || response == nil || response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("excess connection not refused: %v", err)
	}
}
