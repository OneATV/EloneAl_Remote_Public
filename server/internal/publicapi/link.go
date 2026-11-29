package publicapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"elonealremote/server/internal/consent"
	"elonealremote/server/internal/identity"
	"elonealremote/server/internal/presence"
)

const linkProtocol = "eloneal-link-v1"

type ActiveLookup func(context.Context, []byte) (string, error)

func NewLinkHandler(ctx context.Context, serverID, fingerprint string, lookup ActiveLookup, registry *presence.Registry, additional ...string) (http.Handler, error) {
	return NewLinkHandlerWithLimit(ctx, serverID, fingerprint, lookup, registry, 1+len(additional), additional...)
}

// NewLinkHandlerWithLimit bounds concurrent sockets, including authentication.
// The budget is independent of the number of identities approved for enrollment.
func NewLinkHandlerWithLimit(ctx context.Context, serverID, fingerprint string, lookup ActiveLookup, registry *presence.Registry, limit int, additional ...string) (http.Handler, error) {
	return NewLinkHandlerWithConsent(ctx, serverID, fingerprint, lookup, registry, limit, false, additional...)
}

// NewLinkHandlerWithConsent shares admission, socket budget and presence with
// Device Link v1. This first network consent pilot is restricted to two keys.
func NewLinkHandlerWithConsent(ctx context.Context, serverID, fingerprint string, lookup ActiveLookup, registry *presence.Registry, limit int, enabled bool, additional ...string) (http.Handler, error) {
	return NewLinkHandlerWithConsentTrustedPeer(ctx, serverID, fingerprint, lookup, registry, limit, enabled, "", additional...)
}

// NewLinkHandlerWithConsentTrustedPeer permits already registered non-pinned
// identities only from an explicitly configured private source. The existing
// two-slot consent limit and proof-of-possession checks are never bypassed.
func NewLinkHandlerWithConsentTrustedPeer(ctx context.Context, serverID, fingerprint string, lookup ActiveLookup, registry *presence.Registry, limit int, enabled bool, trustedPeer string, additional ...string) (http.Handler, error) {
	var trusted netip.Addr
	if trustedPeer != "" {
		var err error
		trusted, err = netip.ParseAddr(trustedPeer)
		if err != nil || !trusted.Is4() || !trusted.IsPrivate() || !enabled {
			return nil, errors.New("trusted link source requires an exact private IPv4 and consent pilot")
		}
	}
	keys, err := identity.ParsePilotFingerprints(fingerprint, additional...)
	if err != nil || lookup == nil || registry == nil || limit < 1 || limit > len(keys) {
		return nil, errors.New("invalid link pilot configuration")
	}
	if enabled && (len(keys) != 2 || limit != 2) {
		return nil, errors.New("consent pilot requires exactly two approved identities and two sockets")
	}
	return newLinkHandler(ctx, serverID, keys, lookup, registry, limit, enabled, trusted, false, 2), nil
}

// NewLinkHandlerWithConsentPerimeter admits any *already registered, active*
// device with a valid fresh Ed25519 signature. There is no IP or fingerprint
// allowlist. The caller MUST place the listener behind a router firewall,
// as enrollment is an explicit router-trust pilot, not public admission.
// Up to two concurrent WSS sockets are allowed and independently checked.
func NewLinkHandlerWithConsentPerimeter(ctx context.Context, serverID string,
	lookup ActiveLookup, registry *presence.Registry, maxKnown int,
) (http.Handler, error) {
	if lookup == nil || registry == nil || maxKnown < 2 || maxKnown > 64 {
		return nil, errors.New("invalid perimeter link pilot configuration")
	}
	return newLinkHandler(ctx, serverID, nil, lookup, registry, 2, true,
		netip.Addr{}, true, maxKnown), nil
}

func newLinkHandler(ctx context.Context, serverID string,
	keys map[[32]byte]struct{}, lookup ActiveLookup, registry *presence.Registry,
	limit int, enabled bool, trusted netip.Addr, allowAnyRegistered bool, maxKnown int,
) http.Handler {
	var pilot *consentPilot
	if enabled { pilot = newConsentPilotWithKnownLimit(lookup,maxKnown) }
	return newSharedLinkHandler(ctx,serverID,keys,lookup,registry,limit,pilot,trusted,allowAnyRegistered,nil)
}

// Optional internal candidate hooks. Production constructors always
// pass nil. The single slot and rate window below are shared by all
// protocols; the probe callback must never acquire another control pool.
type linkCandidateHooks struct {
	protocol string
	serve func(http.ResponseWriter,*http.Request)
	closeConfirmed func(*http.Request) bool
}

func newSharedLinkHandler(ctx context.Context,serverID string,keys map[[32]byte]struct{},
	lookup ActiveLookup,registry *presence.Registry,limit int,pilot *consentPilot,
	trusted netip.Addr,allowAnyRegistered bool,candidate *linkCandidateHooks) http.Handler {
	protocols:=[]string{linkProtocol}
	if pilot!=nil {protocols=append(protocols,consent.Protocol)}
	upgrader := websocket.Upgrader{
		HandshakeTimeout: 5 * time.Second,
		Subprotocols:     protocols,
		CheckOrigin:      func(r *http.Request) bool { return len(r.Header.Values("Origin")) == 0 },
	}
	var mu sync.Mutex
	var window time.Time
	count := 0
	slot := make(chan struct{}, limit)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ctx.Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		requested := websocket.Subprotocols(r)
		probe:=candidate!=nil && len(requested)==1 && requested[0]==candidate.protocol
		if len(r.Header.Values("Origin")) != 0 || len(requested) != 1 || (!probe && requested[0] != linkProtocol && (pilot == nil || requested[0] != consent.Protocol)) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		mu.Lock()
		now := time.Now()
		if window.IsZero() || now.Sub(window) >= time.Minute {
			window, count = now, 0
		}
		// Product admission must not throttle a legitimate deployment
		// to the historical twelve-control-logins-per-minute pilot.
		// The established resource slot cap still bounds concurrent sockets.
		allowed := count < max(12, limit)
		if allowed {
			count++
		}
		mu.Unlock()
		if !allowed {
			if probe {return}
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		select {
		case slot <- struct{}{}:
			defer func() {
				if candidate==nil || candidate.closeConfirmed(r) { <-slot }
			}()
		default:
			if probe {return}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if probe {
			candidate.serve(w,r)
			return
		}
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		done := make(chan struct{})
		exited:=make(chan struct{})
		defer func(){close(done);if candidate!=nil {<-exited}}()
		go func() {
			defer close(exited)
			select {
			case <-ctx.Done():
				_ = c.Close()
			case <-done:
			}
		}()
		c.SetReadLimit(2048)
		allowRegistered := allowAnyRegistered
		if trusted.IsValid() {
			host, _, addrErr := net.SplitHostPort(r.RemoteAddr)
			if addrErr == nil {
				peer, parseErr := netip.ParseAddr(host)
				allowRegistered = parseErr == nil && peer.Unmap() == trusted
			}
		}
		serveLink(ctx, c, serverID, keys, lookup, registry, pilot, allowRegistered)
	})
}

type linkProof struct {
	Type      string `json:"type"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
}

type linkHeartbeat struct {
	Type string `json:"type"`
	Seq  uint64 `json:"seq"`
}

func readLink(c *websocket.Conn, value any, timeout time.Duration) error {
	if err := c.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	kind, body, err := c.ReadMessage()
	if err != nil {
		return err
	}
	if kind != websocket.TextMessage {
		return errors.New("text frame required")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(value); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func writeLink(c *websocket.Conn, body any) error {
	if err := c.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	return c.WriteJSON(body)
}

func rejectLink(c *websocket.Conn) {
	_ = c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "link rejected"), time.Now().Add(time.Second))
}

func rawLinkBytes(text string, size int) ([]byte, bool) {
	b, err := base64.RawURLEncoding.DecodeString(text)
	return b, err == nil && len(b) == size && base64.RawURLEncoding.EncodeToString(b) == text
}

func linkTranscript(serverID, nonce, key string) []byte {
	return []byte("EloneAl-Remote/device-link/v1\n" + serverID + "\n" + nonce + "\n" + key)
}

func verifyLinkProof(proof linkProof, serverID, nonce string, fingerprint []byte) ([]byte, bool) {
	return verifyProtocolProof(proof, serverID, nonce, fingerprint, linkProtocol)
}

func proofTranscript(protocol, serverID, nonce, key string) []byte {
	if protocol == consent.Protocol {
		return []byte("EloneAl-Remote/consent-pilot/v1\n" + serverID + "\n" + nonce + "\n" + key)
	}
	return linkTranscript(serverID, nonce, key)
}

func verifyProtocolProof(proof linkProof, serverID, nonce string, fingerprint []byte, protocol string) ([]byte, bool) {
	if protocol != linkProtocol && protocol != consent.Protocol {
		return nil, false
	}
	key, ok := rawLinkBytes(proof.PublicKey, 32)
	sig, sigOK := rawLinkBytes(proof.Signature, 64)
	fp := sha256.Sum256(key)
	if proof.Type != "proof" || !ok || !sigOK || !bytes.Equal(fp[:], fingerprint) || !identity.ValidPublicKey(key) {
		return nil, false
	}
	return key, ed25519.Verify(ed25519.PublicKey(key), proofTranscript(protocol, serverID, nonce, proof.PublicKey), sig)
}

func serveLink(ctx context.Context, c *websocket.Conn, serverID string, keys map[[32]byte]struct{}, lookup ActiveLookup, registry *presence.Registry, pilot *consentPilot, allowRegistered bool) {
	protocol := c.Subprotocol()
	if protocol != linkProtocol && (protocol != consent.Protocol || pilot == nil) {
		rejectLink(c)
		return
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return
	}
	nonce := base64.RawURLEncoding.EncodeToString(random[:])
	if writeLink(c, map[string]any{"type": "challenge", "server_identity": serverID, "nonce": nonce}) != nil {
		return
	}
	var proof linkProof
	if protocol == consent.Protocol {
		if c.SetReadDeadline(time.Now().Add(10*time.Second)) != nil {
			return
		}
		kind, body, err := c.ReadMessage()
		if err != nil || kind != websocket.TextMessage {
			rejectLink(c)
			return
		}
		key, sig, err := consent.DecodeProof(body)
		if err != nil {
			rejectLink(c)
			return
		}
		proof = linkProof{Type: "proof", PublicKey: key, Signature: sig}
	} else if readLink(c, &proof, 10*time.Second) != nil {
		rejectLink(c)
		return
	}
	raw, decoded := rawLinkBytes(proof.PublicKey, 32)
	fp := sha256.Sum256(raw)
	if _, approved := keys[fp]; !decoded || (!approved && !allowRegistered) {
		rejectLink(c)
		return
	}
	key, ok := verifyProtocolProof(proof, serverID, nonce, fp[:], protocol)
	if !ok {
		rejectLink(c)
		return
	}
	active := func() (string, error) {
		q, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return lookup(q, key)
	}
	id, err := active()
	if err != nil || !presence.ValidID(id) {
		rejectLink(c)
		return
	}
	session, err := registry.Begin(id)
	if err != nil {
		rejectLink(c)
		return
	}
	defer session.Close()
	var peer *consentPeer
	if protocol == consent.Protocol {
		peer, err = pilot.open(id, key, c)
		if err != nil {
			rejectLink(c)
			return
		}
		defer pilot.close(peer)
	}
	if writeLink(c, map[string]any{"type": "authenticated", "device_id": id, "heartbeat_seconds": 5}) != nil {
		return
	}
	if peer != nil {
		serveConsent(ctx, c, pilot, peer, session)
		return
	}
	for seq := uint64(1); seq != 0; seq++ {
		var h linkHeartbeat
		if readLink(c, &h, 15*time.Second) != nil {
			return
		}
		if h.Type != "heartbeat" || h.Seq != seq {
			rejectLink(c)
			return
		}
		current, err := active()
		if err != nil || current != id {
			rejectLink(c)
			return
		}
		if writeLink(c, map[string]any{"type": "ack", "seq": seq}) != nil || !session.Heartbeat(seq) {
			return
		}
	}
}
