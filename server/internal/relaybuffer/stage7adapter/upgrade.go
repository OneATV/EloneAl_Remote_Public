//go:build stage7_adapter_candidate

package stage7adapter

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
)

const (
	controlPath = "/v1/devices/connect"
	dataPath = "/v1/probe/data"
	controlProtocol = "eloneal-consent-probe-v2"
	dataProtocol = "eloneal-probe-data-v1"
	websocketGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

var errUpgrade = errors.New("stage7 upgrade denied")

// Values are fixed by the private route owner, never negotiated from an
// arbitrary request field. This file does not mount either route.
func upgradeProfile(p wireProfile) (path, protocol string, expected phase) {
	switch p {
	case wireControl:
		return controlPath,controlProtocol,controlUpgrade
	case wireData:
		return dataPath,dataProtocol,dataUpgrade
	default:
		return "","",terminal
	}
}

func headerSingle(h http.Header,name string) (string,bool) {
	var value string
	count := 0
	for key,values := range h {
		if strings.EqualFold(key,name) {
			if len(values) != 1 || count != 0 { return "",false }
			value = values[0]
			count++
		}
	}
	return value,count == 1
}

func headerIs(h http.Header,name,expected string,fold bool) bool {
	v,ok := headerSingle(h,name)
	return ok && (v == expected || (fold && strings.EqualFold(v,expected)))
}

func tlsReady(s *tls.ConnectionState) bool {
	return s != nil && s.HandshakeComplete && s.Version == tls.VersionTLS13 &&
		!s.DidResume && (s.NegotiatedProtocol == "" || s.NegotiatedProtocol == "http/1.1")
}

// Strict new-profile request parsing. Legacy is not handled by this
// function. The dispatcher must validate this BEFORE slot reservation
// and revalidate before hijack. expectedHost is the configured
// canonical HTTP authority, including a non-default port if used.
func validateUpgrade(r *http.Request,expectedHost string,p wireProfile) (string,error) {
	path,protocol,_ := upgradeProfile(p)
	if r == nil || r.URL == nil || path == "" || expectedHost == "" ||
		r.Method != http.MethodGet || r.ProtoMajor != 1 || r.ProtoMinor != 1 ||
		!tlsReady(r.TLS) || r.Host != expectedHost || r.RequestURI != path ||
		r.URL.Path != path || r.URL.RawPath != "" || r.URL.RawQuery != "" ||
		r.URL.ForceQuery || r.URL.Opaque != "" || r.URL.Scheme != "" ||
		r.URL.Host != "" || r.URL.User != nil || r.URL.Fragment != "" ||
		r.URL.RawFragment != "" || r.Close || r.ContentLength != 0 ||
		len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 ||
		(r.Body != nil && r.Body != http.NoBody) {
		return "",errUpgrade
	}
	// Narrow v2 header profile. Reject even empty forbidden/unknown
	// headers, including Origin, extensions, credentials and Expect.
	// User-Agent is optional and not used as authority.
	for k,v := range r.Header {
		switch strings.ToLower(k) {
		case "connection","upgrade","sec-websocket-version","sec-websocket-key","sec-websocket-protocol":
		case "user-agent":
			ua,ok := headerSingle(r.Header,"User-Agent")
			if !ok || len(v) != 1 || len(ua) > 512 { return "",errUpgrade }
		case "content-length":
			if !headerIs(r.Header,"Content-Length","0",false) { return "",errUpgrade }
		default:
			return "",errUpgrade
		}
	}
	if !headerIs(r.Header,"Connection","Upgrade",true) ||
		!headerIs(r.Header,"Upgrade","websocket",true) ||
		!headerIs(r.Header,"Sec-WebSocket-Version","13",false) ||
		!headerIs(r.Header,"Sec-WebSocket-Protocol",protocol,false) {
		return "",errUpgrade
	}
	key,ok := headerSingle(r.Header,"Sec-WebSocket-Key")
	if !ok || !validUpgradeKey(key) { return "",errUpgrade }
	return key,nil
}

func validUpgradeKey(key string) bool {
	if len(key) != 24 { return false }
	var decoded [18]byte
	n,e := base64.StdEncoding.Strict().Decode(decoded[:],[]byte(key))
	return e == nil && n == 16 && base64.StdEncoding.EncodeToString(decoded[:n]) == key
}

type upgradeContextKey struct{}
type upgradeIdentity struct {
	conn *tls.Conn
	guard *deadlineGuard
}

// Intended for http.Server.ConnContext only, never from HTTP metadata.
// An unknown connection cannot acquire a v2 identity.
func bindUpgradeContext(ctx context.Context,c net.Conn) context.Context {
	tc,ok := c.(*tls.Conn)
	if !ok || tc == nil { return ctx }
	g,ok := tc.NetConn().(*deadlineGuard)
	if !ok || g == nil { return ctx }
	return context.WithValue(ctx,upgradeContextKey{},upgradeIdentity{tc,g})
}

func upgradeIdentityFor(r *http.Request) (upgradeIdentity,bool) {
	if r == nil { return upgradeIdentity{},false }
	id,ok := r.Context().Value(upgradeContextKey{}).(upgradeIdentity)
	if !ok || id.conn == nil || id.guard == nil { return upgradeIdentity{},false }
	g,ok := id.conn.NetConn().(*deadlineGuard)
	if !ok || g != id.guard { return upgradeIdentity{},false }
	return id,true
}

// Close an unexpected hijacked connection without TLS close_notify.
// The actual expected guard is closed by the caller's failure path.
func closeUnexpected(c net.Conn,expected *tls.Conn) {
	if c == nil { return }
	if tc,ok := c.(*tls.Conn); ok {
		if tc != nil && tc != expected { _ = tc.NetConn().Close() }
		return
	}
	_ = c.Close()
}

func verifyHijack(c net.Conn,b *bufio.ReadWriter,id upgradeIdentity) bool {
	tc,ok := c.(*tls.Conn)
	if !ok || tc == nil || tc != id.conn || b == nil ||
		b.Reader == nil || b.Writer == nil ||
		b.Reader.Buffered() != 0 || b.Writer.Buffered() != 0 {
		return false
	}
	g,ok := tc.NetConn().(*deadlineGuard)
	return ok && g != nil && g == id.guard
}

// SHA-1 here is solely the public RFC6455 upgrade transform, not
// authentication, encryption, a MAC or a security decision.
func response101(key string,p wireProfile) ([]byte,error) {
	_,protocol,_ := upgradeProfile(p)
	if protocol == "" || !validUpgradeKey(key) { return nil,errUpgrade }
	digest := sha1.Sum([]byte(key+websocketGUID))
	s := "HTTP/1.1 101 Switching Protocols\r\n"+
		"Upgrade: websocket\r\n"+
		"Connection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: "+base64.StdEncoding.EncodeToString(digest[:])+"\r\n"+
		"Sec-WebSocket-Protocol: "+protocol+"\r\n\r\n"
	if len(s)>512 { return nil,errUpgrade }
	return []byte(s),nil
}

// Separate from hijack for directed no-network tests. Sole writer;
// no partial retry, no flush, no relative rearming, no phase success
// if completion is late. The guard owns the absolute phase deadline.
func submit101(g *deadlineGuard,dst io.Writer,response []byte) error {
	if dst == nil || len(response)==0 || len(response)>512 {
		_ = g.Close()
		return errUpgrade
	}
	if err := g.armUpgradeWrite(); err != nil { return err }
	if err := writeExact(dst,response); err != nil {
		_ = g.Close()
		return errUpgrade
	}
	return g.completeUpgrade()
}

// Private candidate adapter, deliberately unreferenced. The future
// routing owner must validate eligibility, reserve the correct shared
// slot, select the guard phase and retain the slot through close AND
// worker exit before calling. The returned TLS connection is transport
// only: no PoP, ticket, Authority permission or remote effect granted.
// Caller must not issue a HTTP response on any failure.
func upgradeProbe(w http.ResponseWriter,r *http.Request,expectedHost string,p wireProfile) (*tls.Conn,error) {
	id,ok := upgradeIdentityFor(r)
	if !ok { return nil,errUpgrade }
	success := false
	defer func() { if !success { _ = id.guard.Close() } }()
	key,err := validateUpgrade(r,expectedHost,p)
	actual := id.conn.ConnectionState()
	if err != nil || !tlsReady(&actual) {
		return nil,errUpgrade
	}
	h,ok := w.(http.Hijacker)
	if !ok { return nil,errUpgrade }
	_,_,expected := upgradeProfile(p)
	if err := id.guard.claimUpgrade(expected); err != nil { return nil,err }
	response,err := response101(key,p)
	if err != nil { return nil,err }
	c,b,err := h.Hijack()
	if err != nil || !verifyHijack(c,b,id) {
		closeUnexpected(c,id.conn)
		return nil,errUpgrade
	}
	// Never use or flush the hijacked bufio objects. Direct TLS only.
	if err := submit101(id.guard,id.conn,response); err != nil { return nil,err }
	success = true
	return id.conn,nil
}
