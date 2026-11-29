//go:build stage7_adapter_candidate

package stage7adapter

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"time"

	"elonealremote/server/internal/consent"
)

type RequestClass uint8
const (
	DeniedRequest RequestClass = iota
	LegacyRequest
	ProbeControlRequest
	ProbeDataRequest
)

const ProbeControlProtocol = controlProtocol

// This wrapper is for a future guarded HTTP/1.1 TLS server only.
// No listener is constructed or registered here.
func CandidateConnContext(ctx context.Context,c net.Conn) context.Context {
	return bindUpgradeContext(ctx,c)
}

// Legacy upgrade token lists retain Gorilla's case-insensitive token
// semantics; the strict v2 single-header profile is separate.
func hasHeaderToken(h http.Header,name,want string) bool {
	for k,values:=range h {
		if !strings.EqualFold(k,name){continue}
		for _,v:=range values {for _,token:=range strings.Split(v,","){if strings.EqualFold(strings.TrimSpace(token),want){return true}}}
	}
	return false
}

// Preserve the old routes' own authorization and request parsing.
// Do not use a v2 parser for legacy Connection token lists, etc.
// An upgrade marker on an ordinary path is always ambiguous.
func requestClass(r *http.Request,host string,discovery bool) RequestClass {
	if r==nil || r.URL==nil || r.ProtoMajor!=1 || r.ProtoMinor!=1 ||
		r.TLS==nil || !r.TLS.HandshakeComplete || r.TLS.Version!=tls.VersionTLS13 ||
		r.URL.RawPath!="" || r.URL.Opaque!="" || r.URL.Host!="" || r.URL.Scheme!="" {return DeniedRequest}
	path:=r.URL.Path
	if path==dataPath {
		if _,err:=validateUpgrade(r,host,wireData);err==nil{return ProbeDataRequest}
		return DeniedRequest
	}
	if path==controlPath {
		protocol,ok:=headerSingle(r.Header,"Sec-WebSocket-Protocol")
		if ok && protocol==controlProtocol {
			if _,err:=validateUpgrade(r,host,wireControl);err==nil{return ProbeControlRequest}
			return DeniedRequest
		}
		if !ok || (strings.TrimSpace(protocol)!="eloneal-link-v1" && strings.TrimSpace(protocol)!=consent.Protocol) ||
			r.Method!=http.MethodGet || len(r.Header.Values("Origin"))!=0 {return DeniedRequest}
		if !hasHeaderToken(r.Header,"Connection","upgrade") || !hasHeaderToken(r.Header,"Upgrade","websocket") ||
			!hasHeaderToken(r.Header,"Sec-WebSocket-Version","13"){return DeniedRequest}
		key,ok:=headerSingle(r.Header,"Sec-WebSocket-Key")
		if !ok || !validUpgradeKey(strings.TrimSpace(key)){return DeniedRequest}
		// Gorilla still performs its original handshake validation.
		return LegacyRequest
	}
	for k:=range r.Header {
		lower:=strings.ToLower(k)
		if lower=="upgrade" || strings.HasPrefix(lower,"sec-websocket-"){return DeniedRequest}
		if lower=="connection" {
			for _,v:=range r.Header[k] {for _,token:=range strings.Split(v,","){if strings.EqualFold(strings.TrimSpace(token),"upgrade"){return DeniedRequest}}}
		}
	}
	switch path {
	case "/v1/hello":
		if r.Method==http.MethodGet || r.Method==http.MethodHead{return LegacyRequest}
	case "/v1/devices/challenge","/v1/devices/register":
		if r.Method==http.MethodPost{return LegacyRequest}
	case "/v1/deployment":
		if discovery && r.Method==http.MethodGet{return LegacyRequest}
	}
	return DeniedRequest
}

func (g *deadlineGuard) legacyRequest() error {
	g.mu.Lock()
	if g.state==legacyOnly && g.liveLocked(g.now()) && g.requestedLiveLocked(g.now()) {
		g.mu.Unlock()
		return nil
	}
	if g.state!=unclassified {return g.failLocked(errPhase)}
	g.mu.Unlock()
	return g.selectLegacy()
}

// Verify actual TLS/raw identity and sticky classification before a
// reservation or handler write. Denials close, never fall back.
func ClassifyCandidate(r *http.Request,host string,discovery bool) RequestClass {
	id,ok:=upgradeIdentityFor(r)
	if !ok{return DeniedRequest}
	actual:=id.conn.ConnectionState()
	if !actual.HandshakeComplete || actual.Version!=tls.VersionTLS13 ||
		(actual.NegotiatedProtocol!="" && actual.NegotiatedProtocol!="http/1.1") {
		_=id.guard.Close();return DeniedRequest
	}
	kind:=requestClass(r,host,discovery)
	if kind==LegacyRequest {
		if id.guard.legacyRequest()==nil{return kind}
		return DeniedRequest
	}
	if kind==ProbeControlRequest || kind==ProbeDataRequest {
		g:=id.guard
		g.mu.Lock()
		eligible:=g.state==unclassified && g.liveLocked(g.now()) && tlsReady(&actual)
		g.mu.Unlock()
		if eligible{return kind}
	}
	_=id.guard.Close()
	return DeniedRequest
}

// CandidateRawOwner returns the exact guard as an opaque closer. Only
// server-side dispatcher uses it; no credentials or transport bytes.
type CandidateRawOwner struct {g *deadlineGuard}
func CandidateOwner(r *http.Request) (CandidateRawOwner,bool) {
	id,ok:=upgradeIdentityFor(r)
	if !ok{return CandidateRawOwner{},false}
	return CandidateRawOwner{g:id.guard},true
}
func (o CandidateRawOwner) Close() error {if o.g==nil{return errPhase};return o.g.Close()}
func (o CandidateRawOwner) Closed() bool {return o.g!=nil && o.g.rawClosed.Load()}

// Existing accepted connection only; no dial, bind or listen operation.
func GuardAcceptedCandidate(raw net.Conn,accepted time.Time,release func()) (net.Conn,error) {
	return newDeadlineGuard(raw,accepted,time.Now,release)
}
