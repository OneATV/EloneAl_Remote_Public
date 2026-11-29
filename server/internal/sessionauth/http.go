package sessionauth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net/http"
	"strings"
	"time"
)

const Path = "/v1/session/authorize"
const requestSize = 211
const replySize = requestSize + 32 + 32 + 1 + 2

const (
	join byte = 1
	renew byte = 2
	stop byte = 3
)

type command struct {
	op byte
	context Context
	attempt, challenge Token
}

func decodeCommand(b []byte, deployment Token) (command, error) {
	var c command
	if len(b) != requestSize {
		return c, ErrDenied
	}
	c.op = b[0]
	copy(c.context.Deployment[:], b[1:33])
	copy(c.context.Request[:], b[33:65])
	c.context.Viewer.ID = string(b[65:74])
	c.context.Host.ID = string(b[74:83])
	copy(c.context.Viewer.Leaf[:], b[83:115])
	copy(c.context.Host.Leaf[:], b[115:147])
	copy(c.attempt[:], b[147:179])
	copy(c.challenge[:], b[179:211])
	if c.context.Deployment != deployment || !valid(c.context) {
		return command{}, ErrDenied
	}
	switch c.op {
	case join:
		if nonzero(c.attempt) || nonzero(c.challenge) { return command{}, ErrDenied }
	case renew:
		if !nonzero(c.attempt) || !nonzero(c.challenge) { return command{}, ErrDenied }
	case stop:
		if !nonzero(c.attempt) || nonzero(c.challenge) { return command{}, ErrDenied }
	default:
		return command{}, ErrDenied
	}
	return c, nil
}

// Principal is derived from the verified TLS leaf, not an HTTP claim.
// Verify the actual endpoint CA again; the caller's TLS listener may have
// additional client roots for other application protocols.
func verifiedClientLeaf(r *http.Request,roots *x509.CertPool,now time.Time)(*x509.Certificate,error){
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.DidResume ||
		len(r.TLS.PeerCertificates) != 1 || len(r.TLS.VerifiedChains) == 0 {
		return nil, ErrDenied
	}
	leaf := r.TLS.PeerCertificates[0]
	if leaf == nil || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, ErrDenied
	}
	if _, ok := leaf.PublicKey.(ed25519.PublicKey); !ok {return nil,ErrDenied}
	if len(leaf.DNSNames)!=1 || !strings.HasPrefix(leaf.DNSNames[0],"er-") || !strings.HasSuffix(leaf.DNSNames[0],".invalid") ||
		!validID(strings.TrimSuffix(strings.TrimPrefix(leaf.DNSNames[0],"er-"),".invalid")) {return nil,ErrDenied}
	if _,err:=leaf.Verify(x509.VerifyOptions{Roots:roots,DNSName:leaf.DNSNames[0],CurrentTime:now,KeyUsages:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}});err!=nil{return nil,ErrDenied}
	return leaf,nil
}

func authenticatedPeer(r *http.Request, c Context, roots *x509.CertPool, now time.Time) (Principal, error) {
	leaf,err:=verifiedClientLeaf(r,roots,now)
	if err!=nil{return Principal{},ErrDenied}
	pin := Token(sha256.Sum256(leaf.Raw))
	for _, endpoint := range []Endpoint{c.Viewer, c.Host} {
		name := "er-"+endpoint.ID+".invalid"
		if pin != endpoint.Leaf || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != name {
			continue
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots:roots, DNSName:name, CurrentTime:now, KeyUsages:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
			return Principal{endpoint}, nil
		}
	}
	return Principal{}, ErrDenied
}

func encodeReply(raw []byte, reply Reply) ([]byte, error) {
	if len(raw) != requestSize || !nonzero(reply.Attempt) || !nonzero(reply.Challenge) ||
		reply.Lease < 0 || reply.Lease > Freshness || reply.Ready != (reply.Lease > 0) {
		return nil, ErrDenied
	}
	ms := reply.Lease.Milliseconds()
	if reply.Ready && ms == 0 {
		return nil, ErrDenied
	}
	out := make([]byte, replySize)
	copy(out, raw)
	copy(out[requestSize:requestSize+32], reply.Attempt[:])
	copy(out[requestSize+32:requestSize+64], reply.Challenge[:])
	if reply.Ready { out[requestSize+64] = 1 }
	binary.BigEndian.PutUint16(out[requestSize+65:], uint16(ms))
	return out, nil
}

// NewHTTPHandler supplies a bounded, authenticated protocol boundary.
// The provisioning executable mounts this handler with a deny-only policy.
// Positive observations require a reviewed, independently owned policy,
// durable request claim and endpoint lifecycle before deployment.
func NewHTTPHandler(a *Authorizer, endpointRoot *x509.Certificate, deployment Token) (http.Handler, error) {
	return newHTTPHandler(a,endpointRoot,deployment,nil)
}

// NewTimedHTTPHandler is an unmounted candidate constructor. The
// supplied clock is the synchronized server OS clock, scoped to
// the shared service lifetime. No chrony polling in Authority.
// It is not derived from a request or a client Date header.
// Existing constructor and diagnostic behavior are unchanged.
func NewTimedHTTPHandler(a *Authorizer, endpointRoot *x509.Certificate, deployment Token,
	clock func()(time.Time,error)) (http.Handler,error) {
	if clock==nil { return nil,ErrDenied }
	return newHTTPHandler(a,endpointRoot,deployment,clock)
}
func newHTTPHandler(a *Authorizer, endpointRoot *x509.Certificate, deployment Token,
	clock func()(time.Time,error)) (http.Handler,error) {
	now:=func()(time.Time,error){
		if clock==nil{return time.Now(),nil}
		t,err:=clock()
		if err!=nil || t.IsZero(){return time.Time{},ErrDenied}
		return t,nil
	}
	if a == nil || a.policy == nil || endpointRoot == nil || !endpointRoot.IsCA ||
		endpointRoot.CheckSignatureFrom(endpointRoot) != nil || !nonzero(deployment) {
		return nil, ErrDenied
	}
	roots := x509.NewCertPool()
	roots.AddCert(endpointRoot)
	slots := make(chan struct{}, 16)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost || r.URL.Path != Path || r.URL.RawPath != "" ||
			r.URL.RawQuery != "" || r.URL.ForceQuery ||
			r.Header.Get("Content-Type") != "application/octet-stream" ||
			len(r.Header.Values("Content-Type")) != 1 ||
			len(r.Header.Values("Origin")) != 0 ||
			strings.TrimSpace(r.Header.Get("Content-Encoding")) != "" ||
			r.ContentLength != requestSize {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// Reject unauthenticated connections before reserving body/DB slots.
		at,err:=now()
		if err!=nil {w.WriteHeader(http.StatusServiceUnavailable);return}
		if _,err:=verifiedClientLeaf(r,roots,at);err!=nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func(){ <-slots }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w,r.Body,requestSize))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		cmd, err := decodeCommand(raw,deployment)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		at,err=now()
		if err!=nil {w.WriteHeader(http.StatusServiceUnavailable);return}
		peer, err := authenticatedPeer(r,cmd.context,roots,at)
		if err != nil || r.Context().Err() != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if cmd.op == stop {
			if a.Stop(cmd.context,peer,cmd.attempt) != nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if clock!=nil{
				at,err=now()
				if err!=nil{w.WriteHeader(http.StatusServiceUnavailable);return}
				w.Header().Set("Date",at.UTC().Format(http.TimeFormat))
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// Recheck immediately before positive operation. No trusted
		// time can be created by the HTTP request itself.
		if clock!=nil {
			if _,err=now();err!=nil{w.WriteHeader(http.StatusServiceUnavailable);return}
		}
		var result Reply
		if cmd.op == join {
			result,err = a.Join(r.Context(),cmd.context,peer)
		} else {
			result,err = a.Renew(r.Context(),cmd.context,peer,cmd.attempt,cmd.challenge)
		}
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Context().Err() != nil {
			_ = a.Stop(cmd.context, peer, result.Attempt)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if result.Context != cmd.context {
			_ = a.Stop(cmd.context, peer, result.Attempt)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		out, err := encodeReply(raw,result)
		if err != nil {
			_ = a.Stop(cmd.context,peer,result.Attempt)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if clock!=nil{
			at,err=now()
			if err!=nil || r.Context().Err()!=nil{
				_ = a.Stop(cmd.context,peer,result.Attempt)
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Date",at.UTC().Format(http.TimeFormat))
		}
		w.Header().Set("Content-Type","application/octet-stream")
		if _, err := w.Write(out); err != nil {
			_ = a.Stop(cmd.context,peer,result.Attempt)
		}
	}),nil
}
