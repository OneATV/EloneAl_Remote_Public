package sessionauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAuthenticatedAuthorizationBoundary(t *testing.T) {
	now := time.Now()
	pub,key,err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	ca := &x509.Certificate{SerialNumber:big.NewInt(1),IsCA:true,BasicConstraintsValid:true,KeyUsage:x509.KeyUsageCertSign,NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour)}
	der,err := x509.CreateCertificate(rand.Reader,ca,ca,pub,key)
	if err != nil { t.Fatal(err) }
	root,err := x509.ParseCertificate(der)
	if err != nil { t.Fatal(err) }
	makeLeaf := func(id string, serial int64) *x509.Certificate {
		pub,_,err := ed25519.GenerateKey(rand.Reader)
		if err != nil { t.Fatal(err) }
		template := &x509.Certificate{SerialNumber:big.NewInt(serial),DNSNames:[]string{"er-"+id+".invalid"},KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour)}
		der,err := x509.CreateCertificate(rand.Reader,template,root,pub,key)
		if err != nil { t.Fatal(err) }
		leaf,err := x509.ParseCertificate(der)
		if err != nil { t.Fatal(err) }
		return leaf
	}
	v,h := makeLeaf("123456789",2),makeLeaf("987654321",3)
	wrong := makeLeaf("123456789",4)
	allowed := true
	a,err := New(func(context.Context,Context)(PolicyStamp,error){
		if !allowed { return PolicyStamp{},ErrDenied }
		return PolicyStamp{1,1,1,1},nil
	},8)
	if err != nil { t.Fatal(err) }
	handler,err := NewHTTPHandler(a,root,Token{1})
	if err != nil { t.Fatal(err) }
	raw := make([]byte,requestSize)
	raw[0],raw[1],raw[33] = join,1,2
	copy(raw[65:74],"123456789")
	copy(raw[74:83],"987654321")
	vp,hp := sha256.Sum256(v.Raw),sha256.Sum256(h.Raw)
	copy(raw[83:115],vp[:])
	copy(raw[115:147],hp[:])
	call := func(b []byte, leaf *x509.Certificate, resume bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost,"https://authority.example"+Path,bytes.NewReader(b))
		r.Header.Set("Content-Type","application/octet-stream")
		if leaf != nil {
			r.TLS = &tls.ConnectionState{Version:tls.VersionTLS13,DidResume:resume,PeerCertificates:[]*x509.Certificate{leaf},VerifiedChains:[][]*x509.Certificate{{leaf,root}}}
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w,r)
		return w
	}
	for _, leaf := range []*x509.Certificate{nil,wrong} {
		if w := call(raw,leaf,false); w.Code != 403 { t.Fatal("unauthenticated",w.Code) }
	}
	if w := call(raw,v,true); w.Code != 403 { t.Fatal("resumed",w.Code) }
	bad := append([]byte(nil),raw...)
	bad[1] = 3
	if w := call(bad,v,false); w.Code != 400 { t.Fatal("deployment",w.Code) }
	allowed = false
	if w := call(raw,v,false); w.Code != 403 { t.Fatal("policy bypass",w.Code) }
	allowed = true
	w := call(raw,v,false)
	if w.Code != 200 || w.Body.Len() != replySize || w.Body.Bytes()[requestSize+64] != 0 { t.Fatal("one-side response",w.Code) }
	first := append([]byte(nil),w.Body.Bytes()...)
	if w := call(raw,v,false); w.Code != 403 { t.Fatal("duplicate",w.Code) }
	w = call(raw,h,false)
	if w.Code != 200 || w.Body.Len() != replySize || w.Body.Bytes()[requestSize+64] != 1 { t.Fatal("paired response",w.Code) }
	if !bytes.Equal(first[requestSize:requestSize+32],w.Body.Bytes()[requestSize:requestSize+32]) { t.Fatal("different attempt") }
	bad = append([]byte(nil),raw...)
	bad[0] = renew
	copy(bad[147:211],first[requestSize:requestSize+64])
	if w := call(bad,h,false); w.Code != 403 { t.Fatal("wrong role challenge",w.Code) }
	if w := call(bad,v,false); w.Code != 200 { t.Fatal("renew",w.Code) }
	if w := call(bad,v,false); w.Code != 403 { t.Fatal("replay",w.Code) }
	bad[0] = stop
	clear(bad[179:211])
	if w := call(bad,h,false); w.Code != 204 { t.Fatal("stop",w.Code) }
	if w := call(raw,h,false); w.Code != 403 { t.Fatal("reopened",w.Code) }

	// Separate request context; no sockets, real credentials or DB.
	raw[33]=3
	calls,failAt:=0,1
	handler,err=NewTimedHTTPHandler(a,root,Token{1},func()(time.Time,error){
		calls++
		if calls==failAt{return time.Time{},ErrDenied}
		return now,nil
	})
	if err!=nil{t.Fatal(err)}
	if w:=call(raw,v,false);w.Code!=http.StatusServiceUnavailable || w.Body.Len()!=0{
		t.Fatal("unhealthy entry",w.Code)
	}
	calls,failAt=0,4
	if w:=call(raw,v,false);w.Code!=http.StatusServiceUnavailable || w.Body.Len()!=0{
		t.Fatal("unhealthy after Join",w.Code)
	}
	calls,failAt=0,0
	if w:=call(raw,h,false);w.Code!=http.StatusForbidden{t.Fatal("attempt reopened",w.Code)}
	raw[33]=4
	if w:=call(raw,v,false);w.Code!=http.StatusOK || w.Header().Get("Date")!=now.UTC().Format(http.TimeFormat){
		t.Fatal("healthy Date",w.Code,w.Header())
	}
}
