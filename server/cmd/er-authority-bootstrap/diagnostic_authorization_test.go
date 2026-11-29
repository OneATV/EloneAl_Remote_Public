package main

import (
	"bytes"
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

	"elonealremote/server/internal/sessionauth"
)

func TestDiagnosticAuthorizationNeverGrants(t *testing.T) {
	now := time.Now()
	pub,key,err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	template := &x509.Certificate{SerialNumber:big.NewInt(1),IsCA:true,BasicConstraintsValid:true,
		KeyUsage:x509.KeyUsageCertSign,NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour)}
	der,err := x509.CreateCertificate(rand.Reader,template,template,pub,key)
	if err != nil { t.Fatal(err) }
	root,err := x509.ParseCertificate(der)
	if err != nil { t.Fatal(err) }
	makeLeaf := func(id string, serial int64) *x509.Certificate {
		p,_,err := ed25519.GenerateKey(rand.Reader)
		if err != nil { t.Fatal(err) }
		l := &x509.Certificate{SerialNumber:big.NewInt(serial),DNSNames:[]string{"er-"+id+".invalid"},
			KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour)}
		b,err := x509.CreateCertificate(rand.Reader,l,root,p,key)
		if err != nil { t.Fatal(err) }
		c,err := x509.ParseCertificate(b)
		if err != nil { t.Fatal(err) }
		return c
	}
	v,h := makeLeaf("123456789",2),makeLeaf("987654321",3)
	vp,hp := sha256.Sum256(v.Raw),sha256.Sum256(h.Raw)
	handler,err := newDiagnosticAuthorization(root,[32]byte{1})
	if err != nil { t.Fatal(err) }
	b := make([]byte,211)
	b[0],b[1],b[33]=1,1,2
	copy(b[65:74],"123456789")
	copy(b[74:83],"987654321")
	copy(b[83:115],vp[:])
	copy(b[115:147],hp[:])
	for _,leaf := range []*x509.Certificate{v,h,v} {
		r:=httptest.NewRequest(http.MethodPost,"https://authority.example"+sessionauth.Path,bytes.NewReader(b))
		r.Header.Set("Content-Type","application/octet-stream")
		r.TLS=&tls.ConnectionState{Version:tls.VersionTLS13,PeerCertificates:[]*x509.Certificate{leaf},VerifiedChains:[][]*x509.Certificate{{leaf,root}}}
		w:=httptest.NewRecorder()
		handler.ServeHTTP(w,r)
		if w.Code!=http.StatusForbidden || w.Body.Len()!=0 { t.Fatal("unexpected authorization",w.Code) }
	}
}
