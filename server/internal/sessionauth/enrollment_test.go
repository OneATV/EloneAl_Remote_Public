package sessionauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEnrollmentOnlyAuthenticatedExactLeaf(t *testing.T) {
	now:=time.Now()
	pub,key,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil { t.Fatal(err) }
	ca:=&x509.Certificate{SerialNumber:big.NewInt(1),Subject:pkix.Name{CommonName:"test CA"},NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour),IsCA:true,BasicConstraintsValid:true,KeyUsage:x509.KeyUsageCertSign}
	der,err:=x509.CreateCertificate(rand.Reader,ca,ca,pub,key)
	if err!=nil { t.Fatal(err) }
	root,err:=x509.ParseCertificate(der)
	if err!=nil { t.Fatal(err) }
	leafPub,_,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil { t.Fatal(err) }
	template:=&x509.Certificate{SerialNumber:big.NewInt(2),DNSNames:[]string{"er-123456789.invalid"},NotBefore:now.Add(-time.Minute),NotAfter:now.Add(time.Hour),BasicConstraintsValid:true,KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth,x509.ExtKeyUsageServerAuth}}
	der,err=x509.CreateCertificate(rand.Reader,template,root,leafPub,key)
	if err!=nil { t.Fatal(err) }
	leaf,err:=x509.ParseCertificate(der)
	if err!=nil { t.Fatal(err) }
	var deployment Token
	deployment[0]=1
	calls:=0
	h,err:=newEnrollmentHandler(root,deployment,func(_ context.Context,e enrollment)error{
		calls++
		if e.id!="123456789" || !bytes.Equal(e.key[:],leafPub) || e.pin==([32]byte{}) { t.Fatal("wrong intake binding") }
		return nil
	},func()time.Time{return now})
	if err!=nil { t.Fatal(err) }
	body:=append(append([]byte{},deployment[:]...),[]byte("123456789")...)
	req:=func(body []byte, resume bool, peer bool)*http.Request{
		r:=httptest.NewRequest(http.MethodPost,EnrollmentPath,bytes.NewReader(body))
		r.Header.Set("Content-Type","application/octet-stream")
		r.TLS=&tls.ConnectionState{Version:tls.VersionTLS13,DidResume:resume}
		if peer { r.TLS.PeerCertificates=[]*x509.Certificate{leaf};r.TLS.VerifiedChains=[][]*x509.Certificate{{leaf,root}} }
		return r
	}
	for _,tc:=range []struct{ name string; r *http.Request; want int }{
		{"valid",req(body,false,true),http.StatusNoContent},
		{"missing client",req(body,false,false),http.StatusForbidden},
		{"resumed",req(body,true,true),http.StatusForbidden},
		{"truncated",req(body[:40],false,true),http.StatusBadRequest},
		{"wrong id",req(append(append([]byte{},deployment[:]...),[]byte("987654321")...),false,true),http.StatusForbidden},
		{"wrong deployment",req(append(make([]byte,32),[]byte("123456789")...),false,true),http.StatusBadRequest},
	}{
		w:=httptest.NewRecorder()
		h.ServeHTTP(w,tc.r)
		if w.Code!=tc.want || w.Body.Len()!=0 { t.Fatalf("%s: status=%d body=%q",tc.name,w.Code,w.Body.String()) }
	}
	if calls!=1 { t.Fatalf("writer called %d times",calls) }
}
