package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPeerPins(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName:"peer pins test"}, NotBefore:now.Add(-time.Hour), NotAfter:now.Add(48*time.Hour), IsCA:true, BasicConstraintsValid:true, MaxPathLenZero:true, KeyUsage:x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil { t.Fatal(err) }
	root, err := x509.ParseCertificate(der)
	if err != nil { t.Fatal(err) }
	deployment := [32]byte{1}
	ids := [2]string{"123456789","987654321"}
	makeLeaf := func(id string, serial int64) (peerPinRecord, *x509.Certificate) {
		t.Helper()
		p, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil { t.Fatal(err) }
		leaf := &x509.Certificate{SerialNumber:big.NewInt(serial), NotBefore:now.Add(-time.Hour), NotAfter:now.Add(time.Hour), BasicConstraintsValid:true, KeyUsage:x509.KeyUsageDigitalSignature, ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth,x509.ExtKeyUsageServerAuth}, DNSNames:[]string{"er-"+id+".invalid"}}
		der, err := x509.CreateCertificate(rand.Reader, leaf, root, p, key)
		if err != nil { t.Fatal(err) }
		crt, err := x509.ParseCertificate(der)
		if err != nil { t.Fatal(err) }
		return peerPinRecord{id:id,status:"active",deployment:deployment[:],key:p,der:der},crt
	}
	a, ac := makeLeaf(ids[0],2)
	b, bc := makeLeaf(ids[1],3)
	_, stale := makeLeaf(ids[0],4)
	_, foreign := makeLeaf("111111111",5)
	h, err := newPeerPinsHandler(root,deployment,func(_ context.Context,v,h string)([2]peerPinRecord,error){
		return [2]peerPinRecord{a,b},nil
	},func() time.Time{return now})
	if err != nil { t.Fatal(err) }
	request := [32]byte{2}
	body := append(append([]byte{},request[:]...),[]byte(ids[0]+ids[1])...)
	post := func(cert *x509.Certificate, payload []byte, resumed bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost,"https://authority.invalid/v1/tls/pins",bytes.NewReader(payload))
		r.Header.Set("Content-Type","application/octet-stream")
		r.TLS = &tls.ConnectionState{Version:tls.VersionTLS13,DidResume:resumed}
		if cert != nil {
			r.TLS.PeerCertificates = []*x509.Certificate{cert}
			r.TLS.VerifiedChains = [][]*x509.Certificate{{cert,root}}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w,r)
		return w
	}
	ap,bp := sha256.Sum256(a.der),sha256.Sum256(b.der)
	want := append(append(append(append([]byte{},deployment[:]...),body...),ap[:]...),bp[:]...)
	for _, cert := range []*x509.Certificate{ac,bc} {
		w := post(cert,body,false)
		if w.Code != 200 || !bytes.Equal(w.Body.Bytes(),want) { t.Fatal("valid pair failed",w.Code) }
	}
	for _, cert := range []*x509.Certificate{nil,stale,foreign} {
		if w := post(cert,body,false); w.Code != 403 { t.Fatal("unauthenticated or stale leaf accepted",w.Code) }
	}
	if w := post(ac,body,true); w.Code != 403 { t.Fatal("resumed TLS accepted",w.Code) }
	if w := post(ac,body[:49],false); w.Code != 400 { t.Fatal("wrong length accepted",w.Code) }
	b.status = "revoked"
	if w := post(ac,body,false); w.Code != 403 { t.Fatal("revoked peer accepted",w.Code) }
	b.status = "active"
	now = now.Add(2*time.Hour)
	if w := post(ac,body,false); w.Code != 403 { t.Fatal("expired peer accepted",w.Code) }
}
