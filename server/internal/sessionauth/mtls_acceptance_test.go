package sessionauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// Ordinary local protocol acceptance test. Uses only ephemeral synthetic
// keys, loopback HTTP, an in-memory policy and a request-claim stand-in.
// It does not connect to a deployed Authority, SQL fixture, relay or device.
func TestSessionAuthorizationOverMutualTLS(t *testing.T) {
	now := time.Now()
	type caMaterial struct {
		cert *x509.Certificate
		key ed25519.PrivateKey
		roots *x509.CertPool
	}
	newCA := func(serial int64) caMaterial {
		t.Helper()
		pub,key,err := ed25519.GenerateKey(rand.Reader)
		if err != nil { t.Fatal(err) }
		template := &x509.Certificate{
			SerialNumber:big.NewInt(serial),IsCA:true,BasicConstraintsValid:true,
			KeyUsage:x509.KeyUsageCertSign,
			NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour),
		}
		der,err:=x509.CreateCertificate(rand.Reader,template,template,pub,key)
		if err!=nil {t.Fatal(err)}
		root,err:=x509.ParseCertificate(der)
		if err!=nil {t.Fatal(err)}
		roots:=x509.NewCertPool()
		roots.AddCert(root)
		return caMaterial{root,key,roots}
	}
	endpointCA,httpsCA:=newCA(1),newCA(2)
	issue:=func(ca caMaterial,serial int64,id string,server bool) tls.Certificate {
		t.Helper()
		pub,key,err:=ed25519.GenerateKey(rand.Reader)
		if err!=nil {t.Fatal(err)}
		template:= &x509.Certificate{
			SerialNumber:big.NewInt(serial),BasicConstraintsValid:true,
			KeyUsage:x509.KeyUsageDigitalSignature,
			NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour),
		}
		if server {
			template.IPAddresses=[]net.IP{net.ParseIP("127.0.0.1")}
			template.ExtKeyUsage=[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		} else {
			template.DNSNames=[]string{"er-"+id+".invalid"}
			template.ExtKeyUsage=[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der,err:=x509.CreateCertificate(rand.Reader,template,ca.cert,pub,ca.key)
		if err!=nil {t.Fatal(err)}
		leaf,err:=x509.ParseCertificate(der)
		if err!=nil {t.Fatal(err)}
		return tls.Certificate{Certificate:[][]byte{der},PrivateKey:key,Leaf:leaf}
	}
	serverCert:=issue(httpsCA,3,"",true)
	viewer:=issue(endpointCA,4,"123456789",false)
	host:=issue(endpointCA,5,"987654321",false)
	wrong:=issue(endpointCA,6,"123456789",false)
	c:=Context{Deployment:Token{1},Request:Token{2},
		Viewer:Endpoint{"123456789",Token(sha256.Sum256(viewer.Certificate[0]))},
		Host:Endpoint{"987654321",Token(sha256.Sum256(host.Certificate[0]))},
	}
	var mu sync.Mutex
	stamp:=PolicyStamp{1,1,1,1}
	allowed:=true
	claimed:=map[Token]bool{}
	policy:=func(_ context.Context, got Context)(PolicyStamp,error){
		mu.Lock()
		defer mu.Unlock()
		if !allowed || got.Deployment!=c.Deployment || got.Viewer!=c.Viewer || got.Host!=c.Host {
			return PolicyStamp{},ErrDenied
		}
		return stamp,nil
	}
	claim:=func(_ context.Context, got Context)error {
		mu.Lock()
		defer mu.Unlock()
		if claimed[got.Request] {return ErrDenied}
		claimed[got.Request]=true
		return nil
	}
	start:=func()*httptest.Server {
		t.Helper()
		a,err:=NewDurable(policy,claim,16)
		if err!=nil {t.Fatal(err)}
		// Freeze the candidate state machine clock, not certificate time.
		// Expiry and deadline equality are covered by the deterministic tests.
		a.now=func()time.Time{return now}
		handler,err:=NewHTTPHandler(a,endpointCA.cert,c.Deployment)
		if err!=nil {t.Fatal(err)}
		s:=httptest.NewUnstartedServer(handler)
		s.TLS=&tls.Config{Certificates:[]tls.Certificate{serverCert},
			MinVersion:tls.VersionTLS13,MaxVersion:tls.VersionTLS13,
			ClientAuth:tls.RequireAndVerifyClientCert,ClientCAs:endpointCA.roots,
			SessionTicketsDisabled:true}
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	client:=func(roots *x509.CertPool, certs ...tls.Certificate)*http.Client {
		tr:= &http.Transport{DisableKeepAlives:true,TLSClientConfig:&tls.Config{
			RootCAs:roots,Certificates:certs,MinVersion:tls.VersionTLS13,MaxVersion:tls.VersionTLS13,
		}}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport:tr,Timeout:3*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
	}
	vClient,hClient:=client(httpsCA.roots,viewer),client(httpsCA.roots,host)
	otherClient:=client(httpsCA.roots,wrong)
	noCert:=client(httpsCA.roots)
	wrongRoot:=client(endpointCA.roots,viewer)
	frame:=func(op byte,request Token,attempt,challenge []byte)[]byte {
		b:=make([]byte,requestSize)
		b[0]=op
		copy(b[1:33],c.Deployment[:]);copy(b[33:65],request[:])
		copy(b[65:74],c.Viewer.ID);copy(b[74:83],c.Host.ID)
		copy(b[83:115],c.Viewer.Leaf[:]);copy(b[115:147],c.Host.Leaf[:])
		copy(b[147:179],attempt);copy(b[179:211],challenge)
		return b
	}
	call:=func(s *httptest.Server, cl *http.Client, b []byte)(int,[]byte,error) {
		r,err:=cl.Post(s.URL+Path,"application/octet-stream",bytes.NewReader(b))
		if err!=nil {return 0,nil,err}
		defer r.Body.Close()
		out,err:=io.ReadAll(io.LimitReader(r.Body,replySize+1))
		if r.TLS==nil || r.TLS.Version!=tls.VersionTLS13 || r.TLS.DidResume {
			t.Fatal("unexpected TLS connection")
		}
		return r.StatusCode,out,err
	}
	expect:=func(s *httptest.Server,cl *http.Client,b []byte,status int)[]byte {
		t.Helper()
		got,out,err:=call(s,cl,b)
		if err!=nil || got!=status {t.Fatalf("status %d want %d: %v",got,status,err)}
		if status==http.StatusOK {
			if len(out)!=replySize || !bytes.Equal(out[:requestSize],b) {
				t.Fatal("invalid response binding")
			}
		}
		return out
	}
	s:=start()
	b:=frame(join,c.Request,nil,nil)
	for _,cl:=range []*http.Client{noCert,wrongRoot}{
		if _,_,err:=call(s,cl,b);err==nil {t.Fatal("TLS trust or client authentication bypassed")}
	}
	expect(s,otherClient,b,http.StatusForbidden)
	mu.Lock();allowed=false;mu.Unlock()
	expect(s,vClient,b,http.StatusForbidden)
	mu.Lock();allowed=true;mu.Unlock()
	first:=expect(s,vClient,b,http.StatusOK)
	if first[275]!=0 || binary.BigEndian.Uint16(first[276:])!=0 {t.Fatal("one side admitted")}
	second:=expect(s,hClient,b,http.StatusOK)
	if second[275]!=1 || binary.BigEndian.Uint16(second[276:])!=10000 || !bytes.Equal(first[211:243],second[211:243]){
		t.Fatal("bilateral observation invalid")
	}
	vr:=frame(renew,c.Request,first[211:243],first[243:275])
	expect(s,hClient,vr,http.StatusForbidden)
	updated:=expect(s,vClient,vr,http.StatusOK)
	if updated[275]!=1 || bytes.Equal(updated[243:275],first[243:275]) {t.Fatal("challenge not rotated")}
	expect(s,vClient,vr,http.StatusForbidden)
	expect(s,hClient,frame(stop,c.Request,second[211:243],nil),http.StatusNoContent)
	expect(s,vClient,frame(renew,c.Request,updated[211:243],updated[243:275]),http.StatusForbidden)
	expect(s,vClient,b,http.StatusForbidden)

	// Replacement authority process sees the same stand-in claim history.
	// No assertion of actual MySQL durability or production recovery.
	s.Close()
	restarted:=start()
	expect(restarted,hClient,b,http.StatusForbidden)
	next:=frame(join,Token{9},nil,nil)
	fresh:=expect(restarted,vClient,next,http.StatusOK)
	expect(restarted,hClient,next,http.StatusOK)
	mu.Lock();stamp.Policy++;mu.Unlock()
	expect(restarted,vClient,frame(renew,Token{9},fresh[211:243],fresh[243:275]),http.StatusForbidden)
	expect(restarted,hClient,next,http.StatusForbidden)
}
