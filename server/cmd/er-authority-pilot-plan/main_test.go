package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPlanNeverCreatesPositiveEligibility(t *testing.T) {
	now:=time.Now()
	pub,key,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil {t.Fatal(err)}
	ca:=&x509.Certificate{SerialNumber:big.NewInt(1),IsCA:true,BasicConstraintsValid:true,KeyUsage:x509.KeyUsageCertSign,NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour)}
	der,err:=x509.CreateCertificate(rand.Reader,ca,ca,pub,key)
	if err!=nil {t.Fatal(err)}
	root,err:=x509.ParseCertificate(der)
	if err!=nil {t.Fatal(err)}
	dir:=t.TempDir()
	makeLeaf:=func(id string,serial int64)string {
		p,_,err:=ed25519.GenerateKey(rand.Reader)
		if err!=nil {t.Fatal(err)}
		c:=&x509.Certificate{SerialNumber:big.NewInt(serial),BasicConstraintsValid:true,DNSNames:[]string{"er-"+id+".invalid"},KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth,x509.ExtKeyUsageServerAuth},NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour)}
		b,err:=x509.CreateCertificate(rand.Reader,c,root,p,key)
		if err!=nil {t.Fatal(err)}
		path:=filepath.Join(dir,id+".der")
		if err:=os.WriteFile(path,b,0600);err!=nil {t.Fatal(err)}
		return path
	}
	dep:=[32]byte{1}
	m:=manifest{Deployment:base64.RawURLEncoding.EncodeToString(dep[:]),EndpointCA:base64.RawURLEncoding.EncodeToString(der),Epoch:1,InventoryVerified:true,Devices:[]device{{"123456789",makeLeaf("123456789",2)},{"987654321",makeLeaf("987654321",3)}}}
	r,err:=plan(m,now,rand.Reader)
	if err!=nil {t.Fatal(err)}
	s:=string(r.seed)
	if strings.Count(s,",0,0,0);")!=2 || strings.Contains(s,"UPDATE ") || !strings.Contains(s,",1,1,1);") || !bytes.HasPrefix(r.permit,[]byte("ELONEAL-CLOSED-PILOT/1\x00")) {t.Fatal("invalid deny-only plan")}
	m.InventoryVerified=false
	if _,err:=plan(m,now,rand.Reader);err==nil {t.Fatal("unverified inventory")}
	m.InventoryVerified=true
	m.Devices[1].LeafDER=m.Devices[0].LeafDER
	if _,err:=plan(m,now,rand.Reader);err==nil {t.Fatal("substituted leaf")}
}
