package publicapi

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDeploymentDiscovery(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	ca := &x509.Certificate{SerialNumber:big.NewInt(1),Subject:pkix.Name{CommonName:"test"},NotBefore:time.Now().Add(-time.Hour),NotAfter:time.Now().Add(time.Hour),IsCA:true,BasicConstraintsValid:true,KeyUsage:x509.KeyUsageCertSign}
	der,err := x509.CreateCertificate(rand.Reader,ca,ca,pub,priv)
	if err != nil { t.Fatal(err) }
	root := base64.RawURLEncoding.EncodeToString(der)
	id := [32]byte{1}
	cfg := publicDeployment{"https://example.test:43871","https://example.test:43872",root,root,base64.RawURLEncoding.EncodeToString(id[:])}
	body,err := json.Marshal(cfg)
	if err != nil { t.Fatal(err) }
	path := filepath.Join(t.TempDir(),"public.json")
	if err := os.WriteFile(path,body,0600); err != nil { t.Fatal(err) }
	h,err := WithDeploymentDiscovery(http.NotFoundHandler(),path,"example.test")
	if err != nil { t.Fatal(err) }
	req := func(method,url string,secure bool) int {
		r := httptest.NewRequest(method,url,nil)
		if !secure { r.TLS = nil } else { r.TLS = &tls.ConnectionState{Version:tls.VersionTLS13} }
		w := httptest.NewRecorder()
		h.ServeHTTP(w,r)
		if w.Code == 200 && w.Body.String() != string(body) { t.Fatal("incorrect public data") }
		return w.Code
	}
	if req("GET","https://example.test/v1/deployment",true) != 200 ||
		req("GET","https://example.test/v1/deployment",false) != 403 ||
		req("POST","https://example.test/v1/deployment",true) != 403 ||
		req("GET","https://example.test/v1/deployment?q=1",true) != 403 ||
		req("GET","https://example.test/v1/hello",true) != 404 { t.Fatal("discovery route mismatch") }
	cfg.AuthorityOrigin = "https://other.test"
	bad,_ := json.Marshal(cfg)
	if _,err := deploymentBytes(bad,"example.test"); err == nil { t.Fatal("foreign origin accepted") }
	if _,err := deploymentBytes(append(body,[]byte(" {}")...),"example.test"); err == nil { t.Fatal("trailing JSON accepted") }
}
