package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBootstrapInit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "authority")
	if err := initialize(dir, "https://relay.example:43871", "https://authority.example:43872"); err != nil {
		t.Fatal(err)
	}
	if err := initialize(dir, "https://relay.example:43871", "https://authority.example:43872"); err == nil {
		t.Fatal("CA overwrite accepted")
	}
	data, err := readProtected(filepath.Join(dir, "trusted-deployment.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg trustConfig
	if err := parseJSON(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.EndpointCA == cfg.AuthorityHTTPSRoot {
		t.Fatal("roots not distinct")
	}
	rootDER, err := base64.RawURLEncoding.DecodeString(cfg.AuthorityHTTPSRoot)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := readProtected(filepath.Join(dir, "https-leaf.der"))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "authority.example", CurrentTime: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "https-key.pk8"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKey(dir, "https-key.pk8"); err == nil {
		t.Fatal("unprotected key accepted")
	}
}

func TestBootstrapNetworkAdmission(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := bootstrapHandler(ctx, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	// The same NAT address and changed client addresses reach the
	// provisioning handler; that handler still authenticates both keys.
	for _, addr := range []string{"192.168.1.2:4567", "192.168.1.2:4568", "10.20.30.40:5678", "[2001:db8::1]:5678"} {
		r := httptest.NewRequest("POST", "https://authority.example/v1/tls/challenge", nil)
		r.RemoteAddr = addr
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNoContent {
			t.Fatalf("source %s incorrectly filtered: %d", addr, w.Code)
		}
	}
	cancel()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "https://authority.example/v1/tls/challenge", nil))
	if w.Code != http.StatusForbidden {
		t.Fatal("expired bootstrap forwarded request")
	}
}
