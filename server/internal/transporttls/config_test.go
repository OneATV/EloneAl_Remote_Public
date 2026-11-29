package transporttls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTLSConfigRequiresTLS13(t *testing.T) {
	if got := Config().MinVersion; got != 0x0304 {
		t.Fatalf("minimum TLS version = %x", got)
	}
}

func TestValidateCertificate(t *testing.T) {
	temp := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example.org"},
		DNSNames:     []string{"test.example.org"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(temp, "cert.pem"), filepath.Join(temp, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	good := Files{Certificate: certPath, PrivateKey: keyPath, ServerName: "test.example.org"}
	if err := Validate(good, now); err != nil {
		t.Fatal(err)
	}
	wrong := good
	wrong.ServerName = "wrong.example.org"
	if err := Validate(wrong, now); err == nil {
		t.Fatal("wrong hostname accepted")
	}
	expired := now.Add(2 * time.Hour)
	if err := Validate(good, expired); err == nil {
		t.Fatal("expired cert accepted")
	}
	missing := good
	missing.PrivateKey = ""
	if err := Validate(missing, now); err == nil {
		t.Fatal("missing key accepted")
	}
	bad := good
	bad.ServerName = "bad name"
	if err := Validate(bad, now); err == nil || !strings.Contains(err.Error(), "DNS hostname") {
		t.Fatal("invalid hostname accepted")
	}
}
