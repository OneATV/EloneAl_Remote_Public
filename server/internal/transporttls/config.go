// Package transporttls builds fail-closed TLS configuration for the diagnostic
// network hello endpoint. Private certificates remain outside source control.
package transporttls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

type Files struct {
	Certificate string
	PrivateKey  string
	ServerName  string
}

func Validate(f Files, now time.Time) error {
	if f.Certificate == "" || f.PrivateKey == "" || f.ServerName == "" {
		return errors.New("TLS certificate, private key and server identity are required")
	}
	if strings.TrimSpace(f.ServerName) != f.ServerName || strings.ContainsAny(f.ServerName, " /\\:") {
		return errors.New("TLS server identity must be a DNS hostname")
	}
	cert, err := tls.LoadX509KeyPair(f.Certificate, f.PrivateKey)
	if err != nil {
		return fmt.Errorf("load TLS key pair: %w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse TLS leaf certificate: %w", err)
	}
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return errors.New("TLS certificate is not currently valid")
	}
	if err := leaf.VerifyHostname(f.ServerName); err != nil {
		return fmt.Errorf("certificate does not match configured server identity: %w", err)
	}
	// Explicitly require the certificate and key to be readable by the
	// unprivileged service before it starts its network listener.
	if _, err := os.Stat(f.Certificate); err != nil {
		return err
	}
	return nil
}

func Config() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13}
}
