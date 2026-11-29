// er-authority-bootstrap initializes trust and serves automatic certificate
// provisioning. It does not grant remote sessions or implement live authority.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"elonealremote/server/internal/identity"
	"elonealremote/server/internal/sessionauth"
)

const maxFile = 64 << 10

type trustConfig struct {
	RelayOrigin        string `json:"relay_origin"`
	AuthorityOrigin    string `json:"authority_origin"`
	AuthorityHTTPSRoot string `json:"authority_https_root"`
	EndpointCA         string `json:"endpoint_ca"`
	DeploymentID       string `json:"deployment_id"`
}

func encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func decode32(s string) ([32]byte, error) {
	var out [32]byte
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != len(out) || encode(b) != s {
		return out, errors.New("invalid public key or deployment ID")
	}
	copy(out[:], b)
	return out, nil
}

func httpsOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") || net.ParseIP(u.Hostname()) != nil ||
		strings.HasSuffix(u.Hostname(), ".") {
		return nil, errors.New("HTTPS DNS origin required")
	}
	return u, nil
}

func writeNew(dir, name string, data []byte) error {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

func readProtected(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("protected regular file with mode 0600 required")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil || len(b) == 0 || len(b) > maxFile {
		return nil, errors.New("invalid protected file size")
	}
	return b, nil
}

func parseJSON(data []byte, out any) error {
	d := json.NewDecoder(strings.NewReader(string(data)))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

func newCA(name string, now time.Time) ([]byte, ed25519.PrivateKey, *x509.Certificate, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, nil, err
	}
	serial.Add(serial, big.NewInt(1))
	c := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(3*365*24*time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, pub, key)
	if err != nil {
		return nil, nil, nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	return der, key, parsed, err
}

// Generate two separate trust roots and an HTTPS server leaf, once.
// The HTTPS CA signing key is not persisted; the endpoint CA key is
// protected in the authority directory. No overwrite or automatic rotation.
func initialize(dir, relay, authority string) error {
	if _, err := httpsOrigin(relay); err != nil {
		return err
	}
	u, err := httpsOrigin(authority)
	if err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	endpointDER, endpointKey, _, err := newCA("EloneAl endpoint CA", now)
	if err != nil {
		return err
	}
	httpsDER, httpsKey, httpsCA, err := newCA("EloneAl authority HTTPS CA", now)
	if err != nil {
		return err
	}
	pub, serverKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	serial.Add(serial, big.NewInt(1))
	leaf := &x509.Certificate{
		SerialNumber: serial, NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(365*24*time.Hour), BasicConstraintsValid: true,
		DNSNames: []string{u.Hostname()}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, httpsCA, pub, httpsKey)
	if err != nil {
		return err
	}
	var deployment [32]byte
	if _, err := rand.Read(deployment[:]); err != nil {
		return err
	}
	conf, err := json.MarshalIndent(trustConfig{relay, authority, encode(httpsDER), encode(endpointDER), encode(deployment[:])}, "", "  ")
	if err != nil {
		return err
	}
	epPKCS8, err := x509.MarshalPKCS8PrivateKey(endpointKey)
	if err != nil {
		return err
	}
	httpsPKCS8, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		return err
	}
	for name, data := range map[string][]byte{
		"endpoint-ca-key.pk8": epPKCS8, "https-key.pk8": httpsPKCS8,
		"https-leaf.der": leafDER, "trusted-deployment.json": conf,
	} {
		if err := writeNew(dir, name, data); err != nil {
			return err
		}
	}
	return nil
}

// Network admission is owned by the external router/firewall. In particular,
// NAT and DHCP must not change the approved device identity.
func bootstrapHandler(ctx context.Context, handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ctx.Err() != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		handler.ServeHTTP(w, r)
	})
}

func loadKey(dir, name string) (ed25519.PrivateKey, error) {
	data, err := readProtected(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(data)
	if err != nil {
		return nil, err
	}
	key, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("invalid Ed25519 private key")
	}
	return key, nil
}

func serve(dir, listen string, product ...bool) error {
	productMode := len(product) == 1 && product[0]
	// Explicit private bind only, not wildcard/loopback/public.
	addr, err := netip.ParseAddrPort(listen)
	if err != nil || !addr.Addr().Is4() || !addr.Addr().IsPrivate() || addr.Port() == 0 {
		return errors.New("explicit private IPv4 listen address required")
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return errors.New("protected authority directory required")
	}
	data, err := readProtected(filepath.Join(dir, "trusted-deployment.json"))
	if err != nil {
		return err
	}
	var cfg trustConfig
	if err := parseJSON(data, &cfg); err != nil {
		return err
	}
	u, err := httpsOrigin(cfg.AuthorityOrigin)
	if err != nil {
		return err
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if port != strconv.Itoa(int(addr.Port())) {
		return errors.New("authority origin port does not match listener")
	}
	deployment, err := decode32(cfg.DeploymentID)
	if err != nil {
		return err
	}
	endpointDER, err := base64.RawURLEncoding.DecodeString(cfg.EndpointCA)
	if err != nil {
		return err
	}
	endpointKey, err := loadKey(dir, "endpoint-ca-key.pk8")
	if err != nil {
		return err
	}
	issuer, err := identity.NewTLSCertificateIssuer(endpointDER, endpointKey)
	if err != nil {
		return err
	}
	httpsLeaf, err := readProtected(filepath.Join(dir, "https-leaf.der"))
	if err != nil {
		return err
	}
	httpsKey, err := loadKey(dir, "https-key.pk8")
	if err != nil {
		return err
	}
	httpsRoot, err := base64.RawURLEncoding.DecodeString(cfg.AuthorityHTTPSRoot)
	if err != nil {
		return err
	}
	root, err := x509.ParseCertificate(httpsRoot)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	leaf, err := x509.ParseCertificate(httpsLeaf)
	if err != nil {
		return err
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: u.Hostname()}); err != nil {
		return err
	}
	leafKey, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || !leafKey.Equal(httpsKey.Public()) {
		return errors.New("HTTPS key mismatch")
	}
	dsn := os.Getenv("ELONEAL_MYSQL_DSN")
	if dsn == "" {
		return errors.New("ELONEAL_MYSQL_DSN required")
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return errors.New("database configuration invalid")
	}
	defer db.Close()
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(5 * time.Minute)
	checkCtx, checkCancel := context.WithTimeout(context.Background(), 5*time.Second)
	// The product uses the same dedicated certificate-issuance account as
	// the attended service when configured. Never create new CA material.
	provisionDB := db
	if productMode {
		if provisionDSN := os.Getenv("ELONEAL_TLS_PROVISIONING_DSN"); provisionDSN != "" {
			provisionDB, err = sql.Open("mysql", provisionDSN)
			if err != nil { return err }
			defer provisionDB.Close()
			provisionDB.SetMaxOpenConns(4)
			provisionDB.SetMaxIdleConns(2)
			provisionDB.SetConnMaxLifetime(5 * time.Minute)
		}
	}
	err = identity.CheckAutoTLSStore(checkCtx, provisionDB)
	checkCancel()
	if err != nil {
		return errors.New("certificate registry unavailable; apply migration 0003 and check database access")
	}
	p, err := identity.NewAutoTLSProvisioning(issuer, deployment, provisionDB)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	handler, err := identity.NewTLSProvisioningHandler(p, p.Active)
	if err != nil {
		return err
	}
	pins, err := identity.NewPeerPinsHandler(db, endpointDER, deployment)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("/v1/tls/pins", pins)
	if !productMode && (freezeProvisioning() || enrollmentConfigured()) {
		// The historical closed pilot cannot issue new endpoint certificates.
		mux.Handle("/",http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.WriteHeader(http.StatusForbidden)}))
	} else {
		// Product uses the existing certificate issuer and its SQL registry.
		mux.Handle("/", handler)
	}
	clientRoots := x509.NewCertPool()
	endpointRoot, err := x509.ParseCertificate(endpointDER)
	if err != nil {
		return err
	}
	clientRoots.AddCert(endpointRoot)
	discovery, err := loadIndependentDiscovery(dir, cfg, data)
	if err != nil {
		return err
	}
	if productMode {
		// The product uses current durable TLS registration and the attended
		// authorization policy. Do not pretend to have recorded a quarantined
		// closed-pilot installation: clients treat 404 as unsupported.
		mux.Handle(sessionauth.EnrollmentPath, http.NotFoundHandler())
		authorization, cleanup, err := productAuthorization(endpointRoot, deployment, dsn, db)
		if err != nil { return err }
		defer cleanup()
		mux.Handle(sessionauth.Path, authorization)
	} else {
		enrollment, closeEnrollment, err := configuredEnrollment(endpointRoot, deployment, discovery, dsn, db)
		if err != nil { return err }
		defer closeEnrollment()
		mux.Handle(sessionauth.EnrollmentPath, enrollment)
		authorization, closeAuthorization, err := configuredAuthorization(dir, endpointRoot, deployment, discovery, dsn, db)
		if err != nil { return err }
		defer closeAuthorization()
		mux.Handle(sessionauth.Path, authorization)
	}
	server := &http.Server{
		Addr:    listen,
		Handler: bootstrapHandler(ctx, discovery.wrap(mux)),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{{Certificate: [][]byte{httpsLeaf}, PrivateKey: httpsKey}},
			ClientAuth: tls.VerifyClientCertIfGiven,
			ClientCAs: clientRoots,
			SessionTicketsDisabled: true,
		},
		ReadHeaderTimeout: 5*time.Second, ReadTimeout: 10*time.Second,
		WriteTimeout: 10*time.Second, IdleTimeout: 15*time.Second,
		MaxHeaderBytes: 8<<10,
	}
	discovery.configure(server.TLSConfig)
	go func() {
		<-ctx.Done()
		_ = server.Close()
	}()
	if productMode {
		log.Printf("EloneAl product Authority on %s (issued endpoint certificates, attended session authorization)", listen)
	} else if freezeProvisioning() || enrollmentConfigured() {
		log.Printf("Closed pilot Authority on %s (certificate issuance frozen)", listen)
	} else {
		log.Printf("Automatic certificate provisioning on %s (private perimeter; no device IP allowlist or manual enrollment; certificates valid for 365 days)", listen)
	}
	err = server.ListenAndServeTLS("", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func main() {
	if len(os.Args)>1 && os.Args[1]=="--stage7-config"{stage7Entry(os.Args[1:]);return}
	mode := flag.String("mode", "", "init or serve")
	dir := flag.String("dir", "", "protected authority directory")
	relay := flag.String("relay", "", "relay HTTPS origin (init)")
	authority := flag.String("authority", "", "authority HTTPS origin (init)")
	listen := flag.String("listen", "", "private IPv4:port (serve)")
	flag.Parse()
	if *dir == "" {
		log.Fatal("authority directory required")
	}
	var err error
	switch *mode {
	case "init":
		err = initialize(*dir, *relay, *authority)
		if err == nil {
			fmt.Println("Created public trust configuration and protected CA material.")
		}
	case "serve":
		err = serve(*dir, *listen)
	case "product":
		err = serve(*dir, *listen, true)
	default:
		log.Fatal("use -mode init, serve or product")
	}
	if err != nil {
		log.Fatal(err)
	}
}
