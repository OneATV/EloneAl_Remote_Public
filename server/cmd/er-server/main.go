package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"elonealremote/server/internal/httpapi"
	"elonealremote/server/internal/identity"
	"elonealremote/server/internal/presence"
	"elonealremote/server/internal/publicapi"
	"elonealremote/server/internal/quickregistry"
	"elonealremote/server/internal/transporttls"
)

func main() {
	if len(os.Args)>1 && os.Args[1]=="--stage7-config"{stage7Entry(os.Args[1:]);return}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	linkCtx, cancelLink := context.WithCancel(context.Background())
	defer cancelLink()
	dsn := os.Getenv("ELONEAL_MYSQL_DSN")
	serverID := os.Getenv("ELONEAL_SERVER_IDENTITY")
	if dsn == "" || serverID == "" {
		logger.Error("missing ELONEAL_MYSQL_DSN or ELONEAL_SERVER_IDENTITY")
		os.Exit(1)
	}

	db, err := sql.Open("mysql", dsn)
	if err != nil {
		logger.Error("database open failed; check configured DSN")
		os.Exit(1)
	}
	defer db.Close()
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(5 * time.Minute)

	pingCtx, cancelPing := context.WithTimeout(context.Background(), 5*time.Second)
	err = db.PingContext(pingCtx)
	cancelPing()
	if err != nil {
		logger.Error("database unavailable", "error", err)
		os.Exit(1)
	}

	store := &quickregistry.Store{DB: db}
	live := presence.New()
	registration, err := identity.NewService(store, serverID)
	if err != nil {
		logger.Error("registration setup failed", "error", err)
		os.Exit(1)
	}
	localServer := &http.Server{
		Addr:              "127.0.0.1:8080", // diagnostic + local registration only
		Handler:           httpapi.WithPresence(httpapi.NewHandlerWithRegistration(registration, db.PingContext), store.List, live),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	// TLS is opt-in until a real CA-signed certificate is installed.
	// Registration is disabled unless a locally configured pilot is enabled.
	tlsAddress := os.Getenv("ELONEAL_TLS_LISTEN_ADDR")
	var tlsServer *http.Server
	pilotIP := os.Getenv("ELONEAL_REGISTRATION_PILOT_IP")
	pilotSecondIP, hasPilotSecondIP := os.LookupEnv("ELONEAL_REGISTRATION_PILOT_SECOND_IP")
	pilotKey := os.Getenv("ELONEAL_REGISTRATION_PILOT_FINGERPRINT")
	linkPilot := os.Getenv("ELONEAL_CONNECTION_PILOT")
	consentMode := os.Getenv("ELONEAL_CONSENT_PILOT")
	privateSelfPeer, privateSelfConfigured := os.LookupEnv("ELONEAL_PRIVATE_SELF_ENROLLMENT_IP")
	// Router-enforced perimeter admission intentionally ignores ALL legacy
	// per-source address and fingerprint configuration. Security is still
	// enforced by TLS 1.3, Ed25519 PoP, active MySQL registration and consent.
	// This mode MUST be deployed only behind an external router/firewall.
	perimeterValue, perimeterConfigured := os.LookupEnv("ELONEAL_ROUTER_PERIMETER_PILOT")
	if perimeterConfigured && perimeterValue != "1" {
		logger.Error("ELONEAL_ROUTER_PERIMETER_PILOT must be 1 when configured")
		os.Exit(1)
	}
	perimeterEnabled := perimeterConfigured
	// New product control/data handler is explicitly opted in; it does not
	// inherit the Stage 7 finite-run pilot or its two-connection ceiling.
	productMode := os.Getenv("ELONEAL_PRODUCT_RELAY")
	if productMode != "" && productMode != "1" {
		logger.Error("ELONEAL_PRODUCT_RELAY must be 1 when configured")
		os.Exit(1)
	}
	if productMode == "1" && !perimeterEnabled {
		logger.Error("product relay requires the configured firewall perimeter")
		os.Exit(1)
	}
	var additionalKeys []string
	var pilotPeers []string
	connectionLimit := 2
	if perimeterEnabled {
		if productMode=="1" {
			if tlsAddress=="" {
				logger.Error("product mode requires a TLS 1.3 listener")
				os.Exit(1)
			}
		} else if err := validateRouterPerimeterConfig(tlsAddress, linkPilot, consentMode); err != nil {
			logger.Error("router-perimeter pilot config invalid", "error", err)
			os.Exit(1)
		}
	} else {
		if second, exists := os.LookupEnv("ELONEAL_REGISTRATION_PILOT_SECOND_FINGERPRINT"); exists {
			if pilotIP == "" || pilotKey == "" || tlsAddress == "" || linkPilot != "1" {
				logger.Error("second pilot identity requires the existing TLS registration and link pilot")
				os.Exit(1)
			}
			additionalKeys = append(additionalKeys, second)
		}
		if extra, exists := os.LookupEnv("ELONEAL_REGISTRATION_PILOT_ADDITIONAL_FINGERPRINTS"); exists {
			if pilotIP == "" || pilotKey == "" || tlsAddress == "" || linkPilot != "1" {
				logger.Error("additional identities require the existing TLS registration and link pilot")
				os.Exit(1)
			}
			if len(extra) > identity.MaxPilotKeys*65 {
				logger.Error("additional fingerprint configuration too large")
				os.Exit(1)
			}
			additionalKeys = append(additionalKeys, strings.Split(extra, ",")...)
		}
		connectionLimit = 1 + len(additionalKeys)
		if raw, exists := os.LookupEnv("ELONEAL_CONNECTION_PILOT_MAX_CONNECTIONS"); exists {
			value, err := strconv.Atoi(raw)
			if linkPilot != "1" || err != nil || value < 1 || value > connectionLimit {
				logger.Error("invalid pilot connection limit")
				os.Exit(1)
			}
			connectionLimit = value
		}
		if linkPilot != "" && (linkPilot != "1" || pilotIP == "" || pilotKey == "" || tlsAddress == "") {
			logger.Error("connection pilot requires value 1 and configured registration pilot")
			os.Exit(1)
		}
		if consentMode != "" && (consentMode != "1" || linkPilot != "1" || len(additionalKeys) != 1 || connectionLimit != 2) {
			logger.Error("consent pilot requires value 1, link pilot and exactly two approved keys and sockets")
			os.Exit(1)
		}
		if privateSelfConfigured && (privateSelfPeer == "" || !hasPilotSecondIP ||
			privateSelfPeer != pilotSecondIP || consentMode != "1" ||
			len(additionalKeys) != 1 || connectionLimit != 2) {
			logger.Error("private self-enrollment requires the configured second private source and restricted two-device consent pilot")
			os.Exit(1)
		}
		if (pilotIP == "") != (pilotKey == "") || (pilotIP != "" && tlsAddress == "") {
			logger.Error("registration pilot requires TLS address, source IP and approved fingerprint")
			os.Exit(1)
		}
		if hasPilotSecondIP && (pilotIP == "" || tlsAddress == "") {
			logger.Error("second pilot source requires existing TLS registration pilot")
			os.Exit(1)
		}
		pilotPeers = []string{pilotIP}
		if hasPilotSecondIP {
			pilotPeers = append(pilotPeers, pilotSecondIP)
		}
	}
	if tlsAddress != "" {
		if err := validateListenAddr(tlsAddress); err != nil {
			logger.Error("invalid TLS listen address", "error", err)
			os.Exit(1)
		}
		certs := transporttls.Files{
			Certificate: os.Getenv("ELONEAL_TLS_CERT_FILE"),
			PrivateKey:  os.Getenv("ELONEAL_TLS_KEY_FILE"),
			ServerName:  serverID,
		}
		if err := transporttls.Validate(certs, time.Now()); err != nil {
			logger.Error("TLS configuration invalid; refusing network listener", "error", err)
			os.Exit(1)
		}
		handler := publicapi.NewHandler(serverID, httpapi.Version)
		if perimeterEnabled && productMode == "1" {
			const maxProductDevices = 128
			// Use the existing durable registration store, authenticated
			// consent link, and one shared product SessionHub per process.
			// HTTP itself grants no VIEW or CONTROL capability.
			product, createErr := publicapi.NewProductRelayHandler(
				linkCtx, serverID, httpapi.Version,
				httpapi.NewHandlerWithRegistration(registration,nil),
				store.ActiveID, live, maxProductDevices)
			if createErr != nil {
				logger.Error("product relay initialization failed", "error", createErr)
				os.Exit(1)
			}
			handler=product
			logger.Info("product control and encrypted data routes enabled behind firewall",
				"max_online_devices",maxProductDevices,
				"e2e_media_client_connected",false)
		} else if perimeterEnabled {
			const maxDevices = 32 // bounded single-process diagnostic enrollment
			limited := quickregistry.NewLimitedEnrollmentStore(store, maxDevices)
			enrollmentService, newErr := identity.NewService(limited, serverID)
			if newErr != nil {
				logger.Error("router-perimeter registration setup failed", "error", newErr)
				os.Exit(1)
			}
			link, newErr := publicapi.NewLinkHandlerWithConsentPerimeter(linkCtx,
				serverID, store.ActiveID, live, maxDevices)
			if newErr != nil {
				logger.Error("router-perimeter link setup failed", "error", newErr)
				os.Exit(1)
			}
			handler, newErr = publicapi.NewPerimeterPilotHandler(serverID, httpapi.Version,
				httpapi.NewHandlerWithRegistration(enrollmentService, nil), link)
			if newErr != nil {
				logger.Error("router-perimeter routes failed", "error", newErr)
				os.Exit(1)
			}
			logger.Warn("router-perimeter pilot enabled: NO SERVER-SIDE SOURCE IP FILTER; firewall MUST enforce access; no WAN",
				"max_total_devices", maxDevices, "max_connections", 2, "remote_access_enabled", false)
		} else if pilotIP != "" {
			pilot, err := identity.NewPilotService(&quickregistry.Store{DB: db}, serverID, pilotKey, additionalKeys...)
			if err != nil {
				logger.Error("pilot identity setup failed", "error", err)
				os.Exit(1)
			}
			var link http.Handler
			if linkPilot == "1" {
				link, err = publicapi.NewLinkHandlerWithConsentTrustedPeer(linkCtx, serverID, pilotKey, store.ActiveID, live, connectionLimit, consentMode == "1", privateSelfPeer, additionalKeys...)
				if err != nil {
					logger.Error("connection pilot setup failed", "error", err)
					os.Exit(1)
				}
				logger.Info("restricted device link pilot enabled", "max_connections", connectionLimit)
				if consentMode == "1" {
					logger.Info("restricted diagnostic consent pilot enabled; remote access disabled")
				}
			}
			var trustedEnrollment http.Handler
			if privateSelfConfigured {
				limited := quickregistry.NewLimitedEnrollmentStore(store, 4)
				trustedService, createErr := identity.NewService(limited, serverID)
				if createErr != nil {
					logger.Error("private enrollment setup failed", "error", createErr)
					os.Exit(1)
				}
				trustedEnrollment = httpapi.NewHandlerWithRegistration(trustedService, nil)
				logger.Info("private self-enrollment pilot enabled; WAN forbidden", "peer", privateSelfPeer, "max_total_devices", 4)
			}
			handler, err = publicapi.NewPilotHandlerWithLinkPeersTrustedSource(serverID, httpapi.Version, pilotPeers,
				httpapi.NewHandlerWithRegistration(pilot, nil), link, privateSelfPeer, trustedEnrollment)
			if err != nil {
				logger.Error("pilot peer setup failed", "error", err)
				os.Exit(1)
			}
			logger.Info("restricted registration pilot enabled", "peers", pilotPeers, "approved_keys", 1+len(additionalKeys))
		}
		if path := os.Getenv("ELONEAL_TRUST_CONFIG_FILE"); path != "" {
			if !perimeterEnabled {
				logger.Error("deployment discovery requires perimeter mode")
				os.Exit(1)
			}
			discovery, err := publicapi.WithDeploymentDiscovery(handler, path, serverID)
			if err != nil {
				logger.Error("invalid public deployment configuration", "error", err)
				os.Exit(1)
			}
			handler = discovery
		}
		tlsServer = &http.Server{
			Addr:              tlsAddress,
			Handler:           handler,
			TLSConfig:         transporttls.Config(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       15 * time.Second,
			MaxHeaderBytes:    8 << 10,
		}
		if productMode == "1" {
			logger.Info("TLS product control/data endpoints configured; endpoint E2E permissions remain mandatory",
				"addr",tlsAddress,"server_identity",serverID)
		} else {
			logger.Info("TLS diagnostic hello configured; remote access disabled", "addr", tlsAddress, "server_identity", serverID)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 2)
	go func() {
		if err := localServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("local HTTP listener: %w", err)
		}
	}()
	if tlsServer != nil {
		certFile := os.Getenv("ELONEAL_TLS_CERT_FILE")
		keyFile := os.Getenv("ELONEAL_TLS_KEY_FILE")
		go func() {
			if err := tlsServer.ListenAndServeTLS(certFile, keyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("TLS listener: %w", err)
			}
		}()
	}

	logger.Info("EloneAl Remote diagnostic server running; remote access disabled",
		"local_addr", localServer.Addr, "tls_enabled", tlsServer != nil)
	failed := false
	select {
	case <-ctx.Done():
	case err := <-errCh:
		logger.Error("listener error", "error", err)
		failed = true
	}
	cancelLink()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if tlsServer != nil {
		if err := tlsServer.Shutdown(shutdownCtx); err != nil {
			logger.Error("TLS shutdown error", "error", err)
		}
	}
	if err := localServer.Shutdown(shutdownCtx); err != nil {
		logger.Error("local shutdown error", "error", err)
	}
	if failed {
		os.Exit(1)
	}
}

// Reject wildcards and hostname binds. Binding to an explicit interface is
// required so accidental all-interface exposure cannot occur.
func validateListenAddr(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() || port == "" {
		return errors.New("use an explicit non-wildcard numeric IP and port")
	}
	return nil
}

func validateRouterPerimeterConfig(tlsAddress, linkPilot, consentMode string) error {
	if tlsAddress == "" || linkPilot != "1" || consentMode != "1" {
		return errors.New("requires explicit TLS listener, ELONEAL_CONNECTION_PILOT=1 and ELONEAL_CONSENT_PILOT=1")
	}
	return nil
}
