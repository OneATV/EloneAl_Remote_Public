package main

import (
	"context"
	"crypto/x509"
	"net/http"

	"elonealremote/server/internal/sessionauth"
)

// The deployed provisioning service has no admitted positive session
// policy. The actual protocol boundary is available for denial-path
// diagnostics, but there is no positive authorization switch or fallback.
func newDiagnosticAuthorization(root *x509.Certificate, deployment [32]byte) (http.Handler, error) {
	a, err := sessionauth.New(func(context.Context, sessionauth.Context) (sessionauth.PolicyStamp, error) {
		return sessionauth.PolicyStamp{}, sessionauth.ErrDenied
	}, 16)
	if err != nil {
		return nil, err
	}
	return sessionauth.NewHTTPHandler(a, root, sessionauth.Token(deployment))
}
