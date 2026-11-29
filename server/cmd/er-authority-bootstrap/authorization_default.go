//go:build !closed_pilot_candidate

package main

import (
	"crypto/x509"
	"database/sql"
	"net/http"
	"os"
	"errors"
)

// Ordinary releases cannot select a positive policy by configuration.
func configuredAuthorization(_ string, root *x509.Certificate, deployment [32]byte, _ *independentDiscovery, _ string,_ *sql.DB) (http.Handler, func(), error) {
	for _, name := range []string{"ELONEAL_CLOSED_PILOT_AUTHORITY_DSN", "ELONEAL_CLOSED_PILOT_EPOCH", "ELONEAL_CLOSED_PILOT_GATE_DIR"} {
		if _, ok := os.LookupEnv(name); ok {
			return nil, nil, errors.New("closed pilot configuration requires separately reviewed candidate build")
		}
	}
	h,err:=newDiagnosticAuthorization(root,deployment)
	return h,func(){},err
}

func freezeProvisioning()bool{return false}
