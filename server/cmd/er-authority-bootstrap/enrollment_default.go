//go:build !closed_pilot_candidate

package main

import (
	"crypto/x509"
	"database/sql"
	"errors"
	"net/http"
	"os"
)

func configuredEnrollment(_ *x509.Certificate, _ [32]byte, _ *independentDiscovery, _ string, _ *sql.DB) (http.Handler,func(),error) {
	for _,name:=range []string{"ELONEAL_CLOSED_PILOT_ENROLL_DSN","ELONEAL_CLOSED_PILOT_ENROLL_EPOCH"} {
		if _,ok:=os.LookupEnv(name);ok { return nil,nil,errors.New("enrollment requires separately reviewed candidate build") }
	}
	return http.NotFoundHandler(),func(){},nil
}
