package main

import "os"

// Any partial intake configuration freezes issuance before startup is
// rejected by configuredEnrollment. Positive-policy and ordinary
// diagnostic configuration checks remain independent.
func enrollmentConfigured() bool {
	_, dsn := os.LookupEnv("ELONEAL_CLOSED_PILOT_ENROLL_DSN")
	_, epoch := os.LookupEnv("ELONEAL_CLOSED_PILOT_ENROLL_EPOCH")
	return dsn || epoch
}
