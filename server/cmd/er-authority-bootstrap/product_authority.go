package main

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/go-sql-driver/mysql"
	"elonealremote/server/internal/identity"
	"elonealremote/server/internal/sessionauth"
)

// productAuthorization uses the existing independently owned Authority
// database, current issued endpoint certificates and durable request claims.
// Unlike the Stage 7 entry, it needs no diagnostic command channel, time
// sidecar, startup permit, or Stage 7 JSON descriptor.
func productAuthorization(root *x509.Certificate, deployment [32]byte,
	routingDSN string, routingDB *sql.DB) (http.Handler, func(), error) {
	deny := func() (http.Handler, func(), error) {
		return nil, nil, errors.New("product Authority configuration denied")
	}
	if root == nil || routingDB == nil || deployment == ([32]byte{}) {
		return deny()
	}

	// Existing deployments can retain their independent Authority SQL account
	// and epoch during the in-place switch from the attended pilot. The new
	// names take precedence and must be supplied together if used.
	dsn, dsnSet := os.LookupEnv("ELONEAL_PRODUCT_AUTHORITY_DSN")
	rawEpoch, epochSet := os.LookupEnv("ELONEAL_PRODUCT_AUTHORITY_EPOCH")
	if dsnSet != epochSet {
		return deny()
	}
	if !dsnSet {
		dsn = os.Getenv("ELONEAL_CLOSED_PILOT_AUTHORITY_DSN")
		rawEpoch = os.Getenv("ELONEAL_CLOSED_PILOT_EPOCH")
	}
	epoch, err := strconv.ParseUint(rawEpoch, 10, 64)
	if dsn == "" || err != nil || epoch == 0 || strconv.FormatUint(epoch, 10) != rawEpoch {
		return deny()
	}
	policy, err := mysql.ParseDSN(dsn)
	if err != nil || policy.User == "" || policy.DBName != "eloneal_authority" ||
		policy.MultiStatements || policy.AllowAllFiles || policy.InterpolateParams ||
		policy.AllowCleartextPasswords || len(policy.Params) != 0 {
		return deny()
	}
	routing, err := mysql.ParseDSN(routingDSN)
	if err != nil || routing.User == policy.User ||
		routing.MultiStatements || routing.InterpolateParams || len(routing.Params) != 0 {
		return deny()
	}

	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return deny()
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(5 * time.Minute)
	cleanup := func() { _ = db.Close() }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if identity.CheckPeerPinReadProfile(ctx, routingDB) != nil ||
		sessionauth.CheckClosedPilotStore(ctx, db, sessionauth.Token(deployment), epoch) != nil ||
		ctx.Err() != nil {
		cleanup()
		return deny()
	}
	// An issued certificate is only an identity. Current routing/pin
	// eligibility and the Authority SQL policy must both allow every join
	// and renewal. The relay separately requires explicit user consent.
	veto := func(ctx context.Context, c sessionauth.Context) error {
		return identity.CheckCurrentPeerPins(ctx, routingDB, root, deployment,
			c.Viewer.ID, c.Host.ID, [32]byte(c.Viewer.Leaf), [32]byte(c.Host.Leaf))
	}
	authorizer, err := sessionauth.NewAttendedPolicy(db, sessionauth.Token(deployment), epoch, 1024, veto)
	if err != nil {
		cleanup()
		return deny()
	}
	// Trust the host's synchronized clock, never a client's Date header.
	handler, err := sessionauth.NewTimedHTTPHandler(authorizer, root,
		sessionauth.Token(deployment), func() (time.Time, error) { return time.Now().UTC(), nil })
	if err != nil {
		cleanup()
		return deny()
	}
	return handler, cleanup, nil
}
