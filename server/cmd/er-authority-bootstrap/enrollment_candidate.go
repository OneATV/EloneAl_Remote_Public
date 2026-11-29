//go:build closed_pilot_candidate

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

func configuredEnrollment(root *x509.Certificate, deployment [32]byte, discovery *independentDiscovery, routingDSN string, routingDB *sql.DB) (http.Handler,func(),error) {
	dsn, hasDSN := os.LookupEnv("ELONEAL_CLOSED_PILOT_ENROLL_DSN")
	raw, hasEpoch := os.LookupEnv("ELONEAL_CLOSED_PILOT_ENROLL_EPOCH")
	if !hasDSN && !hasEpoch { return http.NotFoundHandler(),func(){},nil }
	fail:=func()(http.Handler,func(),error){return nil,nil,errors.New("closed pilot enrollment configuration denied")}
	// Enrollment and positive policy are mutually exclusive. Check before
	// configuredAuthorization can consume a startup permit.
	if !hasDSN || !hasEpoch || discovery==nil || freezeProvisioning() || routingDB==nil { return fail() }
	epoch,err:=strconv.ParseUint(raw,10,64)
	if err!=nil || epoch==0 || strconv.FormatUint(epoch,10)!=raw { return fail() }
	cfg,err:=mysql.ParseDSN(dsn)
	if err!=nil || cfg.User=="" || cfg.DBName!="eloneal_authority" || cfg.MultiStatements || cfg.AllowAllFiles ||
		cfg.InterpolateParams || cfg.AllowCleartextPasswords || len(cfg.Params)!=0 { return fail() }
	routing,err:=mysql.ParseDSN(routingDSN)
	if err!=nil || cfg.User==routing.User || len(routing.Params)!=0 || routing.MultiStatements || routing.InterpolateParams { return fail() }
	db,err:=sql.Open("mysql",dsn)
	if err!=nil { return fail() }
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(5*time.Minute)
	ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
	defer cancel()
	if identity.CheckPeerPinReadProfile(ctx,routingDB)!=nil || sessionauth.CheckEnrollmentStore(ctx,db,sessionauth.Token(deployment),epoch)!=nil {
		db.Close()
		return fail()
	}
	h,err:=sessionauth.NewEnrollmentHandler(db,root,sessionauth.Token(deployment),epoch,func(ctx context.Context,id string,pin [32]byte)error{
		return identity.CheckEnrollmentPin(ctx,routingDB,root,deployment,id,pin)
	})
	if err!=nil { db.Close(); return fail() }
	return h,func(){_=db.Close()},nil
}
