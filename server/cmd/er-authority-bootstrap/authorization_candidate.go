//go:build closed_pilot_candidate

package main

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/go-sql-driver/mysql"
	"elonealremote/server/internal/sessionauth"
	"elonealremote/server/internal/identity"
)

// Candidate source for independent review. Not deployment admission.
// Positive observations require the independent hostname, separate SQL
// credentials and a consumed protected startup permit. No fallback.
func configuredAuthorization(dir string, root *x509.Certificate, deployment [32]byte, discovery *independentDiscovery, routingDSN string,routingDB *sql.DB) (http.Handler, func(), error) {
	return configuredAuthorizationClock(context.Background(),dir,root,deployment,discovery,routingDSN,routingDB,nil)
}

// Uncalled candidate composition boundary. Requires the existing
// positive-policy configuration and gate; never downgrades to diagnostic.
func configuredTimedAuthorization(parent context.Context,dir string,root *x509.Certificate,deployment [32]byte,
	discovery *independentDiscovery,routingDSN string,routingDB *sql.DB,
	clock func()(time.Time,error))(http.Handler,func(),error){
	if parent==nil || parent.Err()!=nil || clock==nil{return nil,nil,errors.New("stage7 clock required")}
	if _,err:=clock();err!=nil{return nil,nil,errors.New("stage7 clock unavailable")}
	return configuredAuthorizationClock(parent,dir,root,deployment,discovery,routingDSN,routingDB,clock)
}
func configuredAuthorizationClock(parent context.Context,dir string, root *x509.Certificate, deployment [32]byte,
	discovery *independentDiscovery, routingDSN string,routingDB *sql.DB,
	clock func()(time.Time,error),attendedMode ...bool) (http.Handler, func(), error) {
	fail:=func()(http.Handler,func(),error){return nil,nil,errors.New("closed pilot authority startup denied")}
	if parent==nil || parent.Err()!=nil{return fail()}
	attended:=len(attendedMode)==1 && attendedMode[0]
	dsn:=os.Getenv("ELONEAL_CLOSED_PILOT_AUTHORITY_DSN")
	epochRaw:=os.Getenv("ELONEAL_CLOSED_PILOT_EPOCH")
	gateDir:=os.Getenv("ELONEAL_CLOSED_PILOT_GATE_DIR")
	if dsn=="" && epochRaw=="" && gateDir=="" {
		if clock!=nil{return fail()}
		h,err:=newDiagnosticAuthorization(root,deployment)
		return h,func(){},err
	}
	if discovery==nil || dsn=="" || (!attended && !filepath.IsAbs(gateDir)) {
		return fail()
	}
	epoch,err:=strconv.ParseUint(epochRaw,10,64)
	if err!=nil || epoch==0 || strconv.FormatUint(epoch,10)!=epochRaw {
		return fail()
	}
	// Distinct usernames/schema; actual least-privilege grants and OS
	// isolation must be verified by the administrator before admission.
	policyConfig,err:=mysql.ParseDSN(dsn)
	if err!=nil {return fail()}
	routingConfig,err:=mysql.ParseDSN(routingDSN)
	if err!=nil || policyConfig.User=="" || policyConfig.User==routingConfig.User ||
		policyConfig.DBName!="eloneal_authority" || policyConfig.MultiStatements ||
		policyConfig.AllowAllFiles || policyConfig.InterpolateParams ||
		policyConfig.AllowCleartextPasswords || len(policyConfig.Params)!=0 || routingDB==nil ||
		len(routingConfig.Params)!=0 || routingConfig.MultiStatements || routingConfig.InterpolateParams {
		return fail()
	}
	// The gate must be distinct from certificate storage.
	a,err:=filepath.Abs(dir)
	if err!=nil || (!attended && filepath.Clean(gateDir)==a) {return fail()}
	db,err:=sql.Open("mysql",dsn)
	if err!=nil {return fail()}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(5*time.Minute)
	success:=false
	defer func(){if !success {_=db.Close()}}()
	ctx,cancel:=context.WithTimeout(parent,5*time.Second)
	defer cancel()
	if err:=identity.CheckPeerPinReadProfile(ctx,routingDB);err!=nil{return fail()}
	if err:=sessionauth.CheckClosedPilotStore(ctx,db,sessionauth.Token(deployment),epoch);err!=nil {
		return fail()
	}
	if ctx.Err()!=nil{return fail()}
	veto:=func(ctx context.Context,c sessionauth.Context)error{
		return identity.CheckCurrentPeerPins(ctx,routingDB,root,deployment,c.Viewer.ID,c.Host.ID,[32]byte(c.Viewer.Leaf),[32]byte(c.Host.Leaf))
	}
	var authorizer *sessionauth.Authorizer
	if attended{
		authorizer,err=sessionauth.NewAttendedPolicy(db,sessionauth.Token(deployment),epoch,1024,veto)
	}else{
		gate,e:=sessionauth.ConsumePilotStartup(gateDir,sessionauth.Token(deployment),epoch)
		if e!=nil || ctx.Err()!=nil{return fail()}
		authorizer,err=sessionauth.NewClosedPilotPolicy(db,sessionauth.Token(deployment),epoch,gate,128,veto)
	}
	if err!=nil {return fail()}
	var h http.Handler
	if clock==nil{
		h,err=sessionauth.NewHTTPHandler(authorizer,root,sessionauth.Token(deployment))
	}else{
		h,err=sessionauth.NewTimedHTTPHandler(authorizer,root,sessionauth.Token(deployment),clock)
	}
	if err!=nil || ctx.Err()!=nil {return fail()}
	success=true
	return h,func(){_=db.Close()},nil
}

// All certificate mutations are frozen while positive pilot policy is
// configured. No provisioning handler is reachable in this process.
// Deployment must also exclude a parallel issuer and protect its CA key.
func freezeProvisioning()bool {
	for _,name:=range []string{"ELONEAL_CLOSED_PILOT_AUTHORITY_DSN","ELONEAL_CLOSED_PILOT_EPOCH","ELONEAL_CLOSED_PILOT_GATE_DIR"}{
		if _,ok:=os.LookupEnv(name);ok{return true}
	}
	return false
}
