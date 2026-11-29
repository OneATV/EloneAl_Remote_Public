//go:build linux && closed_pilot_candidate

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"elonealremote/server/internal/identity"
	"elonealremote/server/internal/sessionauth"
)

// Uncalled candidate. The trusted deployment owner supplies the
// independently approved descriptor hash, TLS keys and chrony provenance,
// and two already-bound private listeners. No flags or default entry.
type stage7ServerInputs struct {
	dir string
	authority netip.AddrPort
	descriptor [32]byte
	time stage7TimeConfig
}

func exactListener(l *net.TCPListener,addr netip.AddrPort)bool{
	if l==nil || !addr.IsValid() || !addr.Addr().Is4() ||
		!addr.Addr().IsPrivate() || addr.Port()==0{return false}
	a,ok:=l.Addr().(*net.TCPAddr)
	if !ok{return false}
	b:=a.AddrPort()
	return netip.AddrPortFrom(b.Addr().Unmap(),b.Port())==addr
}

// Stop admission under the same lock as Add, then drain already
// admitted HTTP handlers before closing their database resources.
type stage7HTTPDrain struct{
	mu sync.Mutex
	closed bool
	active sync.WaitGroup
	next http.Handler
}
func (d *stage7HTTPDrain) ServeHTTP(w http.ResponseWriter,r *http.Request){
	d.mu.Lock()
	if d.closed || r.Context().Err()!=nil{
		d.mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	d.active.Add(1)
	d.mu.Unlock()
	defer d.active.Done()
	d.next.ServeHTTP(w,r)
}
func (d *stage7HTTPDrain) closeAdmission(){
	d.mu.Lock()
	d.closed=true
	d.mu.Unlock()
}
func stage7ServeHTTP(ctx context.Context,l *net.TCPListener,s *http.Server,d *stage7HTTPDrain)error{
	// Both normal exit and cancellation close admission first.
	// Join the shutdown callback before draining; never claim a
	// fixed upper bound on a blocked handler or DB driver.
	if ctx.Err()!=nil{
		d.closeAdmission()
		_ = l.Close()
		return ctx.Err()
	}
	done:=make(chan struct{})
	stop:=context.AfterFunc(ctx,func(){
		defer close(done)
		d.closeAdmission()
		_ = s.Close()
		_ = l.Close()
	})
	err:=s.ServeTLS(l,"","")
	d.closeAdmission()
	_ = s.Close()
	_ = l.Close()
	if !stop(){<-done}
	d.active.Wait()
	if errors.Is(err,http.ErrServerClosed) && ctx.Err()!=nil{return nil}
	return err
}

// Match the actual loaded Authority and discovery certificate keys
// against the separate time key. The relay key list still requires
// independent administrative verification.
func stage7DistinctTimeKey(expected [32]byte,certs ...*x509.Certificate)bool{
	if expected==([32]byte{}) || len(certs)==0{return false}
	for _,cert:=range certs{
		if cert==nil{return false}
		if key,ok:=cert.PublicKey.(ed25519.PublicKey);ok{
			if len(key)!=32 || key.Equal(ed25519.PublicKey(expected[:])){return false}
		}
	}
	return true
}

// Attended service: independently held CA issues only to active registrations
// that prove possession of both keys. No enrollment is a session permission.
func composeStage7Server(ctx context.Context,in stage7ServerInputs,
	authority,timeListener *net.TCPListener)error{
	if authority!=nil{defer authority.Close()}
	if timeListener!=nil{defer timeListener.Close()}
	if ctx==nil || ctx.Err()!=nil || authority==timeListener ||
		!exactListener(authority,in.authority) || !exactListener(timeListener,in.time.bind) ||
		in.descriptor==([32]byte{}) || !freezeProvisioning() || enrollmentConfigured() ||
		!filepath.IsAbs(in.dir) || filepath.Clean(in.dir)!=in.dir{return errStage7Time}
	st,err:=os.Lstat(in.dir)
	if err!=nil || !st.IsDir() || st.Mode().Perm()!=0700{return errStage7Time}
	// Single service owner, automatically released by the OS on exit.
	owner,err:=os.OpenFile(filepath.Join(in.dir,"attended-service.lock"),os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW,0600)
	if err!=nil{return errStage7Time}
	defer owner.Close()
	if info,e:=owner.Stat();e!=nil || !info.Mode().IsRegular() || info.Mode().Perm()!=0600{return errStage7Time}
	if syscall.Flock(int(owner.Fd()),syscall.LOCK_EX|syscall.LOCK_NB)!=nil{return errStage7Time}
	raw,err:=readProtected(filepath.Join(in.dir,"trusted-deployment.json"))
	if err!=nil || sha256.Sum256(raw)!=in.descriptor{return errStage7Time}
	var cfg trustConfig
	if parseJSON(raw,&cfg)!=nil{return errStage7Time}
	u,err:=httpsOrigin(cfg.AuthorityOrigin)
	if err!=nil || u.Port()!=strconv.Itoa(int(in.authority.Port())){return errStage7Time}
	deployment,err:=decode32(cfg.DeploymentID)
	if err!=nil{return errStage7Time}
	startup,err:=prepareStage7Time(in.dir,in.time,in.authority,deployment)
	if err!=nil{return err}
	defer startup.retire()
	endpointDER,err:=base64.RawURLEncoding.DecodeString(cfg.EndpointCA)
	if err!=nil{return errStage7Time}
	endpoint,err:=x509.ParseCertificate(endpointDER)
	if err!=nil || !endpoint.IsCA{return errStage7Time}
	rootDER,err:=base64.RawURLEncoding.DecodeString(cfg.AuthorityHTTPSRoot)
	if err!=nil{return errStage7Time}
	root,err:=x509.ParseCertificate(rootDER)
	if err!=nil || !root.IsCA{return errStage7Time}
	leafDER,err:=readProtected(filepath.Join(in.dir,"https-leaf.der"))
	if err!=nil{return errStage7Time}
	leaf,err:=x509.ParseCertificate(leafDER)
	if err!=nil{return errStage7Time}
	roots:=x509.NewCertPool()
	roots.AddCert(root)
	if _,err=leaf.Verify(x509.VerifyOptions{Roots:roots,DNSName:u.Hostname()});err!=nil{return errStage7Time}
	key,err:=loadKey(in.dir,"https-key.pk8")
	if err!=nil{return errStage7Time}
	// crypto/tls owns references to this key. http.Server.Close
	// does not prove all internal handshake goroutines have joined.
	// Do not mutate the shared key slice while TLS may still read it.
	pub,ok:=leaf.PublicKey.(ed25519.PublicKey)
	if !ok || !pub.Equal(key.Public()){return errStage7Time}
	discovery,err:=loadIndependentDiscovery(in.dir,cfg,raw)
	if err!=nil || discovery==nil{return errStage7Time}
	if !stage7DistinctTimeKey(in.time.public,endpoint,root,leaf,discovery.cert.Leaf){return errStage7Time}
	for _,der:=range discovery.cert.Certificate{
		cert,err:=x509.ParseCertificate(der)
		if err!=nil || !stage7DistinctTimeKey(in.time.public,cert){return errStage7Time}
	}
	dsn:=os.Getenv("ELONEAL_MYSQL_DSN")
	if dsn==""{return errStage7Time}
	db,err:=sql.Open("mysql",dsn)
	if err!=nil{return errStage7Time}
	defer db.Close()
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(5*time.Minute)
	check,cancel:=context.WithTimeout(ctx,5*time.Second)
	err=identity.CheckPeerPinReadProfile(check,db)
	cancel()
	if err!=nil{return errStage7Time}
	pins,err:=identity.NewPeerPinsHandler(db,endpointDER,deployment)
	if err!=nil{return errStage7Time}
	endpointKey,err:=loadKey(in.dir,"endpoint-ca-key.pk8")
	if err!=nil{return errStage7Time}
	issuer,err:=identity.NewTLSCertificateIssuer(endpointDER,endpointKey)
	if err!=nil{return err}
	// A separate least-privilege issuance DSN may be configured once for the service.
	provisionDB:=db
	if provisionDSN:=os.Getenv("ELONEAL_TLS_PROVISIONING_DSN");provisionDSN!=""{
		provisionDB,err=sql.Open("mysql",provisionDSN)
		if err!=nil{return err}
		defer provisionDB.Close()
		provisionDB.SetMaxOpenConns(4)
	}
	checkProvision,stopProvision:=context.WithTimeout(ctx,5*time.Second)
	err=identity.CheckAutoTLSStore(checkProvision,provisionDB)
	stopProvision()
	if err!=nil{return err}
	provisioner,err:=identity.NewAutoTLSProvisioning(issuer,deployment,provisionDB)
	if err!=nil{return err}
	provisioning,err:=identity.NewTLSProvisioningHandler(provisioner,provisioner.Active)
	if err!=nil{return err}
	clientRoots:=x509.NewCertPool()
	clientRoots.AddCert(endpoint)
	return startup.run(ctx,timeListener,func(run context.Context,clock func()(time.Time,error))(func()error,func(),error){
		// No per-start permit. The service lock and durable request history
		// remain; the attended policy uses actual CA-backed current pins.
		auth,cleanup,err:=configuredAuthorizationClock(run,in.dir,endpoint,deployment,discovery,dsn,db,clock,true)
		if err!=nil{return nil,nil,err}
		mux:=http.NewServeMux()
		mux.Handle("/v1/tls/pins",pins)
		mux.Handle("/v1/tls/challenge",provisioning)
		mux.Handle("/v1/tls/complete",provisioning)
		mux.Handle(sessionauth.Path,auth)
		mux.Handle("/",http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
			w.WriteHeader(http.StatusForbidden)
		}))
		drain:=&stage7HTTPDrain{next:bootstrapHandler(run,discovery.wrap(mux))}
		server:=&http.Server{
			Addr:in.authority.String(),Handler:drain,
			BaseContext:func(net.Listener)context.Context{return run},
			TLSConfig:&tls.Config{
				MinVersion:tls.VersionTLS13,MaxVersion:tls.VersionTLS13,
				Certificates:[]tls.Certificate{{Certificate:[][]byte{leafDER},PrivateKey:key}},
				ClientAuth:tls.VerifyClientCertIfGiven,ClientCAs:clientRoots,
				SessionTicketsDisabled:true,
			},
			ReadHeaderTimeout:5*time.Second,ReadTimeout:10*time.Second,
			WriteTimeout:10*time.Second,IdleTimeout:15*time.Second,MaxHeaderBytes:8<<10,
		}
		discovery.configure(server.TLSConfig)
		return func()error{return stage7ServeHTTP(run,authority,server,drain)},cleanup,nil
	})
}
