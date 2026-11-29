//go:build linux && stage7_adapter_candidate

package publicapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"elonealremote/server/internal/presence"
	"elonealremote/server/internal/relaybuffer/stage7adapter"
)

var errStage7Relay = errors.New("stage7 relay composition denied")

// Owner-supplied inputs, not HTTP metadata. The caller must establish
// trusted firewall perimeter, certificate provenance and operational
// admission before calling. This source has no executable caller.
type Stage7RelayInputs struct {
	Bind netip.AddrPort
	Server, Host, Version string
	Certificate tls.Certificate
	Enrollment http.Handler
	Lookup ActiveLookup
	Registry *presence.Registry
	MaxKnown int
	RunUntil time.Time
	Discovery func(http.Handler)(http.Handler,error)
}

func stage7RelayBind(l *net.TCPListener, bind netip.AddrPort) bool {
	if l==nil || !bind.IsValid() || !bind.Addr().Is4() ||
		!bind.Addr().IsPrivate() || bind.Port()==0{return false}
	actual,ok:=l.Addr().(*net.TCPAddr)
	if !ok{return false}
	a:=actual.AddrPort()
	return netip.AddrPortFrom(a.Addr().Unmap(),a.Port())==bind
}

func stage7RelayTLS(in Stage7RelayInputs, now time.Time)(*tls.Config,error){
	if !in.Bind.IsValid() || in.Bind.Port()==0 || in.Server=="" ||
		strings.ToLower(in.Server)!=in.Server || strings.TrimSpace(in.Server)!=in.Server ||
		strings.ContainsAny(in.Server," /\\:") || strings.HasSuffix(in.Server,".") ||
		net.ParseIP(in.Server)!=nil || in.Host!=net.JoinHostPort(in.Server,strconv.Itoa(int(in.Bind.Port()))) ||
		len(in.Certificate.Certificate)==0 || in.Certificate.PrivateKey==nil{
		return nil,errStage7Relay
	}
	leaf,err:=x509.ParseCertificate(in.Certificate.Certificate[0])
	if err!=nil || leaf.IsCA || leaf.VerifyHostname(in.Server)!=nil ||
		now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter){return nil,errStage7Relay}
	// Certificate/key provenance and ownership belong to the caller.
	// Disable resumption and HTTP/2; the guarded upgrade is HTTP/1.1.
	return &tls.Config{
		MinVersion:tls.VersionTLS13,MaxVersion:tls.VersionTLS13,
		Certificates:[]tls.Certificate{in.Certificate},
		SessionTicketsDisabled:true,NextProtos:[]string{"http/1.1"},
	},nil
}

// Handler retirement includes hijacked sockets: their original
// ServeHTTP call does not finish until the adapter's workers join.
// Do not wrap ResponseWriter: the underlying Hijacker must survive.
type stage7RelayDrain struct{
	mu sync.Mutex
	closed bool
	active sync.WaitGroup
	next http.Handler
}
func (d *stage7RelayDrain) ServeHTTP(w http.ResponseWriter,r *http.Request){
	d.mu.Lock()
	if d.closed || r.Context().Err()!=nil{
		d.mu.Unlock()
		if owner,ok:=stage7adapter.CandidateOwner(r);ok{_=owner.Close();return}
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	d.active.Add(1)
	d.mu.Unlock()
	defer d.active.Done()
	d.next.ServeHTTP(w,r)
}
func(d *stage7RelayDrain) closeAdmission(){
	d.mu.Lock()
	d.closed=true
	d.mu.Unlock()
}

// Finite-run composition only. No listener creation, CLI registration,
// automatic enable, signal handler, service changes or real-key loading.
// Takes ownership of the supplied private listener even on failure.
// Caller owns DB lifetime until this returns. Parent cancellation is
// complete listener shutdown; probe expiry alone retires only v2.
func ServeStage7Relay(ctx context.Context,l *net.TCPListener,in Stage7RelayInputs)error{
	if l==nil{return errStage7Relay}
	defer l.Close()
	if ctx==nil || ctx.Err()!=nil || !stage7RelayBind(l,in.Bind){return errStage7Relay}
	config,err:=stage7RelayTLS(in,time.Now())
	if err!=nil{return err}
	run,cancel:=context.WithCancel(ctx)
	defer cancel()
	capacity:=8
	if in.MaxKnown==0{capacity=128}
	guarded,err:=stage7adapter.WrapCandidateListenerCapacity(l,capacity)
	if err!=nil{return err}
	defer guarded.Close()
	dispatcher,err:=newProbeDispatcher(run,in.Server,in.Host,in.Version,in.Enrollment,
		in.Lookup,in.Registry,in.MaxKnown,in.RunUntil,in.Discovery)
	if err!=nil{return err}
	drain:=&stage7RelayDrain{next:dispatcher}
	server:=&http.Server{
		Addr:in.Bind.String(),Handler:drain,TLSConfig:config,
		BaseContext:func(net.Listener)context.Context{return run},
		ConnContext:stage7adapter.CandidateConnContext,
		TLSNextProto:map[string]func(*http.Server,*tls.Conn,http.Handler){},
		ReadHeaderTimeout:5*time.Second,ReadTimeout:10*time.Second,
		WriteTimeout:10*time.Second,IdleTimeout:15*time.Second,MaxHeaderBytes:8<<10,
	}
	// Independent raw closure precedes any wait on routing/DB locks.
	// The dispatcher owns a separate maintenance worker; no detached
	// workers after normal return. Do not claim a fixed join deadline.
	maintained:=make(chan struct{})
	go func(){defer close(maintained);dispatcher.maintain()}()
	shutdown:=func(){
		drain.closeAdmission()
		_=guarded.Close()
		_=server.Close()
	}
	done:=make(chan struct{})
	stop:=context.AfterFunc(run,func(){defer close(done);shutdown()})
	err=server.ServeTLS(guarded,"","")
	cancel()
	shutdown()
	if !stop(){<-done}
	<-maintained
	drain.active.Wait()
	if ctx.Err()!=nil && (errors.Is(err,http.ErrServerClosed) || errors.Is(err,net.ErrClosed)){return nil}
	return err
}
