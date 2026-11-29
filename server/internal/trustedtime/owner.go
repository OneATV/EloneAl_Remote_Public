package trustedtime

import (
	"context"
	"crypto/ed25519"
	"net"
	"net/netip"
	"time"
)

// Authority uses the correctly synchronized server OS clock as an
// operating prerequisite. No chronyc query, timer, cache refresh or
// claim of independently measured continuing accuracy here.
func authorityClock(ctx context.Context) func()(time.Time,error) {
	return func()(time.Time,error){
		if ctx==nil || ctx.Err()!=nil{return time.Time{},errDenied}
		now:=time.Now()
		if ctx.Err()!=nil{return time.Time{},errDenied}
		return now,nil
	}
}

// Source-only coordinator. Each valid signed-time exchange samples
// its source once inside signer.reply. Ordinary Authority operations
// use the OS clock; chronyd manages synchronization itself.
// Caller owns verified provenance/key, prebound private listener and
// Authority cancellation/close/join. No executable entry or retries.
func runOwner(ctx context.Context,listener *net.TCPListener,approved netip.AddrPort,
	key ed25519.PrivateKey,deployment [32]byte,src source,
	serveAuthority func(context.Context,func()(time.Time,error))(func()error,func(),error))error{
	if listener==nil{return errDenied}
	defer listener.Close()
	if ctx==nil || ctx.Err()!=nil || src==nil || serveAuthority==nil ||
		!approved.IsValid() || approved.Port()==0 || !approved.Addr().Is4() ||
		!approved.Addr().IsPrivate(){return errDenied}
	local,ok:=listener.Addr().(*net.TCPAddr)
	if !ok{return errDenied}
	bound:=local.AddrPort()
	if netip.AddrPortFrom(bound.Addr().Unmap(),bound.Port())!=approved{return errDenied}
	run,cancel:=context.WithCancel(ctx)
	defer cancel()
	s,err:=newSigner(key,deployment,src)
	if err!=nil{return err}
	defer clear(s.key)
	// Prepare all Authority dependencies before admitting any signed
	// time traffic. Preparation owns cleanup on failure.
	start,cleanup,err:=serveAuthority(run,authorityClock(run))
	if cleanup!=nil{defer func(){cancel();cleanup()}()}
	if err!=nil{return err}
	if start==nil || cleanup==nil || run.Err()!=nil{return errDenied}
	results:=make(chan error,2)
	go func(){results<-serve(run,listener,approved,s)}()
	go func(){results<-start()}()
	first:=<-results
	cancel()
	second:=<-results
	if first!=nil{return first}
	return second
}
