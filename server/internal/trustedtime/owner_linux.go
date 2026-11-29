package trustedtime

import (
	"context"
	"crypto/ed25519"
	"net"
	"net/netip"
	"time"
)

// Only a future reviewed protected configuration owner may call this.
// The provenance context must be tied to actual approved chronyd,
// executable/loopback-monitor/config custody and administrator-approved upstreams.
// Closed-pilot policy permits the existing internal unauthenticated NTP.
// It is not obtained from chronyc tracking alone. Chrony is queried
// only on signed requests, not on a timer or Authority HTTP request.
func runChronyOwner(provenance context.Context,listener *net.TCPListener,
	bind,upstream netip.AddrPort,key ed25519.PrivateKey,deployment [32]byte,
	serveAuthority func(context.Context,func()(time.Time,error))(func()error,func(),error))error{
	if listener==nil{return errDenied}
	defer listener.Close()
	if provenance==nil || provenance.Err()!=nil || upstream.Port()!=123 ||
		!upstream.Addr().Is4() || upstream.Addr().IsUnspecified() ||
		upstream.Addr().IsLoopback() || upstream.Addr().IsMulticast(){return errDenied}
	src:=&chronyClock{health:provenance,approved:upstream.Addr()}
	return runOwner(provenance,listener,bind,key,deployment,src,serveAuthority)
}
