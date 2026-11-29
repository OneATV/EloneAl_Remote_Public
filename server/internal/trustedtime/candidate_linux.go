//go:build linux && closed_pilot_candidate

package trustedtime

import (
	"context"
	"crypto/ed25519"
	"net"
	"net/netip"
	"time"
)

// Candidate composition boundary, not an executable entry. The caller
// must own protected configuration, distinct time key, verified chrony
// provenance and explicit network admission. No implicit listener bind.
func RunChronyCandidate(ctx context.Context,listener *net.TCPListener,
	bind,upstream netip.AddrPort,key ed25519.PrivateKey,deployment [32]byte,
	authority func(context.Context,func()(time.Time,error))(func()error,func(),error))error{
	return runChronyOwner(ctx,listener,bind,upstream,key,deployment,authority)
}
