package sessionauth

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
)

// PilotStartupGate consumes a single administrator-provisioned startup
// authorization before positive policy can be constructed. The marker is
// never removed by the runtime, including on clean shutdown. After any
// restart, an administrator must reconcile state and explicitly retire
// the marker offline. The trusted host/administrator is part of the pilot
// threat model; this is not protection against whole-host rollback.
type PilotStartupGate struct {
	deployment Token
	epoch uint64
	used atomic.Bool
}

const pilotPermitName = "closed-pilot-start.permit"
const pilotConsumedName = "closed-pilot-start.consumed"
const pilotMagic = "ELONEAL-CLOSED-PILOT/1\x00"

// ConsumePilotStartup requires an independently protected local directory
// and a permit containing an exact deployment/epoch tuple. No permission
// can come from the SQL snapshot or the routing process. Do not call from
// the current deny-only service. The trusted admin must own permission to
// provision/reset the directory; the authority user may create the marker.
func ConsumePilotStartup(dir string, deployment Token, epoch uint64) (*PilotStartupGate, error) {
	if !filepath.IsAbs(dir) || !nonzero(deployment) || epoch == 0 {
		return nil, ErrDenied
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, ErrDenied
	}
	expected := make([]byte, len(pilotMagic)+40)
	copy(expected,pilotMagic)
	copy(expected[len(pilotMagic):],deployment[:])
	binary.BigEndian.PutUint64(expected[len(pilotMagic)+32:],epoch)
	path := filepath.Join(dir,pilotPermitName)
	info,err = os.Lstat(path)
	if err!=nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077!=0 || info.Size()!=int64(len(expected)) {
		return nil,ErrDenied
	}
	b,err:=os.ReadFile(path)
	if err!=nil || string(b)!=string(expected) {
		return nil,ErrDenied
	}
	// Exclusive creation is both a single-owner guard and a persistent
	// startup-consumed marker. Any incomplete/uncertain write still denies
	// future startup. Never truncate, retry or unlink it here.
	f,err:=os.OpenFile(filepath.Join(dir,pilotConsumedName),os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
	if err!=nil {return nil,ErrDenied}
	_,writeErr:=f.Write(expected)
	syncErr:=f.Sync()
	closeErr:=f.Close()
	if errors.Join(writeErr,syncErr,closeErr)!=nil {
		return nil,ErrDenied
	}
	d,err:=os.Open(dir)
	if err!=nil {return nil,ErrDenied}
	err=errors.Join(d.Sync(),d.Close())
	if err!=nil {return nil,ErrDenied}
	return &PilotStartupGate{deployment:deployment,epoch:epoch},nil
}

// A gate token can construct at most one authorizer, even in-process.
func (g *PilotStartupGate) take(deployment Token, epoch uint64) bool {
	return g.matches(deployment,epoch) && g.used.CompareAndSwap(false,true)
}

func (g *PilotStartupGate) matches(deployment Token, epoch uint64) bool {
	return g!=nil && nonzero(g.deployment) && g.deployment==deployment && g.epoch==epoch && epoch!=0
}
