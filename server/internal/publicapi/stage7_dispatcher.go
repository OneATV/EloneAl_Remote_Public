//go:build stage7_adapter_candidate

package publicapi

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"elonealremote/server/internal/presence"
	"elonealremote/server/internal/relaybuffer/stage7adapter"
)

// Candidate mode uses the existing router-perimeter deployment only.
// The operator must establish the private bind/firewall independently;
// nothing in HTTP headers can establish perimeter membership.
// No startup constructor or main.go caller is installed.
type probeDispatcher struct {
	legacy http.Handler
	link http.Handler
	routing *probeRouting
	host string
	discovery bool
	ctx context.Context
	cancel context.CancelFunc
	mu sync.Mutex
	disabled bool
	active []stage7adapter.CandidateRawOwner
	occupied []bool
}

func newProbeDispatcher(parent context.Context,server,host,version string,
	enrollment http.Handler,lookup ActiveLookup,registry *presence.Registry,
	maxKnown int,runUntil time.Time,discovery func(http.Handler)(http.Handler,error)) (*probeDispatcher,error) {
	if parent==nil || parent.Err()!=nil || host=="" || server=="" || enrollment==nil ||
		lookup==nil || registry==nil || (maxKnown!=0 && (maxKnown<2 || maxKnown>64)) ||
		(!runUntil.IsZero() && (!time.Now().Before(runUntil) || runUntil.After(time.Now().Add(120*time.Second)))){
		return nil,errors.New("invalid probe dispatcher configuration")
	}
	pilot:=newConsentPilotWithKnownLimit(lookup,maxKnown)
	routing:=newProbeRouting(pilot,runUntil)
	if routing==nil{return nil,errors.New("invalid probe routing")}
	var run context.Context
	var cancel context.CancelFunc
	if runUntil.IsZero(){run,cancel=context.WithCancel(parent)}else{run,cancel=context.WithDeadline(parent,runUntil)}
	controlCapacity:=2
	if maxKnown==0{controlCapacity=64}
	d:=&probeDispatcher{routing:routing,host:host,ctx:run,cancel:cancel,discovery:discovery!=nil,
		active:make([]stage7adapter.CandidateRawOwner,controlCapacity+2),occupied:make([]bool,controlCapacity+2)}
	hooks:=&linkCandidateHooks{
		protocol:stage7adapter.ProbeControlProtocol,
		serve:func(w http.ResponseWriter,r *http.Request){
			if err:=routing.serveCandidate(run,w,r,host,server,registry);err!=nil{
				log.Printf("Stage 7 control ended: %v",err)
			}
		},
		closeConfirmed:func(r *http.Request)bool{
			o,ok:=stage7adapter.CandidateOwner(r)
			if !ok{return false}
			_=o.Close()
			return o.Closed()
		},
	}
	d.link=newSharedLinkHandler(parent,server,nil,lookup,registry,controlCapacity,pilot,netip.Addr{},true,hooks)
	legacy,err:=NewPerimeterPilotHandler(server,version,enrollment,d.link)
	if err!=nil{cancel();return nil,err}
	if discovery!=nil{
		legacy,err=discovery(legacy)
		if err!=nil || legacy==nil{cancel();return nil,errors.New("invalid discovery wrapper")}
	}
	d.legacy=legacy
	return d,nil
}

// Registry tracks at most four v2 HTTP owners solely for independent
// raw cancellation. It is NOT admission, identity or routing state.
// Data slots and shared control slots are still reserved before 101.
// If full, reject; no queued request and no new worker.
func (d *probeDispatcher) track(o stage7adapter.CandidateRawOwner)(int,bool){
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.disabled || d.ctx.Err()!=nil{return -1,false}
	for i,used:=range d.occupied {if used && d.active[i]==o{return -1,false}}
	for i,used:=range d.occupied {
		if !used {d.occupied[i]=true;d.active[i]=o;return i,true}
	}
	return -1,false
}

func (d *probeDispatcher) untrack(i int,o stage7adapter.CandidateRawOwner){
	_=o.Close()
	d.mu.Lock()
	defer d.mu.Unlock()
	if i>=0 && i<len(d.active) && d.occupied[i] && d.active[i]==o && o.Closed(){
		d.occupied[i]=false
		d.active[i]=stage7adapter.CandidateRawOwner{}
	}
}

func (d *probeDispatcher) ServeHTTP(w http.ResponseWriter,r *http.Request){
	kind:=stage7adapter.ClassifyCandidate(r,d.host,d.discovery)
	if kind==stage7adapter.LegacyRequest{d.legacy.ServeHTTP(w,r);return}
	if kind!=stage7adapter.ProbeControlRequest && kind!=stage7adapter.ProbeDataRequest{
		if r.URL!=nil && r.URL.Path=="/v1/devices/connect"{log.Print("Stage 7 control: request classification rejected")}
		return
	}
	o,ok:=stage7adapter.CandidateOwner(r)
	if !ok{return}
	i,ok:=d.track(o)
	if !ok{_=o.Close();log.Printf("Stage 7 transport: tracking unavailable (context expired=%t)",d.ctx.Err()!=nil);return}
	defer d.untrack(i,o)
	if d.ctx.Err()!=nil{return}
	// Legacy and control-v2 share the SAME actual link handler/pool.
	// Data is a distinct two-slot pool, in the same routing owner.
	if kind==stage7adapter.ProbeControlRequest{d.link.ServeHTTP(w,r);return}
	_=d.routing.serveDataCandidate(d.ctx,w,r,d.host)
}

// Sticky disable, independently close v2 raw owners BEFORE taking
// the routing lock (which may be occupied by a bounded DB operation).
// Legacy requests remain on their original lifetime.
func (d *probeDispatcher) disable(){
	d.mu.Lock()
	d.disabled=true
	d.cancel()
	work:=append([]stage7adapter.CandidateRawOwner(nil),d.active...)
	occupied:=append([]bool(nil),d.occupied...)
	d.mu.Unlock()
	for i,used:=range occupied {if used{_=work[i].Close()}}
	p:=d.routing.pilot
	p.mu.Lock()
	d.routing.pairs.DisableLocked()
	closeWork:=d.routing.reconcileLocked(time.Now())
	p.mu.Unlock()
	drainProbeWork(closeWork)
}

// The future explicit startup owner runs exactly one maintenance
// worker and joins it on shutdown. It is not started by construction.
// Original socket U/P limits enforce I/O expiry even if this worker
// is delayed. No claim of instantaneous physical event detection.
func (d *probeDispatcher) maintain(){
	defer d.disable()
	tick:=time.NewTicker(20*time.Millisecond)
	defer tick.Stop()
	for{
		select{
		case <-d.ctx.Done():return
		case <-tick.C:
			d.routing.reconcile()
			p:=d.routing.pilot
			p.mu.Lock()
			disabled:=d.routing.pairs.DisabledLocked()
			p.mu.Unlock()
			if disabled{return}
		}
	}
}
