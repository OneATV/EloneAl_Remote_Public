//go:build stage7_adapter_candidate

package publicapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"sync"
	"testing"
	"time"

	"elonealremote/server/internal/consent"
)

func probeRouteFixture(t *testing.T) (*probeRouting,[2]*consentPeer,[32]byte) {
	t.Helper()
	var keys [2][32]byte
	for i:=range keys {
		seed:=bytes.Repeat([]byte{byte(i+1)},32)
		copy(keys[i][:],ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	}
	ids:=[2]string{"123456789","987654321"}
	p:=newConsentPilot(func(_ context.Context,key []byte)(string,error){
		for i,k:=range keys { if bytes.Equal(key,k[:]) { return ids[i],nil } }
		return "",consent.ErrConnection
	})
	r:=newProbeRouting(p,time.Now().Add(time.Minute))
	var peers [2]*consentPeer
	for i,k:=range keys {
		var err error
		peers[i],err=r.openVerified(context.Background(),k,newProbeCloseSignal())
		if err!=nil {t.Fatal(err)}
	}
	// Same real engine, real exact handles. Simulated verified admission,
	// not evidence of a network handshake or actual DB.
	req,err:=p.engine.Create(peers[0].handle,peers[1].id)
	if err!=nil {t.Fatal(err)}
	var request [32]byte
	if _,err=hex.Decode(request[:],[]byte(req.ID));err!=nil {t.Fatal(err)}
	if _,err=p.engine.Decide(peers[1].handle,req.ID,consent.Accepted);err!=nil {t.Fatal(err)}
	return r,peers,request
}

func TestProbeRoutingUsesExistingAcceptedHandlesAndNoRefresh(t *testing.T) {
	r,p,request:=probeRouteFixture(t)
	before:=p[0].last
	a,err:=r.issue(context.Background(),p[0],request)
	if err!=nil || a.token==([32]byte{}) || a.generation==0 {t.Fatal(err)}
	if !p[0].last.Equal(before) {t.Fatal("attach refreshed routing")}
	if !r.delivered(p[0],a.generation,true) {t.Fatal("delivery")}
	b,err:=r.issue(context.Background(),p[1],request)
	if err!=nil || b.generation!=a.generation || b.token==a.token {t.Fatal(err)}
	if !r.delivered(p[1],b.generation,true) {t.Fatal("delivery")}
	if _,err=r.issue(context.Background(),p[0],request);err==nil {t.Fatal("duplicate issue")}
}

func TestProbeRoutingEndAndStaleHandle(t *testing.T) {
	r,p,request:=probeRouteFixture(t)
	a,err:=r.issue(context.Background(),p[0],request)
	if err!=nil {t.Fatal(err)}
	id:=hex.EncodeToString(request[:])
	if _,err=r.ordinary(context.Background(),p[1],consent.Command{Type:"end",Seq:1,RequestID:id});err!=nil {t.Fatal(err)}
	if r.delivered(p[0],a.generation,true) {t.Fatal("late delivery after End")}
	if _,err=r.issue(context.Background(),p[1],request);err==nil {t.Fatal("ended request")}
	r.close(p[0])
	if !p[0].socket.(*probeCloseSignal).cancelled(){t.Fatal("no cancellation")}
	if _,err=r.issue(context.Background(),p[0],request);err==nil {t.Fatal("stale actor")}
}

func TestProbeRoutingActiveLookupFailureAndLegacyProfile(t *testing.T) {
	r,p,request:=probeRouteFixture(t)
	r.pilot.mu.Lock()
	p[1].probe=false
	r.pilot.mu.Unlock()
	if _,err:=r.issue(context.Background(),p[0],request);err==nil {t.Fatal("legacy obtained ticket")}
	r.pilot.mu.Lock()
	p[1].probe=true
	r.pilot.lookup=func(context.Context,[]byte)(string,error){return "",consent.ErrConnection}
	r.pilot.mu.Unlock()
	if _,err:=r.issue(context.Background(),p[0],request);err==nil {t.Fatal("failed lookup")}
	if !p[0].socket.(*probeCloseSignal).cancelled(){t.Fatal("actor not invalidated")}
}

func TestProbeRoutingSingleOwnerAndExpiredControl(t *testing.T) {
	r,p,request:=probeRouteFixture(t)
	if newProbeRouting(r.pilot,time.Now().Add(time.Minute))!=nil {t.Fatal("second owner reset")}
	r.pilot.mu.Lock()
	p[0].last=time.Now().Add(-time.Minute)
	r.pilot.mu.Unlock()
	if _,err:=r.ordinary(context.Background(),p[0],consent.Command{Type:"poll",Seq:1});err==nil {t.Fatal("stale control revived by poll")}
	if !p[0].socket.(*probeCloseSignal).cancelled(){t.Fatal("stale control not cancelled")}
	if _,err:=r.issue(context.Background(),p[1],request);err==nil {t.Fatal("pair survived stale control")}
}

func TestProbeRoutingLookupRaceEndsOriginalRequest(t *testing.T) {
	r,p,request:=probeRouteFixture(t)
	old:=r.pilot.lookup
	var once sync.Once
	r.pilot.lookup=func(ctx context.Context,key []byte)(string,error){
		once.Do(func(){
			r.pilot.mu.Lock()
			defer r.pilot.mu.Unlock()
			if _,err:=r.pilot.engine.End(p[1].handle,hex.EncodeToString(request[:]));err!=nil {t.Error(err)}
		})
		return old(ctx,key)
	}
	if _,err:=r.issue(context.Background(),p[0],request);err==nil {t.Fatal("ended request issued after lookup")}
}

func TestProbeRoutingDoesNotReuseExpiredRun(t *testing.T) {
	r,p,request:=probeRouteFixture(t)
	r.pilot.mu.Lock()
	// Simulate the actual timer observing a time after the original run.
	work:=r.reconcileLocked(time.Now().Add(120*time.Second))
	r.pilot.mu.Unlock()
	drainProbeWork(work)
	if _,err:=r.ordinary(context.Background(),p[0],consent.Command{Type:"poll",Seq:1});err==nil {t.Fatal("expired run ordinary command")}
	if _,err:=r.issue(context.Background(),p[1],request);err==nil {t.Fatal("expired run attach")}
	for _,peer:=range p {if !peer.socket.(*probeCloseSignal).cancelled(){t.Fatal("expired control not cancelled")}}
}

func TestProbeRoutingIgnoresUnrelatedOnlineDevice(t *testing.T){
    r,peers,request:=probeRouteFixture(t)
    r.pilot.maxKnown=0
    old:=r.pilot.lookup
    key:=ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3},32)).Public().(ed25519.PublicKey)
    r.pilot.lookup=func(ctx context.Context,b []byte)(string,error){
        if bytes.Equal(b,key){return "333333333",nil}
        return old(ctx,b)
    }
    var raw [32]byte;copy(raw[:],key)
    other,err:=r.openVerified(context.Background(),raw,newProbeCloseSignal())
    if err!=nil{t.Fatal(err)}
    if _,err=r.issue(context.Background(),other,request);err==nil{t.Fatal("unrelated device obtained ticket")}
    if _,err=r.issue(context.Background(),peers[0],request);err!=nil{t.Fatal(err)}
    if _,err=r.issue(context.Background(),peers[1],request);err!=nil{t.Fatal(err)}
}
