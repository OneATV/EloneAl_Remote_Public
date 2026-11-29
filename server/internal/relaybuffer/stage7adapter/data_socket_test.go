//go:build stage7_adapter_candidate

package stage7adapter

import (
	"testing"
)

func TestDataCoordinatorClaimAndRetire(t *testing.T) {
	o,c,now:=pairFixture(t)
	gen,raw:=pairIssue(t,o,c,now)
	a,ga,ba:=pairAttach(t,o,c,now,raw[0])
	h,err:=o.publishDataLocked(gen,ba.role,&dataEndpoint{id:a,guard:ga})
	if err!=nil {t.Fatal(err)}
	select {case <-h.ready:t.Fatal("premature readiness");default:}
	if o.claimDataLocked(gen,h){t.Fatal("premature claim")}
	b,gb,bb:=pairAttach(t,o,c,now,raw[1])
	h2,err:=o.publishDataLocked(gen,bb.role,&dataEndpoint{id:b,guard:gb})
	if err!=nil || h2!=h {t.Fatal("different handoff",err)}
	select {case <-h.ready:default:t.Fatal("not ready")}
	if !o.claimDataLocked(gen,h) || o.claimDataLocked(gen,h){t.Fatal("claim")}
	o.loseLocked(a,ga)
	_=ga.Close();_=gb.Close()
	if o.exitedLocked(a,ga,true) || o.exitedLocked(b,gb,true){t.Fatal("early release")}
	o.finishDataLocked(gen,h)
	select {case <-h.done:default:t.Fatal("no completion")}
	if !o.exitedLocked(a,ga,true) || !o.exitedLocked(b,gb,true) || !o.retireLocked(){t.Fatal("retirement")}
}

func TestDataHandoffWaitsForControlDelivery(t *testing.T) {
	o,c,now:=pairFixture(t)
	var raw [2]probeToken
	var gen uint64
	for i,actor:=range c.handles {
		var err error
		raw[i],gen,err=o.issueLocked(now,c,actor,c.request,pairSample(byte(i+2)))
		if err!=nil {t.Fatal(err)}
	}
	var h *dataHandoff
	for i:=range raw {
		id,g,b:=pairAttach(t,o,c,now,raw[i])
		var err error
		h,err=o.publishDataLocked(gen,b.role,&dataEndpoint{id:id,guard:g})
		if err!=nil {t.Fatal(err)}
	}
	select {case <-h.ready:t.Fatal("control ACK pending");default:}
	if o.claimDataLocked(gen,h){t.Fatal("claimed before delivery")}
	for _,actor:=range c.handles {
		if !o.ticketDeliveredLocked(now,c,gen,actor,true){t.Fatal("delivery")}
	}
	select {case <-h.ready:default:t.Fatal("not ready after delivery")}
	if !o.claimDataLocked(gen,h){t.Fatal("claim")}
}

func TestDataHandoffClosingBeforeSecondAttachment(t *testing.T) {
	o,c,now:=pairFixture(t)
	gen,raw:=pairIssue(t,o,c,now)
	id,g,b:=pairAttach(t,o,c,now,raw[0])
	h,err:=o.publishDataLocked(gen,b.role,&dataEndpoint{id:id,guard:g})
	if err!=nil {t.Fatal(err)}
	o.loseLocked(id,g)
	select {case <-h.ready:default:t.Fatal("closing did not wake")}
	if o.claimDataLocked(gen,h){t.Fatal("closing claim")}
	_=g.Close()
	if !o.exitedLocked(id,g,true) || !o.retireLocked(){t.Fatal("unclaimed retirement")}
}

func TestDataReadyRequiresBothPublishedEndpoints(t *testing.T) {
	o,c,now:=pairFixture(t)
	gen,raw:=pairIssue(t,o,c,now)
	a,ga,ba:=pairAttach(t,o,c,now,raw[0])
	h,err:=o.publishDataLocked(gen,ba.role,&dataEndpoint{id:a,guard:ga})
	if err!=nil {t.Fatal(err)}
	b,gb,bb:=pairAttach(t,o,c,now,raw[1])
	// PairBoth can precede the second publication, under the same lock.
	select {case <-h.ready:t.Fatal("ready without both endpoints");default:}
	if o.claimDataLocked(gen,h){t.Fatal("claimed without publication")}
	if _,err=o.publishDataLocked(gen,bb.role,&dataEndpoint{id:b,guard:gb});err!=nil{t.Fatal(err)}
	select {case <-h.ready:default:t.Fatal("publication did not wake")}
	if !o.claimDataLocked(gen,h){t.Fatal("claim")}
	o.pair.pumpClaimed=true
	o.finishDataLocked(gen,h)
	select {case <-h.done:t.Fatal("completed with active pumps");default:}
	o.pumpsExitedLocked(gen)
	o.finishDataLocked(gen,h)
	select {case <-h.done:default:t.Fatal("join not observed")}
}
