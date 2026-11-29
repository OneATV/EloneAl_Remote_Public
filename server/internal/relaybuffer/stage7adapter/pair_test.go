//go:build stage7_adapter_candidate

package stage7adapter

import (
	"testing"
	"time"

	"elonealremote/server/internal/consent"
)

func pairSample(b byte) (t probeToken) { t[0]=b; return }

func pairFixture(t *testing.T) (*pairOwner,currentPair,time.Time) {
	t.Helper()
	e:=consent.New()
	v,err:=e.Open("123456789")
	if err!=nil { t.Fatal(err) }
	h,err:=e.Open("987654321")
	if err!=nil { t.Fatal(err) }
	now:=time.Now()
	return newPairOwner(now.Add(120*time.Second)),currentPair{pairSample(1),[2]*consent.Connection{v,h},now.Add(time.Minute)},now
}

// These tests supply explicit trusted routing snapshots as test doubles.
// The data guard uses the actual deadline/upgrade implementation on a
// recording fake connection, not an asserted success flag alone.
// No live server, actual network, key or Authority access.
func pairIssue(t *testing.T,o *pairOwner,c currentPair,now time.Time) (uint64,[2]probeToken) {
	t.Helper()
	var gen uint64
	var raw [2]probeToken
	for i,h:=range c.handles {
		var err error
		raw[i],gen,err=o.issueLocked(now,c,h,c.request,pairSample(byte(i+2)))
		if err!=nil || gen==0 { t.Fatal(err) }
		if !o.ticketDeliveredLocked(now,c,gen,h,true) { t.Fatal("control ack") }
	}
	return gen,raw
}

func pairSlot(t *testing.T,o *pairOwner,c currentPair,now time.Time) (uint64,*deadlineGuard) {
	t.Helper()
	raw:=&recordedConn{}
	g,err:=newDeadlineGuard(raw,now,func()time.Time{return now},func(){})
	if err!=nil { t.Fatal(err) }
	t.Cleanup(func(){_=g.Close()})
	id,_,err:=o.reserveSlotLocked(now,c,g)
	if err!=nil { t.Fatal(err) }
	if err:=g.selectData(now,o.runUntil);err!=nil { t.Fatal(err) }
	finishFixtureUpgrade(t,g,dataUpgrade)
	if !o.upgradedLocked(now,c,id,g) { t.Fatal("slot upgrade evidence") }
	return id,g
}

func pairAttach(t *testing.T,o *pairOwner,c currentPair,now time.Time,raw probeToken) (uint64,*deadlineGuard,attachBinding) {
	t.Helper()
	id,g:=pairSlot(t,o,c,now)
	b,err:=o.attachLocked(now,c,id,g,raw)
	if err!=nil { t.Fatal(err) }
	if err:=g.dataValidated(b.ticketUntil,b.pairUntil);err!=nil { t.Fatal(err) }
	if !o.promotedLocked(now,c,id,b.generation,g,true) { t.Fatal("promotion") }
	return id,g,b
}

func TestPairBothOrdersAndTwoAckBarrier(t *testing.T) {
	for _,first:=range []int{0,1} {
		o,c,now:=pairFixture(t)
		gen,raw:=pairIssue(t,o,c,now)
		a,ga,ba:=pairAttach(t,o,c,now,raw[first])
		if ba.role!=pairRole(first) { t.Fatal("role") }
		if _,err:=o.startAckLocked(now,c,a,gen);err==nil { t.Fatal("early ACK") }
		b,gb,bb:=pairAttach(t,o,c,now,raw[1-first])
		if bb.role!=pairRole(1-first) || o.pair.state!=pairBoth { t.Fatal("both") }
		if _,err:=o.startAckLocked(now,c,a,gen);err!=nil { t.Fatal(err) }
		if !o.finishAckLocked(now,c,a,gen,true) { t.Fatal("first ACK") }
		if _,_,err:=o.destinationLocked(now,c,a,gen);err==nil { t.Fatal("early forwarding") }
		if _,err:=o.startAckLocked(now,c,b,gen);err!=nil { t.Fatal(err) }
		if !o.finishAckLocked(now,c,b,gen,true) { t.Fatal("second ACK") }
		dst,until,err:=o.destinationLocked(now,c,a,gen)
		if err!=nil || dst!=b || !until.Equal(now.Add(6*time.Second)) { t.Fatal(dst,until,err) }
		o.loseLocked(a,ga)
		if o.closeWorkLocked()==([2]*deadlineGuard{}) || o.retireLocked() { t.Fatal("premature retire") }
		if _,_,err:=o.destinationLocked(now,c,b,gen);err==nil { t.Fatal("forward after loss") }
		if o.exitedLocked(a,ga,false) || o.retireLocked() { t.Fatal("uncertain close released") }
		if o.exitedLocked(a,ga,true) { t.Fatal("unclosed guard refunded") }
		_=ga.Close();_=gb.Close()
		if !o.exitedLocked(a,ga,true) || !o.exitedLocked(b,gb,true) || !o.retireLocked() { t.Fatal("retirement") }
		if _,_,err:=o.issueLocked(now,c,c.handles[0],c.request,pairSample(8));err==nil { t.Fatal("historical request revived") }
	}
}

func TestPairReplayAndDuplicateCommand(t *testing.T) {
	o,c,now:=pairFixture(t)
	_,raw:=pairIssue(t,o,c,now)
	_,_,_ = pairAttach(t,o,c,now,raw[0])
	id,g:=pairSlot(t,o,c,now)
	if _,err:=o.attachLocked(now,c,id,g,raw[0]);err==nil || o.pair.state==pairClosing { t.Fatal("replay did not isolate slot") }
	if _,_,err:=o.issueLocked(now,c,c.handles[0],c.request,pairSample(9));err==nil || o.pair.state!=pairClosing { t.Fatal("duplicate command") }
}

func TestPairExpiryAndHandleChange(t *testing.T) {
	o,c,now:=pairFixture(t)
	gen,raw:=pairIssue(t,o,c,now)
	id,g,_:=pairAttach(t,o,c,now,raw[0])
	o.tickLocked(now.Add(3*time.Second),c)
	if o.pair.state!=pairClosing || !o.slotLocked(id).closing { t.Fatal("unconsumed ticket equality") }
	if _,err:=o.startAckLocked(now.Add(3*time.Second),c,id,gen);err==nil { t.Fatal("late ACK") }
	_=g.Close()
	if !o.exitedLocked(id,g,true) || !o.retireLocked() { t.Fatal("retirement") }

	o,c,now=pairFixture(t)
	gen,raw=pairIssue(t,o,c,now)
	a,_,_:=pairAttach(t,o,c,now,raw[0])
	b,_,_:=pairAttach(t,o,c,now,raw[1])
	if _,err:=o.startAckLocked(now,c,a,gen);err!=nil { t.Fatal(err) }
	if !o.finishAckLocked(now,c,a,gen,true) { t.Fatal("first ACK") }
	c.handles[1]=nil
	if _,err:=o.startAckLocked(now,c,b,gen);err==nil || o.pair.state!=pairClosing { t.Fatal("lost current handle") }
}

func TestPairAckEqualityAndPendingPromotion(t *testing.T) {
	o,c,now:=pairFixture(t)
	gen,raw:=pairIssue(t,o,c,now)
	a,_,_:=pairAttach(t,o,c,now,raw[0])
	b,_,_:=pairAttach(t,o,c,now,raw[1])
	until,err:=o.startAckLocked(now,c,a,gen)
	if err!=nil { t.Fatal(err) }
	if o.finishAckLocked(until,c,a,gen,true) || o.pair.state!=pairClosing { t.Fatal("ACK equality") }
	if _,_,err:=o.destinationLocked(until,c,b,gen);err==nil { t.Fatal("late forwarding") }

	o,c,now=pairFixture(t)
	gen,raw=pairIssue(t,o,c,now)
	id,g:=pairSlot(t,o,c,now)
	if _,err:=o.attachLocked(now,c,id,g,raw[0]);err!=nil { t.Fatal(err) }
	_,_,_=pairAttach(t,o,c,now,raw[1])
	if _,err:=o.startAckLocked(now,c,id,gen);err==nil { t.Fatal("unpromoted socket") }
	if o.promotedLocked(now.Add(3*time.Second),c,id,gen,g,true) { t.Fatal("late promotion") }
}

func TestPairControlDeliveryRace(t *testing.T) {
	o,c,now:=pairFixture(t)
	r0,gen,err:=o.issueLocked(now,c,c.handles[0],c.request,pairSample(2))
	if err!=nil { t.Fatal(err) }
	r1,_,err:=o.issueLocked(now,c,c.handles[1],c.request,pairSample(3))
	if err!=nil { t.Fatal(err) }
	a,_,_:=pairAttach(t,o,c,now,r0)
	_,_,_=pairAttach(t,o,c,now,r1)
	if _,err:=o.startAckLocked(now,c,a,gen);err==nil { t.Fatal("before control completion") }
	if !o.ticketDeliveredLocked(now,c,gen,c.handles[0],true) ||
		!o.ticketDeliveredLocked(now,c,gen,c.handles[1],true) || o.pair.state!=pairBoth { t.Fatal("control completion") }
}

func TestPairSlotAndRateLimits(t *testing.T) {
	o,c,now:=pairFixture(t)
	for i:=0;i<12;i++ {
		g,_,_,_:=fixture(t)
		id,_,err:=o.reserveSlotLocked(now,c,g)
		if err!=nil { t.Fatal(i,err) }
		_=g.Close()
		if !o.exitedLocked(id,g,true) { t.Fatal("exit") }
	}
	g,_,_,_:=fixture(t)
	if _,_,err:=o.reserveSlotLocked(now,c,g);err==nil { t.Fatal("rate cap") }
	if _,_,err:=o.reserveSlotLocked(now.Add(time.Minute),c,g);err!=nil { t.Fatal("rolling window",err) }
	o.disableLocked()
	if o.closeWorkLocked()==([2]*deadlineGuard{}) { t.Fatal("disable did not close slot") }
}

func TestPairRejectsUnprovenUpgradeAndPromotion(t *testing.T) {
	o,c,now:=pairFixture(t)
	gen,raw:=pairIssue(t,o,c,now)
	g,_,_,_:=fixture(t)
	id,_,err:=o.reserveSlotLocked(now,c,g)
	if err!=nil { t.Fatal(err) }
	if o.upgradedLocked(now,c,id,g) { t.Fatal("unproven 101") }
	_=g.Close()
	if !o.exitedLocked(id,g,true) { t.Fatal("retirement") }
	id,g=pairSlot(t,o,c,now)
	if _,err:=o.attachLocked(now,c,id,g,raw[0]);err!=nil { t.Fatal(err) }
	if o.promotedLocked(now,c,id,gen,g,true) || o.pair.state!=pairClosing { t.Fatal("unproven promotion") }
}

func TestContinuousPairOwnerBeyondPilotLifetimeAndCounts(t *testing.T){
    _,c,now:=pairFixture(t)
    o:=newPairOwner(time.Time{})
    for i:=1;i<=100;i++{
        at:=now.Add(time.Duration(i)*3*time.Second)
        c.validUntil=at.Add(time.Minute)
        c.request=probeToken{byte(i),1}
        if _,_,err:=o.issueLocked(at,c,c.handles[0],c.request,probeToken{byte(i),2});err!=nil{t.Fatal(i,err)}
        if _,_,err:=o.issueLocked(at,c,c.handles[1],c.request,probeToken{byte(i),3});err!=nil{t.Fatal(i,err)}
        o.closePairLocked()
        if !o.retireLocked(){t.Fatal("retire")}
        if _,_,err:=o.issueLocked(at,c,c.handles[0],c.request,probeToken{byte(i),4});err==nil{t.Fatal("reused request")}
    }
    if o.disabled || len(o.retained)!=100 || len(o.spent)!=200{t.Fatal("lifetime cap")}
    if !o.tickLocked(now.Add(2*time.Hour),currentPair{}) || len(o.retained)!=0 || len(o.spent)!=0{t.Fatal("retention cleanup")}
}
