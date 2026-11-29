package trustedtime

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// Pure arithmetic/health tests. No external source or network.
func clockFixture(t *testing.T) (*calibratedClock,time.Time,context.CancelFunc) {
	t.Helper()
	now:=time.Now()
	w:=uint64(now.UnixNano())
	ctx,cancel:=context.WithCancel(context.Background())
	c:=&calibratedClock{ref:calibration{before:now,after:now,
		lower:w-20_000_000,upper:w+20_000_000,health:ctx},last:now}
	return c,now,cancel
}
func TestCalibratedClockBoundsAndExpiry(t *testing.T) {
	c,now,cancel:=clockFixture(t)
	defer cancel()
	at,err:=c.sampleLocked(now.Add(time.Second))
	if err!=nil || at.unixNanos!=uint64(now.Add(time.Second).UnixNano()) ||
		at.errorNanos<=20_000_000 || at.errorNanos>maxError { t.Fatal(at,err) }
	if _,err=c.sampleLocked(now.Add(evidenceAge)); err==nil { t.Fatal("expired evidence") }
	if _,err=c.sampleLocked(now.Add(2*time.Second)); err==nil { t.Fatal("rearmed") }
}
func TestCalibratedClockHealthAndMonotonic(t *testing.T) {
	c,now,cancel:=clockFixture(t)
	cancel()
	if _,err:=c.sampleLocked(now); err==nil { t.Fatal("lost source") }
	c,now,cancel=clockFixture(t)
	defer cancel()
	if _,err:=c.sampleLocked(now.Round(0)); err==nil { t.Fatal("missing monotonic") }
	c,now,cancel=clockFixture(t)
	defer cancel()
	if _,err:=c.sampleLocked(now.Add(-time.Millisecond)); err==nil { t.Fatal("backward sample") }
}
func TestLimiterBurstAndRefill(t *testing.T) {
	now:=time.Now()
	l:=newLimiter(now)
	for i:=0;i<burst;i++ { if !l.take(now) { t.Fatal("early deny",i) } }
	if l.take(now) || l.take(now.Add(-time.Second)) { t.Fatal("extra token") }
	if !l.take(now.Add(time.Second/32)) || l.take(now.Add(time.Second/32)) { t.Fatal("refill") }
}

func TestExactRequestFraming(t *testing.T) {
	_,_,req:=fixture(t)
	got,err:=readRequest(bytes.NewReader(req))
	if err!=nil || !bytes.Equal(got[:],req) { t.Fatal("exact frame denied",err) }
	for _,bad:=range [][]byte{nil,req[:97],append(append([]byte(nil),req...),0)} {
		if _,err:=readRequest(bytes.NewReader(bad)); err==nil { t.Fatal("accepted invalid framing") }
	}
}
