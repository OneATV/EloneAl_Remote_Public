package trustedtime

import (
	"context"
	"reflect"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const report = "Reference ID    : C0000201 (192.0.2.1)\n"+
	"Stratum         : 3\n"+
	"Ref time (UTC)  : Thu Jan  1 00:00:00 2026\n"+
	"System time     : 0.001000000 seconds slow of NTP time\n"+
	"Last offset     : -0.001000000 seconds\n"+
	"RMS offset      : 0.001000000 seconds\n"+
	"Frequency       : 2.000 ppm fast\n"+
	"Residual freq   : -0.001 ppm\n"+
	"Skew            : 1.000 ppm\n"+
	"Root delay      : 0.020000000 seconds\n"+
	"Root dispersion : 0.002000000 seconds\n"+
	"Update interval : 16.0 seconds\n"+
	"Leap status     : Normal\n"

func TestChronyTrackingStrict(t *testing.T){
	approved:=netip.MustParseAddr("192.0.2.1")
	r,e:=parseTracking([]byte(report),approved)
	if e!=nil || r.ref!=approved || r.offset!=0.001 || r.delay!=0.02 || r.dispersion!=0.002{
		t.Fatal(r,e)
	}
	for _,bad:=range []string{
		strings.Replace(report,"Normal","Not synchronised",1),
		strings.Replace(report,"C0000201","7F7F0101",1),
		strings.Replace(report,"192.0.2.1","192.0.2.2",1),
		strings.Replace(report,"0.020000000","NaN",1),
		strings.Replace(report,"0.002000000","-0.001",1),
		strings.Replace(report,"1.000 ppm","101.000 ppm",1),
		strings.Replace(report,"16.0 seconds","0.0 seconds",1),
		report+"Extra: x\n",strings.TrimSuffix(report,"\n"),
	}{
		if _,e:=parseTracking([]byte(bad),approved);e==nil{t.Fatal("accepted malformed report",bad)}
	}
	if _,e:=parseTracking([]byte(report),netip.MustParseAddr("192.0.2.2"));e==nil{
		t.Fatal("accepted wrong source")
	}
}

func TestChronyBoundFreshnessAndUncertainty(t *testing.T){
	// Obtain monotonic stamps naturally, then align synthetic report
	// reference time to those stamps; no real daemon or system mutation.
	r,e:=parseTracking([]byte(report),netip.MustParseAddr("192.0.2.1"))
	if e!=nil{t.Fatal(e)}
	now:=time.Now()
	r.refTime=now.Round(0).Add(-time.Second)
	b,e:=r.bound(now,now.Add(2*time.Millisecond))
	if e!=nil || b<16_000_000 || b>17_000_000{t.Fatal(b,e)}
	if _,e:=r.bound(now,now.Add(queryMax+1));e==nil{t.Fatal("slow query")}
	r.refTime=time.Time{}
	if _,e:=r.bound(now,now);e==nil{t.Fatal("missing reference")}
	r.refTime=now.Round(0).Add(time.Second)
	if _,e:=r.bound(now,now);e==nil{t.Fatal("future report")}
	r.refTime=now.Round(0)
	r.dispersion=0.1
	if _,e:=r.bound(now,now);e==nil{t.Fatal("excess uncertainty")}
}

func TestChronyExistingPollIntervalAndCurrentDispersion(t *testing.T){
	approved:=netip.MustParseAddr("192.0.2.1")
	now:=time.Now()
	for _,interval:=range []string{"514.3 seconds","1024.0 seconds","86400.0 seconds"}{
		r,e:=parseTracking([]byte(strings.Replace(report,"16.0 seconds",interval,1)),approved)
		if e!=nil{t.Fatal(interval,e)}
		r.refTime=now.Round(0).Add(-430*time.Second)
		fresh,e:=r.bound(now,now)
		if e!=nil{t.Fatal(interval,e)}
		r.refTime=now.Round(0).Add(-24*time.Hour)
		aged,e:=r.bound(now,now)
		if e!=nil || aged!=fresh{t.Fatal("fixed interval or double-counted drift",fresh,aged,e)}
		// Chronyd's CURRENT dispersion grows as uncertainty grows.
		// Excessive reported uncertainty still denies, regardless of poll.
		r.dispersion=0.095
		if _,e:=r.bound(now,now);e==nil{t.Fatal("accepted excessive uncertainty")}
	}
}

func TestChronyTrackingCommandUsesReadOnlyLoopback(t *testing.T){
	cmd:=chronyTrackingCommand(context.Background())
	want:=[]string{"/usr/bin/chronyc","-n","-h","127.0.0.1","-p","323","tracking"}
	if cmd.Path!=want[0] || !reflect.DeepEqual(cmd.Args,want) ||
		!reflect.DeepEqual(cmd.Env,[]string{"LC_ALL=C","TZ=UTC"}){
		t.Fatal("unexpected monitoring command",cmd.Path,cmd.Args,cmd.Env)
	}
	// Inspect command only; no subprocess or network execution.
}
