// Linux-only, disconnected read-only chronyd monitoring candidate.
// The owner must establish trusted chronyd/configuration/loopback-monitor provenance
// and approved upstreams before constructing this source. Upstream NTP
// authentication is an administrator policy, not a pilot requirement.
package trustedtime

import (
	"bytes"
	"context"
	"math"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	chronycPath = "/usr/bin/chronyc"
	chronyMonitorHost = "127.0.0.1"
	chronyMonitorPort = "323"
	queryMax = 100 * time.Millisecond
	reportMax = 4096
	// Query once per valid signed exchange. No background polling.
	roundingMargin = uint64(1_000_000)
)

type limitedReport struct {
	b bytes.Buffer
}
func (w *limitedReport) Write(p []byte) (int,error) {
	if len(p)>reportMax-w.b.Len() { return 0,errDenied }
	return w.b.Write(p)
}

// Parse the documented LC_ALL=C human tracking report, not arbitrary
// shell output. No DNS lookup or name-based source identity.
type tracking struct {
	ref netip.Addr
	refTime time.Time
	offset,delay,dispersion float64
}
func finite(s string) (float64,error) {
	if len(s)==0 || len(s)>32 {return 0,errDenied}
	v,e:=strconv.ParseFloat(s,64)
	if e!=nil || math.IsNaN(v) || math.IsInf(v,0) {return 0,errDenied}
	return v,nil
}
func quantity(s,suffix string) (float64,error) {
	if !strings.HasSuffix(s,suffix) {return 0,errDenied}
	return finite(strings.TrimSuffix(s,suffix))
}
func parseTracking(data []byte,approved netip.Addr) (tracking,error) {
	var out tracking
	if len(data)==0 || len(data)>reportMax || !approved.Is4() ||
		approved.IsUnspecified() || approved.IsLoopback() || approved.IsMulticast() {
		return out,errDenied
	}
	if data[len(data)-1]!='\n' {return out,errDenied}
	lines:=strings.Split(string(data[:len(data)-1]),"\n")
	if len(lines)!=13 {return out,errDenied}
	keys:=[]string{"Reference ID","Stratum","Ref time (UTC)","System time",
		"Last offset","RMS offset","Frequency","Residual freq","Skew",
		"Root delay","Root dispersion","Update interval","Leap status"}
	var values [13]string
	for i,line:=range lines {
		k,v,ok:=strings.Cut(line,":")
		if !ok || strings.TrimSpace(k)!=keys[i] {return out,errDenied}
		values[i]=strings.TrimSpace(v)
		if values[i]=="" {return out,errDenied}
	}
	// IPv4 reference ID must encode the selected administrator-approved
	// upstream. Reject local/reference-clock mode and unknown sources.
	parts:=strings.Split(values[0]," ")
	if len(parts)!=2 || len(parts[0])!=8 || parts[0]=="7F7F0101" ||
		parts[1]!="("+approved.String()+")" {return out,errDenied}
	refID,e:=strconv.ParseUint(parts[0],16,32)
	ip:=approved.As4()
	if e!=nil || refID!=uint64(ip[0])<<24|uint64(ip[1])<<16|uint64(ip[2])<<8|uint64(ip[3]) {
		return out,errDenied
	}
	stratum,e:=strconv.Atoi(values[1])
	if e!=nil || stratum<2 || stratum>15 || values[12]!="Normal" {return out,errDenied}
	refTime,e:=time.ParseInLocation("Mon Jan _2 15:04:05 2006",values[2],time.UTC)
	if e!=nil || refTime.Format("Mon Jan _2 15:04:05 2006")!=values[2] {return out,errDenied}
	offset,e:=quantity(values[3]," seconds fast of NTP time")
	if e!=nil {offset,e=quantity(values[3]," seconds slow of NTP time")}
	if e!=nil || offset<0 || offset>0.1 {return out,errDenied}
	last,e:=quantity(values[4]," seconds")
	if e!=nil || math.Abs(last)>0.1 {return out,errDenied}
	rms,e:=quantity(values[5]," seconds")
	if e!=nil || rms<0 || rms>0.1 {return out,errDenied}
	freq,e:=quantity(values[6]," ppm fast")
	if e!=nil {freq,e=quantity(values[6]," ppm slow")}
	if e!=nil || freq<0 || freq>100 {return out,errDenied}
	residual,e:=quantity(values[7]," ppm")
	if e!=nil || math.Abs(residual)>100 {return out,errDenied}
	skew,e:=quantity(values[8]," ppm")
	if e!=nil || skew<0 || freq+math.Abs(residual)+skew>100 {return out,errDenied}
	delay,e:=quantity(values[9]," seconds")
	if e!=nil || delay<0 || delay>0.2 {return out,errDenied}
	dispersion,e:=quantity(values[10]," seconds")
	if e!=nil || dispersion<0 || dispersion>0.1 {return out,errDenied}
	update,e:=quantity(values[11]," seconds")
	if e!=nil || update<=0 {return out,errDenied}
	return tracking{ref:approved,refTime:refTime,offset:offset,delay:delay,dispersion:dispersion},nil
}

// The documented chrony bound assumes the upstream reference is correct.
// Chrony's current root dispersion already includes growth between clock
// updates. Charge acquisition and printed precision, not reference age twice.
// See https://chrony-project.org/faq.html (clock accuracy).
func (r tracking) bound(before,after time.Time) (uint64,error) {
	span,ok:=elapsed(after,before)
	if !ok || span>uint64(queryMax) {return 0,errDenied}
	wallDelta:=after.Round(0).Sub(before.Round(0))
	if wallDelta<0 || uint64(wallDelta)>span+uint64(stepMax) ||
		span>uint64(wallDelta)+uint64(stepMax) {return 0,errDenied}
	// The last update need not be recent by an application-imposed
	// interval. A future or missing reference is still inconsistent.
	if r.refTime.IsZero() || r.refTime.After(after.Round(0)) {return 0,errDenied}
	n:=math.Ceil((r.offset+r.dispersion+r.delay/2)*1e9)
	if math.IsNaN(n) || math.IsInf(n,0) || n<0 || n>float64(maxError) {return 0,errDenied}
	// The report describes current uncertainty, conditional on the
	// administrator's trusted time infrastructure. Bound the query
	// duration and add drift/rounding reserve for acquisition only.
	e:=uint64(n)+span+roundingMargin+drift(span+uint64(time.Second))
	if e==0 || e>maxError {return 0,errDenied}
	return e,nil
}

// Private provenance prerequisite. It is NOT established simply by
// a successful tracking command. Deployment must independently verify
// approved upstreams, no local mode or fallback, protected executable
// and local monitor custody and no untrusted configuration. For the closed pilot
// the owner accepts existing internal NTP without cryptographic upstream
// authentication. A network time spoof can therefore affect signed UTC.
// This constructor intentionally has no production caller.
type chronyClock struct {
	mu sync.Mutex
	health context.Context
	approved netip.Addr
}
func chronyTrackingCommand(ctx context.Context) *exec.Cmd {
	cmd:=exec.CommandContext(ctx,chronycPath,"-n","-h",chronyMonitorHost,"-p",chronyMonitorPort,"tracking")
	cmd.Env=[]string{"LC_ALL=C","TZ=UTC"}
	return cmd
}

func (c *chronyClock) sample() (at observation,err error) {
	// Do not queue concurrent subprocess requests behind a slow
	// health query; a busy source denies this exchange only.
	if !c.mu.TryLock() { return observation{},errDenied }
	defer c.mu.Unlock()
	if c.health==nil || c.health.Err()!=nil {return observation{},errDenied}
	// Read-only Chrony monitoring on explicit IPv4 loopback, without
	// privileged command-socket access, DNS or alternate destinations.
	ctx,cancel:=context.WithTimeout(c.health,queryMax)
	defer cancel()
	cmd:=chronyTrackingCommand(ctx)
	var output limitedReport
	cmd.Stdout=&output
	cmd.Stderr=&limitedReport{}
	cmd.WaitDelay=queryMax
	before:=time.Now()
	if e:=cmd.Run();e!=nil || ctx.Err()!=nil {return observation{},errDenied}
	after:=time.Now()
	r,e:=parseTracking(output.b.Bytes(),c.approved)
	if e!=nil {return observation{},e}
	bound,e:=r.bound(before,after)
	if e!=nil {return observation{},e}
	now:=after.UnixNano()
	if after.Before(time.Unix(0,0)) || after.After(time.Unix(0,math.MaxInt64)) ||
		now<=0 || uint64(now)<=bound ||
		uint64(now)>uint64(math.MaxInt64)-maxError-maxRTT || c.health.Err()!=nil{
		return observation{},errDenied
	}
	return observation{unixNanos:uint64(now),errorNanos:bound},nil
}
