//go:build stage7_adapter_candidate

package presence

import (
	"testing"
	"time"
)

func TestProbeSequenceDoesNotRefreshHeartbeat(t *testing.T) {
	r:=New()
	now:=time.Now()
	r.now=func()time.Time{return now}
	s,err:=r.Begin("123456789")
	if err!=nil{t.Fatal(err)}
	if !s.Heartbeat(1){t.Fatal("heartbeat")}
	first:=s.record.heartbeat
	now=now.Add(time.Second)
	if !s.ConsumeProbeSequence(2) || !s.record.heartbeat.Equal(first){t.Fatal("attach refreshed heartbeat")}
	if s.ConsumeProbeSequence(2) || !s.Heartbeat(3){t.Fatal("sequence")}
}
