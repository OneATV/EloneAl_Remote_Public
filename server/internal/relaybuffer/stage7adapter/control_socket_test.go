//go:build stage7_adapter_candidate

package stage7adapter

import (
	"bytes"
	"context"
	"testing"
	"time"

)

func TestControlWriteDeadlineAndCancellation(t *testing.T) {
	g,raw,now,_:=fixture(t)
	start:=*now
	if err:=g.selectControl(start.Add(time.Minute));err!=nil{t.Fatal(err)}
	finishFixtureUpgrade(t,g,controlUpgrade)
	w:=writerFor(t,wireControl)
	cancelled:=make(chan struct{})
	h:=ControlHooks{Cancelled:cancelled}
	if err:=controlWrite(context.Background(),g,raw,w,h,controlProof,opText,[]byte("challenge"),start.Add(time.Second),nil);err!=nil{t.Fatal(err)}
	requireTime(t,raw.write,start.Add(time.Second))
	close(cancelled)
	if err:=controlWrite(context.Background(),g,raw,w,h,controlProof,opText,[]byte("late"),time.Time{},nil);err==nil{t.Fatal("cancelled write")}
}

func TestControlReadDoesNotExtendDeadlineOnPing(t *testing.T) {
	g,_,now,_:=fixture(t)
	start:=*now
	if err:=g.selectControl(start.Add(time.Minute));err!=nil{t.Fatal(err)}
	finishFixtureUpgrade(t,g,controlUpgrade)
	c:=&forwardMemoryConn{input:bytes.NewReader(append(masked(true,opPing,[]byte{7}),masked(true,opText,[]byte("proof"))...))}
	h:=ControlHooks{Cancelled:make(chan struct{})}
	body,err:=controlRead(context.Background(),g,c,readerFor(t,wireControl),writerFor(t,wireControl),h,controlProof)
	if err!=nil || string(body)!="proof"{t.Fatal(err)}
	requireTime(t,c.read,start.Add(controlProofLimit))
	if !bytes.Equal(c.output.Bytes(),[]byte{0x8a,1,7}){t.Fatal("pong")}
}

func TestTicketWriteOriginalDeadline(t *testing.T) {
	o,c,now:=pairFixture(t)
	b:=&ControlRouting{owner:o,snapshotLocked:func(request [32]byte,_ time.Time)RoutingSnapshot{
		return RoutingSnapshot{Request:c.request,Handles:c.handles,ValidUntil:c.validUntil}
	}}
	_,gen,err:=b.IssueLocked(now,c.handles[0],c.request,pairSample(7))
	if err!=nil{t.Fatal(err)}
	until,err:=b.TicketWriteUntilLocked(now,gen,c.handles[0])
	if err!=nil{t.Fatal("ticket deadline lookup",err)}
	requireTime(t,until,now.Add(3*time.Second))
	// A later lookup must retain the original issuance deadline.
	again,err:=b.TicketWriteUntilLocked(now.Add(time.Second),gen,c.handles[0])
	if err!=nil{t.Fatal("later ticket deadline lookup",err)}
	requireTime(t,again,until)
	if _,err:=b.TicketWriteUntilLocked(until,gen,c.handles[0]);err==nil{t.Fatal("expired ticket write")}
}


func TestControlTicketWriteRechecksAfterDeadlineSetter(t *testing.T) {
	g,raw,now,_:=fixture(t)
	start:=*now
	if err:=g.selectControl(start.Add(time.Minute));err!=nil{t.Fatal(err)}
	finishFixtureUpgrade(t,g,controlUpgrade)
	if err:=g.controlAuthenticated();err!=nil{t.Fatal(err)}
	c:=&forwardMemoryConn{input:bytes.NewReader(nil)}
	h:=ControlHooks{Cancelled:make(chan struct{}),CurrentUntil:func()(time.Time,error){return start.Add(time.Minute),nil}}
	checks:=0
	check:=func()(time.Time,error){
		checks++
		if checks>1{return time.Time{},errPair}
		return start.Add(time.Second),nil
	}
	if err:=controlWrite(context.Background(),g,c,writerFor(t,wireControl),h,controlActive,opText,[]byte("ticket"),start.Add(time.Second),check);err==nil{t.Fatal("retired ticket sent")}
	if checks!=2 || c.output.Len()!=0 || raw.closes!=0{t.Fatal("unexpected submission or close")}
}
