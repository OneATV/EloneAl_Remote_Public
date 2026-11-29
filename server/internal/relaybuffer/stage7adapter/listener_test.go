//go:build stage7_adapter_candidate

package stage7adapter

import (
	"errors"
	"net"
	"testing"
	"time"
)

type recordingListener struct{
	raw []*recordedConn
	closed bool
}
func (l *recordingListener) Accept()(net.Conn,error){
	if l.closed || len(l.raw)==0{return nil,net.ErrClosed}
	c:=l.raw[0];l.raw=l.raw[1:];return c,nil
}
func (l *recordingListener) Close()error{l.closed=true;return nil}
func (l *recordingListener) Addr()net.Addr{return nil}

func TestCandidateListenerCloseAndCapacityAccounting(t *testing.T){
	f:=&recordingListener{}
	for i:=0;i<9;i++{f.raw=append(f.raw,&recordedConn{})}
	wrapped,err:=WrapCandidateListener(f)
	if err!=nil{t.Fatal(err)}
	l:=wrapped.(*candidateListener)
	var held [8]net.Conn
	for i:=range held{
		held[i],err=l.Accept()
		if err!=nil{t.Fatal(err)}
	}
	if len(l.tokens)!=8 || len(f.raw)!=1{t.Fatal("capacity")}
	if err=held[0].Close();err!=nil{t.Fatal(err)}
	if len(l.tokens)!=7{t.Fatal("release")}
	ninth,err:=l.Accept()
	if err!=nil || len(l.tokens)!=8{t.Fatal("reuse",err)}
	if err=l.Close();err!=nil{t.Fatal(err)}
	if len(l.tokens)!=0 || !f.closed || !ninth.(*deadlineGuard).rawClosed.Load(){t.Fatal("shutdown")}
	if _,err=l.Accept();!errors.Is(err,net.ErrClosed){t.Fatal("accept after close",err)}
}

func TestCandidateListenerRetainsUncertainClose(t *testing.T){
	f:=&recordingListener{raw:[]*recordedConn{{closeError:errors.New("unknown")}}}
	w,err:=WrapCandidateListener(f)
	if err!=nil{t.Fatal(err)}
	l:=w.(*candidateListener)
	c,err:=l.Accept()
	if err!=nil{t.Fatal(err)}
	if c.Close()==nil || len(l.tokens)!=1{t.Fatal("uncertain closure refunded")}
	_=l.Close()
	if len(l.tokens)!=1{t.Fatal("uncertain closure refunded on shutdown")}
}

func TestCandidateGuardRejectsLateInitialDeadline(t *testing.T){
	now:=time.Now()
	raw:=&recordedConn{afterSet:func(){}}
	accepted:=now
	raw.afterSet=func(){now=accepted.Add(preclassLimit)}
	released:=0
	g,err:=newDeadlineGuard(raw,accepted,func()time.Time{return now},func(){released++})
	if err==nil || g!=nil || released!=1 || raw.closes!=1{t.Fatal("late initial guard")}
}
