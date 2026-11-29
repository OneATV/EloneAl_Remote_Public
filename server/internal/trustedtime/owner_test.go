package trustedtime

import (
	"context"
	"testing"
	"time"
)

func TestAuthorityClockDoesNotSampleBootstrapSource(t *testing.T){
	ctx,cancel:=context.WithCancel(context.Background())
	defer cancel()
	s,c,req:=fixture(t)
	clock:=authorityClock(ctx)
	before:=time.Now()
	for i:=0;i<8;i++{
		at,e:=clock()
		if e!=nil || at.Before(before) || at.After(time.Now()){
			t.Fatal("invalid server OS time",e)
		}
	}
	if c.calls!=0{t.Fatal("Authority triggered bootstrap sampling")}
	if _,e:=s.reply(req,func()bool{return true});e!=nil || c.calls!=1{
		t.Fatal("expected one sample for the exchange",e)
	}
	if _,e:=clock();e!=nil || c.calls!=1{t.Fatal("extra bootstrap sampling",e)}
	cancel()
	if at,e:=clock();e==nil || !at.IsZero(){t.Fatal("cancelled clock admitted")}
}

func TestNextConnectionSamplesAgainWithoutBackgroundRefresh(t *testing.T){
	s,c,req:=fixture(t)
	if c.calls!=0{t.Fatal("sampled before first request")}
	if _,e:=s.reply(req,func()bool{return true});e!=nil || c.calls!=1{t.Fatal(e)}
	c.err=errDenied
	if out,e:=s.reply(req,func()bool{return true});e==nil || out!=([responseSize]byte{}) || c.calls!=2{
		t.Fatal("unhealthy exchange reused old time")
	}
	c.err=nil
	if _,e:=s.reply(req,func()bool{return true});e!=nil || c.calls!=3{
		t.Fatal("new exchange did not sample again",e)
	}
}
