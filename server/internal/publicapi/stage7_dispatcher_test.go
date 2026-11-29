//go:build stage7_adapter_candidate

package publicapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"elonealremote/server/internal/presence"
)

func TestProbeDispatcherConstructionAndStickyDisable(t *testing.T){
	ctx,cancel:=context.WithCancel(context.Background())
	defer cancel()
	d,err:=newProbeDispatcher(ctx,"relay.test","relay.test:43871","test",
		http.HandlerFunc(func(http.ResponseWriter,*http.Request){t.Fatal("unexpected enrollment")}),
		func(context.Context,[]byte)(string,error){t.Fatal("unexpected lookup");return "",nil},
		presence.New(),2,time.Now().Add(time.Minute),nil)
	if err!=nil{t.Fatal(err)}
	d.disable()
	if !d.disabled || d.ctx.Err()==nil{t.Fatal("disable not sticky")}
	r:=httptest.NewRequest(http.MethodGet,"/v1/probe/data",nil)
	w:=httptest.NewRecorder()
	d.ServeHTTP(w,r)
	if w.Body.Len()!=0{t.Fatal("unverified request reached handler")}
}

func TestContinuousDispatcherUsesServiceContext(t *testing.T){
    ctx,cancel:=context.WithCancel(context.Background())
    defer cancel()
    d,err:=newProbeDispatcher(ctx,"relay.test","relay.test:43871","test",
        http.HandlerFunc(func(http.ResponseWriter,*http.Request){t.Fatal("unexpected enrollment")}),
        func(context.Context,[]byte)(string,error){t.Fatal("unexpected lookup");return "",nil},
        presence.New(),2,time.Time{},nil)
    if err!=nil{t.Fatal(err)}
    if _,ok:=d.ctx.Deadline();ok{t.Fatal("global timer retained")}
    d.disable()
    if d.ctx.Err()==nil{t.Fatal("shutdown not propagated")}
}
