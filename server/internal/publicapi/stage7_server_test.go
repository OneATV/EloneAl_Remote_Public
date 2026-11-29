//go:build linux && stage7_adapter_candidate

package publicapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestStage7RelayCompositionRejectsMissingInputs(t *testing.T){
	if err:=ServeStage7Relay(context.Background(),nil,Stage7RelayInputs{});err==nil{
		t.Fatal("missing listener admitted")
	}
	if stage7RelayBind(nil,netip.MustParseAddrPort("192.168.1.2:43871")){
		t.Fatal("missing listener accepted")
	}
	for _,host:=range []string{"","example.test","other.test:43871","example.test:43871"}{
		in:=Stage7RelayInputs{Bind:netip.MustParseAddrPort("192.168.1.2:43871"),Server:"example.test",Host:host}
		if cfg,err:=stage7RelayTLS(in,time.Now());err==nil || cfg!=nil{
			t.Fatal("missing certificate admitted")
		}
	}
}

func TestStage7RelayDrainClosesAdmission(t *testing.T){
	calls:=0
	d:=&stage7RelayDrain{next:http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		calls++
		w.WriteHeader(http.StatusNoContent)
	})}
	r:=httptest.NewRequest(http.MethodGet,"https://example.test/v1/hello",nil)
	w:=httptest.NewRecorder()
	d.ServeHTTP(w,r)
	if calls!=1 || w.Code!=http.StatusNoContent{t.Fatal("initial admission")}
	d.closeAdmission()
	d.active.Wait()
	w=httptest.NewRecorder()
	d.ServeHTTP(w,r)
	if calls!=1 || w.Code!=http.StatusServiceUnavailable{t.Fatal("late admission")}
}
