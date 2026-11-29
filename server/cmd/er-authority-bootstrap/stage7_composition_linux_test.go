//go:build linux && closed_pilot_candidate

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)
func TestStage7ActualCertificateKeySeparation(t *testing.T){
	key:=ed25519.NewKeyFromSeed(make([]byte,32))
	pub:=key.Public().(ed25519.PublicKey)
	var expected [32]byte
	copy(expected[:],pub)
	cert:=&x509.Certificate{PublicKey:pub}
	if stage7DistinctTimeKey(expected,cert) || stage7DistinctTimeKey(expected,nil) ||
		stage7DistinctTimeKey(expected){t.Fatal("invalid key separation")}
	other:=ed25519.NewKeyFromSeed(append([]byte{1},make([]byte,31)...))
	if !stage7DistinctTimeKey(expected,&x509.Certificate{PublicKey:other.Public()}){
		t.Fatal("distinct key rejected")
	}
}
func TestStage7DrainDeniesNewAdmission(t *testing.T){
	calls:=0
	d:=&stage7HTTPDrain{next:http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		calls++
		w.WriteHeader(http.StatusNoContent)
	})}
	r:=httptest.NewRequest(http.MethodGet,"https://example.test/",nil)
	w:=httptest.NewRecorder()
	d.ServeHTTP(w,r)
	if calls!=1 || w.Code!=http.StatusNoContent{t.Fatal("initial admission")}
	d.closeAdmission()
	d.active.Wait()
	w=httptest.NewRecorder()
	d.ServeHTTP(w,r)
	if calls!=1 || w.Code!=http.StatusServiceUnavailable{t.Fatal("admitted after close")}
}

func TestStage7CancelledPreparationDoesNotReadPolicyOrClock(t *testing.T){
	ctx,cancel:=context.WithCancel(context.Background())
	cancel()
	called:=false
	h,cleanup,err:=configuredTimedAuthorization(ctx,"",nil,[32]byte{},nil,"",nil,func()(time.Time,error){
		called=true
		return time.Time{},nil
	})
	if err==nil || h!=nil || cleanup!=nil || called{t.Fatal("cancelled startup admitted")}
}
