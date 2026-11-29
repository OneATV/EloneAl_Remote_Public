//go:build stage7_adapter_candidate

package stage7adapter

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCandidateRequestClassification(t *testing.T){
	for _,c:=range []struct{method,path string;discovery bool;want RequestClass}{
		{"GET","/v1/hello",false,LegacyRequest},
		{"HEAD","/v1/hello",false,LegacyRequest},
		{"POST","/v1/devices/register",false,LegacyRequest},
		{"GET","/v1/deployment",true,LegacyRequest},
		{"HEAD","/v1/deployment",true,DeniedRequest},
		{"GET","/v1/deployment",false,DeniedRequest},
		{"GET","/v1/unknown",false,DeniedRequest},
	}{
		r:=httptest.NewRequest(c.method,c.path,nil)
		r.TLS=&tls.ConnectionState{HandshakeComplete:true,Version:tls.VersionTLS13}
		if got:=requestClass(r,testHost,c.discovery);got!=c.want{t.Fatal(c,got)}
	}
	for _,p:=range []wireProfile{wireData,wireControl}{
		r:=requestFor(p)
		want:=ProbeControlRequest
		if p==wireData{want=ProbeDataRequest}
		if got:=requestClass(r,testHost,false);got!=want{t.Fatal(got)}
		r.Header.Set("Sec-WebSocket-Protocol","eloneal-link-v1, "+controlProtocol)
		if requestClass(r,testHost,false)!=DeniedRequest{t.Fatal("mixed profile")}
	}
	r:=httptest.NewRequest(http.MethodGet,controlPath,nil)
	r.TLS=&tls.ConnectionState{HandshakeComplete:true,Version:tls.VersionTLS13}
	r.Header.Set("Sec-WebSocket-Protocol","eloneal-link-v1")
	r.Header.Set("Connection","keep-alive, Upgrade")
	r.Header.Set("Upgrade","websocket")
	r.Header.Set("Sec-WebSocket-Version","13")
	r.Header.Set("Sec-WebSocket-Key",testKey)
	if requestClass(r,testHost,false)!=LegacyRequest{t.Fatal("legacy link")}
	r.Header.Set("Origin","")
	if requestClass(r,testHost,false)!=DeniedRequest{t.Fatal("origin")}
}

func TestCandidateLegacyStickyReuse(t *testing.T){
	g,_,_,_:=fixture(t)
	if g.legacyRequest()!=nil || g.legacyRequest()!=nil{t.Fatal("legacy reuse")}
	if g.selectControl(g.accepted.Add(controlProofLimit))==nil{t.Fatal("legacy promoted")}
}

func TestClassifierRequiresActualConnectionIdentity(t *testing.T){
	if ClassifyCandidate(requestFor(wireControl),testHost,false)!=DeniedRequest{t.Fatal("request metadata only")}
}
