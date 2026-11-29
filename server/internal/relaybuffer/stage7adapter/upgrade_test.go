//go:build stage7_adapter_candidate

package stage7adapter

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testHost = "relay.test:43871"
const testKey = "dGhlIHNhbXBsZSBub25jZQ=="

func requestFor(p wireProfile) *http.Request {
	path,protocol,_ := upgradeProfile(p)
	r := httptest.NewRequest(http.MethodGet,path,nil)
	r.Host = testHost
	r.TLS = &tls.ConnectionState{HandshakeComplete:true,Version:tls.VersionTLS13,NegotiatedProtocol:"http/1.1"}
	r.Header.Set("Connection","Upgrade")
	r.Header.Set("Upgrade","websocket")
	r.Header.Set("Sec-WebSocket-Version","13")
	r.Header.Set("Sec-WebSocket-Key",testKey)
	r.Header.Set("Sec-WebSocket-Protocol",protocol)
	return r
}

func TestStrictUpgradeAndRFCVector(t *testing.T) {
	for _,p := range []wireProfile{wireControl,wireData} {
		key,e := validateUpgrade(requestFor(p),testHost,p)
		if e != nil || key != testKey { t.Fatal(e) }
		out,e := response101(key,p)
		_,protocol,_ := upgradeProfile(p)
		want := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: "+protocol+"\r\n\r\n"
		if e != nil || string(out)!=want || len(out)>512 { t.Fatal(string(out),e) }
	}
}

func TestRejectAmbiguousUpgrade(t *testing.T) {
	cases := []struct{name string; change func(*http.Request)}{
		{"wrong host",func(r *http.Request){r.Host="other.test"}},
		{"wrong path",func(r *http.Request){r.URL.Path=controlPath}},
		{"query",func(r *http.Request){r.URL.RawQuery="a=b"}},
		{"empty query",func(r *http.Request){r.URL.ForceQuery=true}},
		{"encoded path",func(r *http.Request){r.URL.RawPath="/v1/probe/%64ata"}},
		{"request target",func(r *http.Request){r.RequestURI+="?"}},
		{"wrong method",func(r *http.Request){r.Method=http.MethodPost}},
		{"http2",func(r *http.Request){r.ProtoMajor=2;r.ProtoMinor=0}},
		{"no tls",func(r *http.Request){r.TLS=nil}},
		{"resumed",func(r *http.Request){r.TLS.DidResume=true}},
		{"old tls",func(r *http.Request){r.TLS.Version=tls.VersionTLS12}},
		{"wrong alpn",func(r *http.Request){r.TLS.NegotiatedProtocol="h2"}},
		{"origin empty",func(r *http.Request){r.Header["Origin"]=[]string{""}}},
		{"compression",func(r *http.Request){r.Header.Set("Sec-WebSocket-Extensions","permessage-deflate")}},
		{"cookie",func(r *http.Request){r.Header.Set("Cookie","x=y")}},
		{"mixed protocol",func(r *http.Request){r.Header.Set("Sec-WebSocket-Protocol",dataProtocol+", "+controlProtocol)}},
		{"duplicate",func(r *http.Request){r.Header.Add("Sec-WebSocket-Key",testKey)}},
		{"noncanonical header map",func(r *http.Request){r.Header["sec-websocket-key"]=[]string{testKey}}},
		{"duplicate user agent",func(r *http.Request){r.Header.Set("User-Agent","one");r.Header["user-agent"]=[]string{"two"}}},
		{"noncanonical key",func(r *http.Request){r.Header.Set("Sec-WebSocket-Key","dGhlIHNhbXBsZSBub25jZR==")}},
		{"wrong version",func(r *http.Request){r.Header.Set("Sec-WebSocket-Version","12")}},
		{"connection list",func(r *http.Request){r.Header.Set("Connection","keep-alive, Upgrade")}},
		{"body",func(r *http.Request){r.Body=io.NopCloser(strings.NewReader("x"))}},
		{"content length",func(r *http.Request){r.ContentLength=1}},
		{"chunked",func(r *http.Request){r.TransferEncoding=[]string{"chunked"}}},
		{"trailer",func(r *http.Request){r.Trailer=http.Header{"X-Test":[]string{"x"}}}},
	}
	for _,c := range cases {
		t.Run(c.name,func(t *testing.T){
			r:=requestFor(wireData)
			c.change(r)
			if _,e:=validateUpgrade(r,testHost,wireData); e==nil { t.Fatal("accepted") }
		})
	}
}

func TestExactHijackIdentityAndNoBufferedBytes(t *testing.T) {
	g,_,_,_ := fixture(t)
	tc := tls.Server(g,&tls.Config{})
	r := requestFor(wireData).WithContext(bindUpgradeContext(context.Background(),tc))
	id,ok:=upgradeIdentityFor(r)
	if !ok || id.guard!=g || id.conn!=tc { t.Fatal("identity lost") }
	var out bytes.Buffer
	b:=bufio.NewReadWriter(bufio.NewReader(strings.NewReader("x")),bufio.NewWriter(&out))
	if !verifyHijack(tc,b,id) { t.Fatal("exact identity rejected") }
	other := tls.Server(g,&tls.Config{})
	if verifyHijack(other,b,id) || verifyHijack(g,b,id) || verifyHijack(tc,nil,id) { t.Fatal("wrong identity") }
	if _,e:=b.Reader.Peek(1);e!=nil { t.Fatal(e) }
	if verifyHijack(tc,b,id) { t.Fatal("prefetched byte accepted") }
	if out.Len()!=0 { t.Fatal("unexpected flush") }
	b=bufio.NewReadWriter(bufio.NewReader(strings.NewReader("")),bufio.NewWriter(&out))
	if _,e:=b.WriteString("x");e!=nil { t.Fatal(e) }
	if verifyHijack(tc,b,id) || out.Len()!=0 { t.Fatal("buffered writer accepted or flushed") }
}

func TestSubmit101PhaseAndImmutableWriteDeadline(t *testing.T) {
	for _,p:=range []wireProfile{wireControl,wireData} {
		g,raw,now,_:=fixture(t)
		start:=*now
		_,_,expected:=upgradeProfile(p)
		if p==wireControl {
			if e:=g.selectControl(start.Add(time.Minute));e!=nil { t.Fatal(e) }
		} else if e:=g.selectData(start,start.Add(time.Minute));e!=nil { t.Fatal(e) }
		if e:=g.claimUpgrade(expected);e!=nil { t.Fatal(e) }
		// Simulate net/http's Hijack deadline clear.
		if e:=g.SetDeadline(time.Time{});e!=nil { t.Fatal(e) }
		out,e:=response101(testKey,p)
		if e!=nil { t.Fatal(e) }
		var dst bytes.Buffer
		if e:=submit101(g,&dst,out);e!=nil || !bytes.Equal(dst.Bytes(),out) { t.Fatal(e) }
		if p==wireData {
			requireTime(t,raw.read,start.Add(3*time.Second))
			requireTime(t,raw.write,start.Add(500*time.Millisecond))
			if g.state!=dataUpgrade || !g.upgradeDone { t.Fatal("data U lost") }
		} else {
			requireTime(t,raw.read,start.Add(controlProofLimit))
			if g.state!=controlProof || !g.upgradeDone { t.Fatal("proof phase not entered") }
		}
		if e:=g.claimUpgrade(expected);e==nil { t.Fatal("upgrade replay") }
	}
}

type advancingWriter struct { now *time.Time; until time.Time; calls int }
func (w *advancingWriter) Write(p []byte) (int,error) {
	w.calls++
	*w.now=w.until
	return len(p),nil
}

func TestSubmit101LateOrShortNeverPromotes(t *testing.T) {
	for _,late:=range []bool{false,true} {
		g,raw,now,released:=fixture(t)
		start:=*now
		if e:=g.selectControl(start.Add(time.Minute));e!=nil { t.Fatal(e) }
		if e:=g.claimUpgrade(controlUpgrade);e!=nil { t.Fatal(e) }
		out,e:=response101(testKey,wireControl)
		if e!=nil { t.Fatal(e) }
		var dst io.Writer=&shortWriter{}
		if late { dst=&advancingWriter{now:now,until:start.Add(500*time.Millisecond)} }
		if e:=submit101(g,dst,out);e==nil || g.state!=terminal || g.upgradeDone { t.Fatal("failed 101 promoted") }
		if raw.closes!=1 || *released!=1 { t.Fatal("close accounting") }
	}
}

func TestNoUpgradeWithoutRealTLSHandshake(t *testing.T) {
	g,raw,now,released:=fixture(t)
	if e:=g.selectData(*now,now.Add(time.Minute));e!=nil { t.Fatal(e) }
	tc:=tls.Server(g,&tls.Config{})
	r:=requestFor(wireData).WithContext(bindUpgradeContext(context.Background(),tc))
	// Forged request TLS metadata alone cannot authorize hijack.
	w:=httptest.NewRecorder()
	if c,e:=upgradeProbe(w,r,testHost,wireData);e==nil || c!=nil { t.Fatal("handshake bypass") }
	if raw.closes!=1 || *released!=1 || w.Body.Len()!=0 { t.Fatal("failure wrote response or leaked") }
}

func TestUpgradeWriteCapSurvivesDeadlineClear(t *testing.T) {
	g,raw,now,_ := fixture(t)
	start := *now
	if e:=g.selectData(start,start.Add(time.Minute));e!=nil { t.Fatal(e) }
	if e:=g.claimUpgrade(dataUpgrade);e!=nil { t.Fatal(e) }
	if e:=g.armUpgradeWrite();e!=nil { t.Fatal(e) }
	if e:=g.SetDeadline(time.Time{});e!=nil { t.Fatal(e) }
	requireTime(t,raw.read,start.Add(3*time.Second))
	requireTime(t,raw.write,start.Add(500*time.Millisecond))
	if e:=g.SetWriteDeadline(start.Add(time.Hour));e!=nil { t.Fatal(e) }
	requireTime(t,raw.write,start.Add(500*time.Millisecond))
	*now=start.Add(500*time.Millisecond)
	if e:=g.completeUpgrade();e==nil || g.upgradeDone { t.Fatal("late completion after reset") }
}

func TestInvalidResponseKeyAndPrematureDataPromotion(t *testing.T) {
	if _,e:=response101("dGhlIHNhbXBsZSBub25jZR==",wireData);e==nil { t.Fatal("noncanonical response key") }
	g,_,now,_ := fixture(t)
	start:=*now
	if e:=g.selectData(start,start.Add(time.Minute));e!=nil { t.Fatal(e) }
	if e:=g.dataValidated(start.Add(time.Second),start.Add(4*time.Second));e==nil { t.Fatal("attachment before 101") }
}
