package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIndependentDiscoveryBoundary(t *testing.T) {
	host, err := discoveryHost("https://remote.example.com:43871")
	if err != nil || host != "authority.remote.example.com" {
		t.Fatal(host, err)
	}
	for _, bad := range []string{"http://remote.example.com", "https://127.0.0.1", "https://user@remote.example.com"} {
		if _, err := discoveryHost(bad); err == nil {
			t.Fatal(bad)
		}
	}
	d := &independentDiscovery{host: host, body: []byte(`{"public":true}`)}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	handler := d.wrap(next)
	for _, tt := range []struct {
		method, host, path, sni string
		resume                  bool
		version                 uint16
		want                    int
	}{
		{"GET", host + ":43872", discoveryPath, host, false, tls.VersionTLS13, 200},
		{"GET", host + ":43872", discoveryPath, "remote.example.com", false, tls.VersionTLS13, 403},
		{"GET", host + ":43872", discoveryPath, host, true, tls.VersionTLS13, 403},
		{"GET", host + ":43872", discoveryPath, host, false, tls.VersionTLS12, 403},
		{"POST", host + ":43872", discoveryPath, host, false, tls.VersionTLS13, 403},
		{"GET", "remote.example.com:43872", discoveryPath, host, false, tls.VersionTLS13, 403},
		{"GET", host + ":43872", discoveryPath + "?x=1", host, false, tls.VersionTLS13, 403},
		{"GET", host + ":43872", "/v1/tls/pins", host, false, tls.VersionTLS13, 403},
		{"POST", "remote.example.com:43872", "/v1/tls/pins", "remote.example.com", false, tls.VersionTLS13, 204},
	} {
		r := httptest.NewRequest(tt.method, "https://"+tt.host+tt.path, nil)
		r.TLS = &tls.ConnectionState{ServerName: tt.sni, Version: tt.version, DidResume: tt.resume}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tt.want {
			t.Fatalf("%+v got %d", tt, w.Code)
		}
		if tt.want == 200 && (w.Body.String() != string(d.body) || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json") {
			t.Fatal("invalid public response")
		}
	}
	base := &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, MinVersion: tls.VersionTLS13}
	d.configure(base)
	separate, err := base.GetConfigForClient(&tls.ClientHelloInfo{ServerName: host})
	if err != nil || separate == nil || separate.ClientAuth != tls.NoClientCert || !separate.SessionTicketsDisabled || base.ClientAuth != tls.VerifyClientCertIfGiven {
		t.Fatal("bad TLS separation")
	}
	other, err := base.GetConfigForClient(&tls.ClientHelloInfo{ServerName: "remote.example.com"})
	if err != nil || other != nil {
		t.Fatal("ordinary authority TLS changed")
	}
}
