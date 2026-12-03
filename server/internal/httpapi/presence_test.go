package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"elonealremote/server/internal/presence"
	"elonealremote/server/internal/quickregistry"
)

func localRequest(path string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080"+path, nil)
	r.RemoteAddr = "127.0.0.1:54321"
	return r
}

func TestPresenceLocalOnlyAndStatus(t *testing.T) {
	live := presence.New()
	session, err := live.Begin("241420740")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	revoked, err := live.Begin("350289116")
	if err != nil {
		t.Fatal(err)
	}
	defer revoked.Close()
	list := func(context.Context, string) ([]quickregistry.Device, error) {
		return []quickregistry.Device{
			{ID: "241420740", Status: "active"},
			{ID: "350289115", Status: "active"},
			{ID: "350289116", Status: "revoked"},
		}, nil
	}
	h := WithPresence(NewHandler(), list, live)
	path := "/v1/diagnostics/devices"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, localRequest(path))
	var page presencePage
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Devices) != 3 || page.OnlineCount != 1 || page.OfflineCount != 2 {
		t.Fatalf("unexpected page %d %s", w.Code, w.Body)
	}
	if !page.Devices[0].Online || page.Devices[1].Online || page.Devices[2].Online {
		t.Fatal("invalid presence classification")
	}
	if page.Devices[1].ConnectedAt != nil || page.Devices[1].LastHeartbeatAt != nil {
		t.Fatal("invented timestamps")
	}
	for _, modify := range []func(*http.Request){
		func(r *http.Request) { r.RemoteAddr = "192.168.56.21:1234" },
		func(r *http.Request) { r.Host = "other.example:8080" },
		func(r *http.Request) { r.Header.Set("Origin", "http://other.example") },
	} {
		r := localRequest(path)
		modify(r)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("unapproved request: %d", w.Code)
		}
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, localRequest(path+"?after=bad"))
	if w.Code != 400 {
		t.Fatal("bad cursor", w.Code)
	}
}

func TestPresencePaginationAndDatabaseFailure(t *testing.T) {
	live := presence.New()
	list := func(context.Context, string) ([]quickregistry.Device, error) {
		var rows []quickregistry.Device
		for i := 0; i < 101; i++ {
			rows = append(rows, quickregistry.Device{ID: fmt.Sprintf("%09d", 100000000+i), Status: "active"})
		}
		return rows, nil
	}
	h := WithPresence(NewHandler(), list, live)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, localRequest("/v1/diagnostics/devices"))
	var page presencePage
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Devices) != 100 || page.NextAfter == nil || *page.NextAfter != "100000099" {
		t.Fatalf("pagination: %d %s", w.Code, w.Body)
	}
	h = WithPresence(NewHandler(), func(context.Context, string) ([]quickregistry.Device, error) {
		return nil, errors.New("db unavailable")
	}, live)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, localRequest("/v1/diagnostics/devices"))
	if w.Code != 503 {
		t.Fatal("DB error concealed", w.Code)
	}
}
