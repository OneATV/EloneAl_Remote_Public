package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthzIsNonOperational(t *testing.T) {
	rec := httptest.NewRecorder()
	NewHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var decoded struct {
		RemoteAccess bool   `json:"remote_access_enabled"`
		Version      string `json:"version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.RemoteAccess {
		t.Fatal("remote access MUST be disabled")
	}
	if decoded.Version != Version {
		t.Fatalf("unexpected version %q", decoded.Version)
	}
}

func TestNoJoinEndpoint(t *testing.T) {
	rec := httptest.NewRecorder()
	NewHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/session/join", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unexpected endpoint status %d", rec.Code)
	}
}
