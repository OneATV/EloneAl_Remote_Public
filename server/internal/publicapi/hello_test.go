package publicapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHelloIsNonOperational(t *testing.T) {
	handler := NewHandler("remote.example.org", "0.1.0-alpha.3")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1/hello", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /v1/hello status=%d", response.Code)
	}
	var payload Hello
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.RemoteAccessEnabled || payload.RegistrationEnabled {
		t.Fatal("public TLS surface must not enable registration or remote access")
	}
	if payload.ServerIdentity != "remote.example.org" || payload.Version != "0.1.0-alpha.3" {
		t.Fatalf("unexpected response: %+v", payload)
	}
}

func TestNoPublicRegistrationOrSession(t *testing.T) {
	handler := NewHandler("remote.example.org", "dev")
	for _, path := range []string{"/v1/devices/challenge", "/v1/devices/register", "/session/join", "/healthz", "/readyz"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, path, nil))
		if response.Code != http.StatusNotFound {
			t.Errorf("%s should be absent, got %d", path, response.Code)
		}
	}
}
