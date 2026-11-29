package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"elonealremote/server/internal/identity"
)

type fakeEnrollmentRegistry struct {
	calls int
}

func (f *fakeEnrollmentRegistry) Register(_ context.Context, _ []byte) (string, bool, error) {
	f.calls++
	return "847291563", f.calls == 1, nil
}

func TestQuickRegistrationHTTP(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := &fakeEnrollmentRegistry{}
	service, err := identity.NewService(store, "test.example")
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandlerWithRegistration(service, func(context.Context) error { return nil })
	call := func(path string, input any) *httptest.ResponseRecorder {
		t.Helper()
		b, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	pk := base64.RawURLEncoding.EncodeToString(pub)
	chRec := call("/v1/devices/challenge", map[string]string{"public_key": pk})
	if chRec.Code != http.StatusOK {
		t.Fatalf("challenge status %d: %s", chRec.Code, chRec.Body)
	}
	var ch struct {
		ID       string `json:"challenge_id"`
		Nonce    string `json:"nonce"`
		ServerID string `json:"server_identity"`
	}
	if err := json.Unmarshal(chRec.Body.Bytes(), &ch); err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, identity.Message(ch.ServerID, ch.ID, ch.Nonce, pk))
	payload := map[string]string{
		"challenge_id": ch.ID,
		"public_key":   pk,
		"signature":    base64.RawURLEncoding.EncodeToString(sig),
	}
	reg := call("/v1/devices/register", payload)
	if reg.Code != http.StatusCreated {
		t.Fatalf("registration status %d: %s", reg.Code, reg.Body)
	}
	if !bytes.Contains(reg.Body.Bytes(), []byte("847291563")) {
		t.Fatalf("wrong ID: %s", reg.Body)
	}
	replay := call("/v1/devices/register", payload)
	if replay.Code != http.StatusUnauthorized || store.calls != 1 {
		t.Fatalf("replay status %d; calls %d", replay.Code, store.calls)
	}
	malformed := call("/v1/devices/challenge", map[string]string{"public_key": "invalid"})
	if malformed.Code != http.StatusBadRequest {
		t.Fatalf("invalid key status %d", malformed.Code)
	}
}

func TestRegistrationDisabledWithoutService(t *testing.T) {
	rec := httptest.NewRecorder()
	NewHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/devices/challenge", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("registration should not exist in skeleton, got %d", rec.Code)
	}
}
