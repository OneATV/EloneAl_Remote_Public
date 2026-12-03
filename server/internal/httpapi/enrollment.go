package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"elonealremote/server/internal/identity"
	"elonealremote/server/internal/quickregistry"
)

// NewHandlerWithRegistration extends the EXISTING loopback-only diagnostics.
// These endpoints are for controlled local development only. They must not be
// exposed directly to a network. The pilot exposes only two routes with independent restrictions.
func NewHandlerWithRegistration(svc *identity.Service, ping func(context.Context) error) http.Handler {
	mux := http.NewServeMux()
	base := NewHandler()
	mux.Handle("GET /healthz", base)
	mux.Handle("GET /version", base)

	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if ping == nil || ping(ctx) != nil {
			respond(w, http.StatusServiceUnavailable, map[string]any{"ready": false})
			return
		}
		respond(w, http.StatusOK, map[string]any{"ready": true})
	})

	if svc != nil {
		mux.HandleFunc("POST /v1/devices/challenge", func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				PublicKey string `json:"public_key"`
			}
			if !readJSON(w, r, &req) {
				return
			}
			key, err := base64.RawURLEncoding.DecodeString(req.PublicKey)
			if err != nil || len(key) != 32 {
				respond(w, http.StatusBadRequest, map[string]string{"error": "invalid public key"})
				return
			}
			c, err := svc.Issue(key)
			if err != nil {
				if errors.Is(err, identity.ErrInvalidKey) {
					respond(w, http.StatusBadRequest, map[string]string{"error": "invalid public key"})
				} else if errors.Is(err, identity.ErrKeyNotAllowed) {
					respond(w, http.StatusForbidden, map[string]string{"error": "key not approved"})
				} else if errors.Is(err, identity.ErrChallengeLimit) {
					respond(w, http.StatusTooManyRequests, map[string]string{"error": "challenge capacity reached"})
				} else {
					respond(w, http.StatusServiceUnavailable, map[string]string{"error": "challenge failed"})
				}
				return
			}
			respond(w, http.StatusOK, map[string]any{
				"challenge_id": c.ID, "nonce": c.Nonce,
				"server_identity": c.ServerID, "expires_in_seconds": c.ExpiresIn,
			})
		})

		mux.HandleFunc("POST /v1/devices/register", func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				ChallengeID string `json:"challenge_id"`
				PublicKey   string `json:"public_key"`
				Signature   string `json:"signature"`
                Temporary   bool   `json:"temporary"`
			}
			if !readJSON(w, r, &req) {
				return
			}
			key, keyErr := base64.RawURLEncoding.DecodeString(req.PublicKey)
			sig, sigErr := base64.RawURLEncoding.DecodeString(req.Signature)
			if keyErr != nil || sigErr != nil {
				respond(w, http.StatusBadRequest, map[string]string{"error": "invalid encoding"})
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			id, created, err := svc.CompleteWithTemporary(ctx, req.ChallengeID, key, sig, req.Temporary)
			if err != nil {
				switch {
				case errors.Is(err, identity.ErrInvalidProof):
					respond(w, http.StatusUnauthorized, map[string]string{"error": "invalid device proof"})
				case errors.Is(err, quickregistry.ErrRevoked):
					respond(w, http.StatusForbidden, map[string]string{"error": "device identity revoked"})
                case errors.Is(err, quickregistry.ErrExpired):
                    respond(w, http.StatusGone, map[string]string{"error": "temporary device ID expired"})
				case errors.Is(err, quickregistry.ErrPrivateEnrollmentFull):
					respond(w, http.StatusConflict, map[string]string{"error": "private pilot device capacity reached"})
				default:
					respond(w, http.StatusServiceUnavailable, map[string]string{"error": "registration unavailable"})
				}
				return
			}
			status := http.StatusOK
			if created {
				status = http.StatusCreated
			}
			respond(w, status, map[string]any{"device_id": id, "created": created})
		})
	}
	return mux
}

func respond(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func readJSON(w http.ResponseWriter, r *http.Request, value any) bool {
	t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || t != "application/json" {
		respond(w, http.StatusUnsupportedMediaType, map[string]string{"error": "application/json required"})
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(value); err != nil {
		respond(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		respond(w, http.StatusBadRequest, map[string]string{"error": "trailing JSON data"})
		return false
	}
	return true
}
