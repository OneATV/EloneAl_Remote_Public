package httpapi

import (
	"encoding/json"
	"net/http"
)

// Version is injected from the repository VERSION file at build time.
// Development builds without -ldflags report "dev" instead of a stale release.
var Version = "dev"

type response struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	RemoteAccess bool   `json:"remote_access_enabled"`
}

func NewHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(response{
			Name: "eloneal-remote", Version: Version, RemoteAccess: false,
		})
	})
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(response{
			Name: "eloneal-remote", Version: Version, RemoteAccess: false,
		})
	})
	return mux
}
