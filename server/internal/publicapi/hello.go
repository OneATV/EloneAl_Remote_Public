// Package publicapi exposes a deliberately minimal TLS transport probe.
// It does not implement registration, presence, signaling or remote access.
package publicapi

import "net/http"

type Hello struct {
	Name                string `json:"name"`
	Version             string `json:"version"`
	ServerIdentity      string `json:"server_identity"`
	RemoteAccessEnabled bool   `json:"remote_access_enabled"`
	RegistrationEnabled bool   `json:"registration_enabled"`
}

func NewHandler(serverID, version string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hello", func(w http.ResponseWriter, r *http.Request) {
		writeHello(w, serverID, version, false)
	})
	return mux
}
