package httpapi

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"time"

	"elonealremote/server/internal/presence"
	"elonealremote/server/internal/quickregistry"
)

type DeviceList func(context.Context, string) ([]quickregistry.Device, error)

type deviceView struct {
	DeviceID           string `json:"device_id"`
	RegistrationStatus string `json:"registration_status"`
	presence.State
}

type presencePage struct {
	SampledAt    time.Time    `json:"sampled_at"`
	Devices      []deviceView `json:"devices"`
	OnlineCount  int          `json:"online_count"`
	OfflineCount int          `json:"offline_count"`
	NextAfter    *string      `json:"next_after"`
}

// WithPresence is mounted ONLY on the existing loopback diagnostics listener.
func WithPresence(base http.Handler, list DeviceList, registry *presence.Registry) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", base)
	mux.HandleFunc("/v1/diagnostics/devices", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		ip := net.ParseIP(host)
		if err != nil || ip == nil || !ip.IsLoopback() || r.Host != "127.0.0.1:8080" || len(r.Header.Values("Origin")) != 0 || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			respond(w, http.StatusForbidden, map[string]string{"error": "local diagnostics only"})
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			respond(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
			return
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		after := query.Get("after")
		if err != nil || len(query) > 1 || (len(query) == 1 && (len(query["after"]) != 1 || !presence.ValidID(after))) {
			respond(w, http.StatusBadRequest, map[string]string{"error": "invalid cursor"})
			return
		}
		if list == nil || registry == nil {
			respond(w, http.StatusServiceUnavailable, map[string]string{"error": "presence unavailable"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		rows, err := list(ctx, after)
		if err != nil || len(rows) > quickregistry.PageSize+1 {
			respond(w, http.StatusServiceUnavailable, map[string]string{"error": "registry unavailable"})
			return
		}
		for _, row := range rows {
			if !presence.ValidID(row.ID) || row.ID <= after || (row.Status != "active" && row.Status != "revoked") {
				respond(w, http.StatusServiceUnavailable, map[string]string{"error": "invalid registry state"})
				return
			}
			after = row.ID
		}
		now, states := registry.Snapshot()
		page := presencePage{SampledAt: now, Devices: make([]deviceView, 0, quickregistry.PageSize)}
		if len(rows) > quickregistry.PageSize {
			rows = rows[:quickregistry.PageSize]
			next := rows[len(rows)-1].ID
			page.NextAfter = &next
		}
		for _, row := range rows {
			state := states[row.ID]
			if row.Status != "active" {
				state.Online = false
				state.ConnectionSeconds = 0
			}
			if state.Online {
				page.OnlineCount++
			} else {
				page.OfflineCount++
			}
			page.Devices = append(page.Devices, deviceView{DeviceID: row.ID, RegistrationStatus: row.Status, State: state})
		}
		respond(w, http.StatusOK, page)
	})
	return mux
}
