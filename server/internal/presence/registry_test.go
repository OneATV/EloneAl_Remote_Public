package presence

import (
	"testing"
	"time"
)

func TestLifecycleAndStaleHeartbeat(t *testing.T) {
	r := New()
	now := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return now }
	const id = "241420740"
	session, err := r.Begin(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Begin(id); err == nil {
		t.Fatal("duplicate accepted")
	}
	_, states := r.Snapshot()
	if !states[id].Online || states[id].LastHeartbeatAt != nil {
		t.Fatal("invalid initial state")
	}
	now = now.Add(5 * time.Second)
	if !session.Heartbeat(1) || session.Heartbeat(1) {
		t.Fatal("sequence check failed")
	}
	_, states = r.Snapshot()
	if s := states[id]; !s.Online || s.ConnectionSeconds != 5 || s.LastHeartbeatAt == nil || !s.LastHeartbeatAt.Equal(now) {
		t.Fatalf("wrong heartbeat state: %+v", s)
	}
	now = now.Add(Freshness)
	_, states = r.Snapshot()
	if states[id].Online || states[id].ConnectionSeconds != 0 {
		t.Fatal("stale heartbeat considered online")
	}
	session.Close()
	next, err := r.Begin(id)
	if err != nil {
		t.Fatal(err)
	}
	session.Close()
	if session.Heartbeat(2) {
		t.Fatal("old connection mutated state")
	}
	_, states = r.Snapshot()
	if !states[id].Online || states[id].LastHeartbeatAt != nil {
		t.Fatal("old connection cleared successor")
	}
	next.Close()
	_, states = r.Snapshot()
	if states[id].Online || states[id].DisconnectedAt == nil {
		t.Fatal("close not recorded")
	}
}

func TestInvalidID(t *testing.T) {
	r := New()
	for _, id := range []string{"", "012345678", "12345678", "12345678a"} {
		if _, err := r.Begin(id); err == nil {
			t.Fatal("invalid ID accepted", id)
		}
	}
}
