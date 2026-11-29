package consent

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func fixture(t *testing.T) (*Engine, *Connection, *Connection, *Connection, *time.Time) {
	t.Helper()
	e := New()
	now := time.Now()
	e.now = func() time.Time { return now }
	open := func(id string) *Connection {
		t.Helper()
		c, err := e.Open(id)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	return e, open("100000001"), open("100000002"), open("100000003"), &now
}

func create(t *testing.T, e *Engine, a, b *Connection) Request {
	t.Helper()
	r, err := e.Create(a, b.id)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestExplicitDecisionAndIsolation(t *testing.T) {
	for _, decision := range []State{Accepted, Declined} {
		t.Run(string(decision), func(t *testing.T) {
			e, a, b, c, _ := fixture(t)
			r := create(t, e, a, b)
			if r.State != Pending || r.RequesterID != a.id || r.TargetID != b.id || len(r.ID) != 64 {
				t.Fatalf("invalid request: %+v", r)
			}
			for _, actor := range []*Connection{a, c, {id: b.id}} {
				if _, err := e.Decide(actor, r.ID, decision); err == nil {
					t.Fatal("unauthorized decision")
				}
			}
			if _, err := e.Cancel(b, r.ID); err == nil {
				t.Fatal("target cancelled")
			}
			if _, err := e.Decide(b, r.ID, Pending); !errors.Is(err, ErrDecision) {
				t.Fatal("invalid state accepted")
			}
			if events, err := e.Events(c); err != nil || len(events) != 0 {
				t.Fatal("request leaked to unrelated device")
			}
			if events, err := e.Events(b); err != nil || len(events) != 1 || events[0] != r {
				t.Fatal("target did not receive request")
			}
			got, err := e.Decide(b, r.ID, decision)
			if err != nil || got.State != decision {
				t.Fatalf("decision: %+v %v", got, err)
			}
			if _, err := e.Decide(b, r.ID, decision); err == nil {
				t.Fatal("replayed decision")
			}
			if _, err := e.Cancel(a, r.ID); err == nil {
				t.Fatal("terminal state changed")
			}
			if events, err := e.Events(a); err != nil || len(events) != 1 || events[0].State != decision {
				t.Fatal("requester did not receive outcome")
			}
		})
	}
}

func TestExpiryAndRetention(t *testing.T) {
	e, a, b, _, now := fixture(t)
	r := create(t, e, a, b)
	*now = now.Add(TTL)
	if _, err := e.Decide(b, r.ID, Accepted); err == nil {
		t.Fatal("accepted expired request")
	}
	events, err := e.Events(a)
	if err != nil || len(events) != 1 || events[0].State != Expired {
		t.Fatal("expiry not reported")
	}
	*now = now.Add(retention)
	if events, err := e.Events(a); err != nil || len(events) != 0 {
		t.Fatal("terminal request retained too long")
	}
}

func TestDisconnectAndReconnect(t *testing.T) {
	e, a, b, _, _ := fixture(t)
	r := create(t, e, a, b)
	if _, err := e.Open(b.id); err == nil {
		t.Fatal("duplicate connection accepted")
	}
	e.Close(b)
	replacement, err := e.Open(b.id)
	if err != nil {
		t.Fatal(err)
	}
	e.Close(b)
	if _, err := e.Decide(replacement, r.ID, Accepted); err == nil {
		t.Fatal("new connection inherited decision")
	}
	if _, err := e.Events(b); err == nil {
		t.Fatal("stale connection read events")
	}
	if events, err := e.Events(replacement); err != nil || len(events) != 0 {
		t.Fatal("new connection inherited events")
	}
	if events, err := e.Events(a); err != nil || len(events) != 1 || events[0].State != Cancelled {
		t.Fatal("disconnect did not cancel")
	}
	create(t, e, a, replacement)
}

func TestLimitsAndReconnectQuota(t *testing.T) {
	e, a, b, c, now := fixture(t)
	if _, err := e.Create(a, a.id); !errors.Is(err, ErrUnavailable) {
		t.Fatal("self request accepted")
	}
	r := create(t, e, a, b)
	if _, err := e.Create(a, b.id); !errors.Is(err, ErrBusy) {
		t.Fatal("duplicate request accepted")
	}
	if _, err := e.Create(c, b.id); !errors.Is(err, ErrBusy) {
		t.Fatal("busy target accepted")
	}
	if _, err := e.Cancel(a, r.ID); err != nil {
		t.Fatal(err)
	}
	e.Close(a)
	a, err := e.Open(a.id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Create(a, b.id); !errors.Is(err, ErrRate) {
		t.Fatal("reconnect bypassed rate limit")
	}
	*now = now.Add(rateWindow)
	create(t, e, a, b)
}

func TestCancelDecisionRace(t *testing.T) {
	e, a, b, _, _ := fixture(t)
	r := create(t, e, a, b)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := e.Cancel(a, r.ID)
		results <- err
	}()
	go func() {
		defer wg.Done()
		_, err := e.Decide(b, r.ID, Accepted)
		results <- err
	}()
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("successful transitions: %d", successes)
	}
}

func TestUnknownRequestAndRestart(t *testing.T) {
	e, a, b, _, _ := fixture(t)
	if _, err := e.Create(a, "999999999"); !errors.Is(err, ErrUnavailable) {
		t.Fatal("unknown target accepted")
	}
	r := create(t, e, a, b)
	restarted := New()
	fresh, err := restarted.Open(b.id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Decide(fresh, r.ID, Accepted); err == nil {
		t.Fatal("request survived restart")
	}
	if _, err := e.Decide(b, "unknown", Accepted); err == nil {
		t.Fatal("unknown request accepted")
	}
}

func TestAcceptedStateEndsForEitherParticipantWithoutClosingLinks(t *testing.T) {
	for _, ender := range []string{"requester", "target"} {
		t.Run(ender, func(t *testing.T) {
			e, a, b, other, _ := fixture(t)
			r := create(t, e, a, b)
			accepted, err := e.Decide(b, r.ID, Accepted)
			if err != nil || accepted.State != Accepted {
				t.Fatalf("accept: %+v %v", accepted, err)
			}
			if _, err := e.Create(a, other.id); !errors.Is(err, ErrBusy) {
				t.Fatalf("requester was not held busy: %v", err)
			}
			if _, err := e.Create(other, b.id); !errors.Is(err, ErrBusy) {
				t.Fatalf("target was not held busy: %v", err)
			}
			if _, err := e.End(other, r.ID); !errors.Is(err, ErrRequest) {
				t.Fatal("unrelated participant ended state")
			}
			if _, err := e.End(&Connection{id: a.id}, r.ID); !errors.Is(err, ErrConnection) {
				t.Fatal("stale handle ended state")
			}
			actor := a
			if ender == "target" {
				actor = b
			}
			ended, err := e.End(actor, r.ID)
			if err != nil || ended.State != Ended {
				t.Fatalf("end by %s: %+v %v", ender, ended, err)
			}
			if _, err := e.End(b, r.ID); !errors.Is(err, ErrRequest) {
				t.Fatal("replayed end accepted")
			}
			for _, peer := range []*Connection{a, b} {
				events, err := e.Events(peer)
				if err != nil || len(events) != 1 || events[0].State != Ended {
					t.Fatalf("end not visible to %s: %+v %v", peer.id, events, err)
				}
			}
			// Links stay alive, can create fresh invitations without reenrollment.
			create(t, e, a, b)
		})
	}
}

func TestAcceptedStateEndsOnDisconnectOrDeadline(t *testing.T) {
	t.Run("disconnect", func(t *testing.T) {
		e, a, b, _, _ := fixture(t)
		r := create(t, e, a, b)
		if _, err := e.Decide(b, r.ID, Accepted); err != nil {
			t.Fatal(err)
		}
		e.Close(a)
		events, err := e.Events(b)
		if err != nil || len(events) != 1 || events[0].State != Ended {
			t.Fatalf("remote disconnect not observed: %+v %v", events, err)
		}
		if _, err := e.End(b, r.ID); !errors.Is(err, ErrRequest) {
			t.Fatal("ended link accepted second end")
		}
	})
	t.Run("deadline", func(t *testing.T) {
		e, a, b, _, now := fixture(t)
		r := create(t, e, a, b)
		if _, err := e.Decide(b, r.ID, Accepted); err != nil {
			t.Fatal(err)
		}
		*now = now.Add(LiveFreshness)
		events, err := e.Events(a)
		if err != nil || len(events) != 1 || events[0].State != Ended {
			t.Fatalf("session failed to expire: %+v %v", events, err)
		}
		if _, err := e.End(b, r.ID); !errors.Is(err, ErrRequest) {
			t.Fatal("expired accepted state resumed")
		}
	})
}

func TestAcceptedStateRenewsWithBothAuthenticatedHeartbeats(t *testing.T) {
    e, a, b, c, now := fixture(t)
    r := create(t, e, a, b)
    if _, err := e.Decide(b, r.ID, Accepted); err != nil { t.Fatal(err) }
    initial := now.Add(LiveFreshness)
    for i := 0; i < 12; i++ {
        *now = now.Add(10*time.Second)
        if !e.Heartbeat(a) || !e.Heartbeat(b) {
            t.Fatal("authenticated heartbeat unexpectedly rejected")
        }
        events, err := e.Events(a)
        if err != nil || len(events) != 1 || events[0].State != Accepted ||
            !events[0].ExpiresAt.After(*now) {
            t.Fatalf("session did not remain active: %+v %v",events,err)
        }
    }
    if !now.After(initial) { t.Fatal("test did not exceed original limit") }
    // A different authenticated connection never extends this pair.
    *now = now.Add(10*time.Second)
    if !e.Heartbeat(c) { t.Fatal("independent peer lost its connection") }
    if !e.Heartbeat(a) { t.Fatal("viewer heartbeat failed") }
    *now = now.Add(6*time.Second)
    events, err := e.Events(a)
    if err != nil || len(events)!=1 || events[0].State != Ended {
        t.Fatalf("absent host remained authorized: %+v %v",events,err)
    }
    if !e.Heartbeat(b) { t.Fatal("device heartbeat rejected") }
    events, err = e.Events(b)
    if err != nil || len(events)!=1 || events[0].State != Ended {
        t.Fatalf("expired grant revived: %+v %v",events,err)
    }
}
func TestHeartbeatRejectsStaleAndDisconnectedHandles(t *testing.T) {
    e,a,b,_,_:=fixture(t)
    if e.Heartbeat(&Connection{id:a.id}) { t.Fatal("accepted a spoofed handle") }
    r:=create(t,e,a,b)
    if _,err:=e.Decide(b,r.ID,Accepted);err!=nil{t.Fatal(err)}
    e.Close(a)
    if e.Heartbeat(a) {t.Fatal("disconnected handle renewed a session")}
    replacement,err:=e.Open(a.id)
    if err!=nil{t.Fatal(err)}
    if !e.Heartbeat(replacement){t.Fatal("replacement failed to heartbeat")}
    events,err:=e.Events(b)
    if err!=nil||len(events)!=1||events[0].State!=Ended{t.Fatalf("replacement resumed old grant: %+v %v",events,err)}
}
