package sessionauth

import (
	"context"
	"testing"
	"time"
)

func TestAuthorizationLifecycle(t *testing.T) {
	now := time.Now()
	policy := PolicyStamp{1, 1, 1, 1}
	available := true
	a, err := New(func(_ context.Context, _ Context) (PolicyStamp, error) {
		if !available {
			return PolicyStamp{}, ErrDenied
		}
		return policy, nil
	}, 64)
	if err != nil {
		t.Fatal(err)
	}
	a.now = func() time.Time { return now }
	c := Context{Deployment: Token{1}, Request: Token{2}, Viewer: Endpoint{"123456789", Token{3}}, Host: Endpoint{"987654321", Token{4}}}
	v, h := Principal{c.Viewer}, Principal{c.Host}
	ctx := context.Background()
	if _, err := a.Join(ctx, c, Principal{Endpoint{c.Host.ID, Token{9}}}); err == nil {
		t.Fatal("wrong leaf")
	}
	r, err := a.Join(ctx, c, v)
	if err != nil || r.Ready || r.Lease != 0 {
		t.Fatal("one participant must not grant", r, err)
	}
	if _, err := a.Join(ctx, c, v); err == nil {
		t.Fatal("duplicate join")
	}
	other := c
	other.Request = Token{9}
	if _, err := a.Join(ctx, other, v); err == nil {
		t.Fatal("overlapping attempt")
	}
	now = now.Add(time.Second)
	q, err := a.Join(ctx, c, h)
	if err != nil || !q.Ready || q.Attempt != r.Attempt || q.Lease != 9*time.Second {
		t.Fatal("both participants", q, err)
	}
	if _, err := a.Renew(ctx, c, v, r.Attempt, q.Challenge); err == nil {
		t.Fatal("other role challenge")
	}
	rr, err := a.Renew(ctx, c, v, r.Attempt, r.Challenge)
	if err != nil || !rr.Ready || rr.Lease != 10*time.Second {
		t.Fatal("renew", rr, err)
	}
	if _, err := a.Renew(ctx, c, v, r.Attempt, r.Challenge); err == nil {
		t.Fatal("replay")
	}
	policy.Policy++
	if _, err := a.Renew(ctx, c, v, rr.Attempt, rr.Challenge); err == nil {
		t.Fatal("policy changed")
	}
	if _, err := a.Renew(ctx, c, h, q.Attempt, q.Challenge); err == nil {
		t.Fatal("peer not retired")
	}
	if _, err := a.Join(ctx, c, h); err == nil {
		t.Fatal("retired request")
	}
	c.Request = Token{8}
	r, err = a.Join(ctx, c, v)
	if err != nil {
		t.Fatal(err)
	}
	available = false
	if err := a.Stop(c, v, r.Attempt); err != nil {
		t.Fatal("stop needs no policy", err)
	}
	available = true
	if _, err := a.Join(ctx, c, h); err == nil {
		t.Fatal("stopped attempt reopened")
	}
	c.Request = Token{7}
	r, err = a.Join(ctx, c, v)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(Freshness)
	if _, err := a.Join(ctx, c, h); err == nil {
		t.Fatal("expiry equality must deny")
	}
	c.Request = Token{6}
	available = false
	if _, err := a.Join(ctx, c, v); err == nil {
		t.Fatal("unavailable policy")
	}
	available = true
	policy = PolicyStamp{}
	if _, err := a.Join(ctx, c, v); err == nil {
		t.Fatal("unknown policy")
	}
}

func TestRestartCannotRenew(t *testing.T) {
	check := func(context.Context, Context) (PolicyStamp, error) { return PolicyStamp{1, 1, 1, 1}, nil }
	a, _ := New(check, 2)
	b, _ := New(check, 2)
	c := Context{Deployment: Token{1}, Request: Token{2}, Viewer: Endpoint{"123456789", Token{3}}, Host: Endpoint{"987654321", Token{4}}}
	p := Principal{c.Viewer}
	r, err := a.Join(context.Background(), c, p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Renew(context.Background(), c, p, r.Attempt, r.Challenge); err == nil {
		t.Fatal("old challenge accepted after restart")
	}
}

func TestExtendedFreshnessStillAnchoredAndExpiresAtEquality(t *testing.T) {
	now := time.Now()
	a, err := New(func(context.Context, Context) (PolicyStamp,error) {
		return PolicyStamp{1,1,1,1},nil
	}, 2)
	if err != nil { t.Fatal(err) }
	a.now = func()time.Time{return now}
	c := Context{Deployment:Token{1},Request:Token{2},Viewer:Endpoint{"123456789",Token{3}},Host:Endpoint{"987654321",Token{4}}}
	first,err:=a.Join(context.Background(),c,Principal{c.Viewer})
	if err!=nil {t.Fatal(err)}
	now=now.Add(9*time.Second)
	second,err:=a.Join(context.Background(),c,Principal{c.Host})
	if err!=nil || !second.Ready || second.Lease!=time.Second {t.Fatal("original participant anchor",second,err)}
	now=now.Add(time.Second)
	if _,err:=a.Renew(context.Background(),c,Principal{c.Viewer},first.Attempt,first.Challenge);err==nil{t.Fatal("expired participant revived")}
}
