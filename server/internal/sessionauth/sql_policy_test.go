package sessionauth

import (
	"context"
	"testing"
	"time"
)

func TestIndependentPolicyValidation(t *testing.T) {
	c:=Context{Deployment:Token{1},Request:Token{2},Viewer:Endpoint{"123456789",Token{3}},Host:Endpoint{"987654321",Token{4}}}
	makeRows:=func() []policyRow {
		v,h:=[16]byte{1},[16]byte{2}
		return []policyRow{
			{epoch:4,revision:5,generation:6,id:c.Viewer.ID,installation:v[:],pin:c.Viewer.Leaf[:],state:1,history:1,exclusive:1},
			{epoch:4,revision:5,generation:7,id:c.Host.ID,installation:h[:],pin:c.Host.Leaf[:],state:1,history:1,exclusive:1},
		}
	}
	got,err:=validatePolicyRows(c,4,makeRows())
	if err!=nil || got!=(PolicyStamp{4,5,6,7}) { t.Fatal(got,err) }
	for _,mutate:=range []func([]policyRow){
		func(r []policyRow){r[0].state=0},
		func(r []policyRow){r[0].state=2},
		func(r []policyRow){r[0].history=0},
		func(r []policyRow){r[0].exclusive=0},
		func(r []policyRow){r[0].generation=0},
		func(r []policyRow){r[0].epoch=3},
		func(r []policyRow){r[0].revision=6},
		func(r []policyRow){r[0].installation=r[1].installation},
		func(r []policyRow){r[0].pin=r[1].pin},
		func(r []policyRow){r[0].id=r[1].id},
	} {
		rows:=makeRows()
		mutate(rows)
		if _,err:=validatePolicyRows(c,4,rows);err==nil {t.Fatal("invalid snapshot accepted")}
	}
	if _,err:=validatePolicyRows(c,4,makeRows()[:1]);err==nil {t.Fatal("missing peer")}
}

func TestDurableRequestClaimAcrossRestartAndSweep(t *testing.T) {
	now:=time.Now()
	seen:=map[Token]bool{}
	policy:=func(context.Context,Context)(PolicyStamp,error){return PolicyStamp{1,1,1,1},nil}
	claim:=func(_ context.Context,c Context) error {
		if seen[c.Request] {return ErrDenied}
		seen[c.Request]=true
		return nil
	}
	newOwner:=func()*Authorizer{
		a,err:=NewDurable(policy,claim,8)
		if err!=nil {t.Fatal(err)}
		a.now=func()time.Time{return now}
		return a
	}
	c:=Context{Deployment:Token{1},Request:Token{2},Viewer:Endpoint{"123456789",Token{3}},Host:Endpoint{"987654321",Token{4}}}
	v,h:=Principal{c.Viewer},Principal{c.Host}
	ctx:=context.Background()
	a:=newOwner()
	r,err:=a.Join(ctx,c,v)
	if err!=nil {t.Fatal(err)}
	if _,err=a.Join(ctx,c,h);err!=nil {t.Fatal("second participant reclaims ID",err)}
	if err=a.Stop(c,v,r.Attempt);err!=nil {t.Fatal(err)}
	now=now.Add(3*time.Minute)
	if _,err=a.Join(ctx,c,v);err==nil {t.Fatal("claim recreated after sweep")}
	b:=newOwner()
	if _,err=b.Join(ctx,c,h);err==nil {t.Fatal("claim recreated after restart")}
	c.Request=Token{9}
	if _,err=b.Join(ctx,c,h);err!=nil {t.Fatal("new request denied",err)}
}
