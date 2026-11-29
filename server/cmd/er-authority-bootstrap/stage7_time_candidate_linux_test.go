//go:build linux && closed_pilot_candidate

package main

import (
	"crypto/ed25519"
	"net/netip"
	"testing"
)

func stage7ConfigFixture()(stage7TimeConfig,netip.AddrPort){
	return stage7TimeConfig{deployment:[32]byte{1},public:[32]byte{2},
		bind:netip.MustParseAddrPort("192.168.1.2:43873"),
		upstream:netip.MustParseAddrPort("192.0.2.1:123"),
		forbidden:[][32]byte{{3},{4},{5}}},netip.MustParseAddrPort("192.168.1.2:43872")
}

func TestStage7TimeStartupRejectsInvalidContext(t *testing.T){
	c,a:=stage7ConfigFixture()
	if err:=c.validate(a,c.deployment);err!=nil{t.Fatal(err)}
	for _,change:=range []func(*stage7TimeConfig){
		func(c *stage7TimeConfig){c.deployment=[32]byte{}},
		func(c *stage7TimeConfig){c.public=[32]byte{}},
		func(c *stage7TimeConfig){c.bind=a},
		func(c *stage7TimeConfig){c.bind=netip.MustParseAddrPort("0.0.0.0:43873")},
		func(c *stage7TimeConfig){c.upstream=netip.MustParseAddrPort("127.0.0.1:123")},
		func(c *stage7TimeConfig){c.forbidden=nil},
		func(c *stage7TimeConfig){c.forbidden[0]=c.public},
	}{
		x,_:=stage7ConfigFixture()
		change(&x)
		if x.validate(a,c.deployment)==nil{t.Fatal("invalid startup accepted")}
	}
}

func TestStage7TimeKeyMatchAndSingleOwnership(t *testing.T){
	key:=ed25519.NewKeyFromSeed(make([]byte,32))
	var expected [32]byte
	copy(expected[:],key.Public().(ed25519.PublicKey))
	if !matchStage7TimeKey(key,expected){t.Fatal("correct key denied")}
	if matchStage7TimeKey(key,[32]byte{1}) || matchStage7TimeKey(key[:63],expected){
		t.Fatal("wrong key accepted")
	}
	bad:=append(ed25519.PrivateKey(nil),key...)
	bad[0]^=1
	if matchStage7TimeKey(bad,expected){t.Fatal("malformed private key accepted")}
	start:=&stage7TimeStartup{key:key}
	taken:=start.take()
	if len(taken)!=ed25519.PrivateKeySize || start.take()!=nil{t.Fatal("ownership not consumed")}
	clear(taken)
	start.retire()
}
