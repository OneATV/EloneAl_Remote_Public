package trustedtime

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

const requestHex = "0101070707070707070707070707070707070707070707070707070707070707070756475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c0909090909090909090909090909090909090909090909090909090909090909"
const responseHex = "0101070707070707070707070707070707070707070707070707070707070707070756475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c090909090909090909090909090909090909090909090909090909090909090918ec752fed8eccbc0000000001312d00dbcfe4d359d08ba2bd5ad532899299a7237251fb46b6196293e9222ee9b2fef64ec6e59c99508ad84be91418f82de28953f4ae2ee122ae6f38d1fbd54bd6e309"

type fixtureClock struct {
	at observation
	err error
	calls int
}

func (c *fixtureClock) sample() (observation, error) {
	c.calls++
	return c.at, c.err
}

func fixture(t *testing.T) (*signer, *fixtureClock, []byte) {
	t.Helper()
	var seed [32]byte
	var deployment [32]byte
	for i := range seed { seed[i] = byte(i); deployment[i] = 7 }
	c := &fixtureClock{at: observation{1795939200123456700, 20_000_000}}
	s, err := newSigner(ed25519.NewKeyFromSeed(seed[:]), deployment, c)
	if err != nil { t.Fatal(err) }
	req, err := hex.DecodeString(requestHex)
	if err != nil { t.Fatal(err) }
	return s,c,req
}

func TestKnownAnswer(t *testing.T) {
	s,c,req := fixture(t)
	out,err := s.reply(req, func() bool { return true })
	if err != nil || hex.EncodeToString(out[:]) != responseHex || c.calls != 1 {
		t.Fatal("wire vector mismatch",err)
	}
}

func TestMalformedNeverSamples(t *testing.T) {
	s,c,req := fixture(t)
	for _,i := range []int{0,1,2,34} {
		bad := append([]byte(nil),req...)
		bad[i] ^= 1
		if _,err := s.reply(bad, func() bool { return true }); err == nil { t.Fatal("accepted altered context",i) }
	}
	zero := append([]byte(nil),req...)
	clear(zero[66:])
	for _,bad := range [][]byte{nil,req[:97],append(append([]byte(nil),req...),0),zero} {
		if _,err := s.reply(bad, func() bool { return true }); err == nil { t.Fatal("accepted malformed request") }
	}
	if c.calls != 0 { t.Fatal("sampled on rejected request") }
}

func TestUnhealthyAndOutOfRangeTime(t *testing.T) {
	s,c,req := fixture(t)
	c.err = errDenied
	if _,err := s.reply(req, func() bool { return true }); err == nil { t.Fatal("accepted unavailable source") }
	c.err = nil
	for _,at := range []observation{{0,1},{1,1},{1795939200123456700,0},{1795939200123456700,maxError+1},{^uint64(0),1}} {
		c.at = at
		if out,err := s.reply(req, func() bool { return true }); err == nil || out != ([responseSize]byte{}) { t.Fatal("accepted invalid time",at) }
	}
}

func TestRejectInvalidSignerConfiguration(t *testing.T) {
	var seed [32]byte
	var deployment [32]byte
	deployment[0] = 1
	key := ed25519.NewKeyFromSeed(seed[:])
	c := &fixtureClock{}
	if _,err := newSigner(key, [32]byte{}, c); err == nil { t.Fatal("zero deployment") }
	if _,err := newSigner(key, deployment, nil); err == nil { t.Fatal("missing source") }
	if _,err := newSigner(key[:63], deployment, c); err == nil { t.Fatal("short key") }
	key[63] ^= 1
	if _,err := newSigner(key, deployment, c); err == nil { t.Fatal("inconsistent key") }
}

func TestWithdrawnBeforeOrDuringSampling(t *testing.T) {
	s,c,req:=fixture(t)
	if out,err:=s.reply(req,nil);err==nil || out!=([responseSize]byte{}) || c.calls!=0 {
		t.Fatal("missing exchange guard accepted")
	}
	if out,err:=s.reply(req,func()bool{return false});err==nil || out!=([responseSize]byte{}) || c.calls!=0 {
		t.Fatal("withdrawn exchange sampled")
	}
	if out,err:=s.reply(req,func()bool{return c.calls==0});err==nil || out!=([responseSize]byte{}) || c.calls!=1 {
		t.Fatal("expired after sampling")
	}
}
