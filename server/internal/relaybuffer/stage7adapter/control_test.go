//go:build stage7_adapter_candidate

package stage7adapter

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func syntheticProbeProof(t *testing.T,profile,server string) (*probeChallenge,[]byte,[32]byte) {
	t.Helper()
	seed:=make([]byte,32)
	var nonce probeToken
	for i:=range seed { seed[i]=byte(i);nonce[i]=byte(i+32) }
	k:=ed25519.NewKeyFromSeed(seed)
	pub:=k.Public().(ed25519.PublicKey)
	keyText:=base64.RawURLEncoding.EncodeToString(pub)
	nonceText:=base64.RawURLEncoding.EncodeToString(nonce[:])
	transcript,err:=probeTranscript(profile,server,nonceText,keyText)
	if err!=nil { t.Fatal(err) }
	sig:=base64.RawURLEncoding.EncodeToString(ed25519.Sign(k,transcript))
	body,err:=json.Marshal(map[string]string{"type":"proof","public_key":keyText,"signature":sig})
	if err!=nil { t.Fatal(err) }
	ch:=&probeChallenge{server:server,nonce:nonce}
	if _,err:=ch.message();err!=nil { t.Fatal(err) }
	if !ch.completeWrite(true) { t.Fatal("challenge write") }
	return ch,body,sha256.Sum256(pub)
}

func TestProbePoPKnownAnswerAndOneUse(t *testing.T) {
	ch,body,fp:=syntheticProbeProof(t,controlProtocol,"relay.test")
	if !bytes.Contains(body,[]byte("wRc2FWwBqyIe8toOB6UknHoMYEQm9Lej7SzdDFb1OsFf8wEkeLKm6adctOWY8NbdQ9jhoFRrRRoDWNU_4QNMBg")) { t.Fatal("known answer") }
	if _,err:=ch.message();err==nil { t.Fatal("reissued challenge") }
	v,err:=ch.verify(controlProtocol,body)
	if err!=nil || v.fingerprint!=fp || sha256.Sum256(v.publicKey[:])!=fp { t.Fatal("valid proof",err) }
	if _,err:=ch.verify(controlProtocol,body);err==nil { t.Fatal("replay") }
}

func TestProbePoPCrossDomainAndFailureConsumed(t *testing.T) {
	for _,p:=range []string{"", "eloneal-consent-v1","eloneal-link-v1"} {
		ch,b,_:=syntheticProbeProof(t,controlProtocol,"relay.test")
		if _,err:=ch.verify(p,b);err==nil { t.Fatal("wrong profile") }
		if _,err:=ch.verify(controlProtocol,b);err==nil { t.Fatal("retry") }
	}
	ch,b,_:=syntheticProbeProof(t,controlProtocol,"relay.test")
	ch.server="other.test"
	if _,err:=ch.verify(controlProtocol,b);err==nil { t.Fatal("wrong identity") }
	ch,b,_=syntheticProbeProof(t,controlProtocol,"relay.test")
	ch.nonce[0]^=1
	if _,err:=ch.verify(controlProtocol,b);err==nil { t.Fatal("wrong nonce") }
	ch,b,_=syntheticProbeProof(t,controlProtocol,"relay.test")
	ch.delivered=false
	if _,err:=ch.verify(controlProtocol,b);err==nil { t.Fatal("proof before challenge") }
}

func TestProbePoPStrictKeyAndEncoding(t *testing.T) {
	ch,b,_:=syntheticProbeProof(t,controlProtocol,"relay.test")
	var obj map[string]string
	if err:=json.Unmarshal(b,&obj);err!=nil { t.Fatal(err) }
	obj["signature"]+="="
	b,_=json.Marshal(obj)
	if _,err:=ch.verify(controlProtocol,b);err==nil { t.Fatal("padded signature") }
	ch,b,_=syntheticProbeProof(t,controlProtocol,"relay.test")
	if err:=json.Unmarshal(b,&obj);err!=nil { t.Fatal(err) }
	key:=make([]byte,32);key[0]=1
	obj["public_key"]=base64.RawURLEncoding.EncodeToString(key)
	b,_=json.Marshal(obj)
	if _,err:=ch.verify(controlProtocol,b);err==nil { t.Fatal("identity point") }
	for _,name:=range []string{"","relay.test\n","relay.test:443","-relay.test","relay..test"} {
		if validProbeDNS(name) { t.Fatal("invalid relay DNS",name) }
	}
}

func attachInput(seq string,r probeToken) []byte {
	return []byte(`{"type":"probe_attach","seq":`+seq+`,"request_id":"`+hex.EncodeToString(r[:])+`"}`)
}

func TestProbeCommandStrictAndLegacyCompatible(t *testing.T) {
	req:=pairSample(7)
	cmd,err:=decodeProbeCommand(attachInput("1",req),1)
	if err!=nil || !cmd.attach || cmd.request!=req { t.Fatal("valid attach",err) }
	legacy,err:=decodeProbeCommand([]byte(`{"type":"poll","seq":1,"after":""}`),1)
	if err!=nil || legacy.attach || legacy.legacy.Type!="poll" { t.Fatal("legacy poll",err) }
	good:=string(attachInput("1",req))
	for _,bad:=range []string{
		good+"{}",strings.Replace(good,`"seq":1`,`"seq":1,"seq":1`,1),
		strings.Replace(good,`"seq":1`,`"seq":1.0`,1),
		strings.Replace(good,`"seq":1`,`"seq":"1"`,1),
		strings.Replace(good,`"seq":1`,`"seq":2`,1),
		strings.Replace(good,`"seq":1`,`"seq":1,"role":"host"`,1),
		string(attachInput("1",probeToken{})),
	} {
		if _,err:=decodeProbeCommand([]byte(bad),1);err==nil { t.Fatal("malformed accepted",bad) }
	}
	if _,err:=decodeProbeCommand(attachInput("18446744073709551615",req),math.MaxUint64);err==nil { t.Fatal("sequence wrap") }
}

func TestProbeSequenceAndAttachAck(t *testing.T) {
	s:=newProbeSequence()
	cmd,err:=s.begin(attachInput("1",pairSample(7)))
	if err!=nil { t.Fatal(err) }
	tok:=pairSample(9)
	out,err:=probeAttachAck(cmd,tok,true)
	if err!=nil { t.Fatal(err) }
	want:=`{"type":"probe_attach_ack","seq":1,"request_id":"`+hex.EncodeToString(cmd.request[:])+`","result":"ok","ticket":"`+hex.EncodeToString(tok[:])+`"}`
	if string(out)!=want { t.Fatal("ACK mismatch") }
	if _,err:=probeAttachAck(cmd,probeToken{},true);err==nil { t.Fatal("zero success token") }
	if _,err:=probeAttachAck(cmd,tok,false);err==nil { t.Fatal("token on denial") }
	if !s.complete(1,true) { t.Fatal("completion") }
	if _,err:=s.begin(attachInput("2",pairSample(7)));err!=nil { t.Fatal(err) }
	if _,err:=s.begin(attachInput("3",pairSample(7)));err==nil || s.complete(2,true) { t.Fatal("overlapping command") }
	s=newProbeSequence()
	if _,err:=s.begin(attachInput("1",pairSample(7)));err!=nil { t.Fatal(err) }
	if s.complete(1,false) { t.Fatal("failed write") }
	if _,err:=s.begin(attachInput("2",pairSample(7)));err==nil { t.Fatal("revived sequence") }
}

func TestProbeChallengeFailedWriteAndStrictAttachDenial(t *testing.T) {
	ch,b,_:=syntheticProbeProof(t,controlProtocol,"relay.test")
	ch.delivered=false
	if ch.completeWrite(false) { t.Fatal("failed write accepted") }
	if ch.completeWrite(true) { t.Fatal("challenge revived") }
	if _,err:=ch.verify(controlProtocol,b);err==nil { t.Fatal("proof after failed challenge") }
	cmd,err:=decodeProbeCommand(attachInput("1",pairSample(7)),1)
	if err!=nil { t.Fatal(err) }
	out,err:=probeAttachAck(cmd,probeToken{},false)
	if err!=nil || !bytes.Contains(out,[]byte(`"result":"rejected","ticket":""`)) { t.Fatal("denial shape",err) }
}
