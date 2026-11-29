//go:build stage7_adapter_candidate

package stage7adapter

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	"elonealremote/server/internal/consent"
	"elonealremote/server/internal/identity"
)

const probePoPDomain = "EloneAl-Remote/consent-probe/v2"

var errControl = errors.New("stage7 control denied")

// The DNS name is the preconfigured, previously validated relay identity,
// not the HTTP Host or a field supplied by the peer. Never normalize it.
func validProbeDNS(name string) bool {
	if len(name)==0 || len(name)>253 { return false }
	for _,label:=range strings.Split(name,".") {
		if len(label)==0 || len(label)>63 || label[0]=='-' || label[len(label)-1]=='-' { return false }
		for _,c:=range []byte(label) {
			if !(c>='a'&&c<='z'||c>='A'&&c<='Z'||c>='0'&&c<='9'||c=='-') { return false }
		}
	}
	return true
}

func canonicalProbeBase64(s string,n int) ([]byte,bool) {
	if len(s)!=base64.RawURLEncoding.EncodedLen(n) { return nil,false }
	b,err:=base64.RawURLEncoding.Strict().DecodeString(s)
	return b,err==nil && len(b)==n && base64.RawURLEncoding.EncodeToString(b)==s
}

func probeTranscript(profile,server,nonce,key string) ([]byte,error) {
	if profile!=controlProtocol || !validProbeDNS(server) { return nil,errControl }
	if _,ok:=canonicalProbeBase64(nonce,32);!ok { return nil,errControl }
	if _,ok:=canonicalProbeBase64(key,32);!ok { return nil,errControl }
	return []byte(probePoPDomain+"\n"+server+"\n"+nonce+"\n"+key),nil
}

// One private challenge per already upgraded control socket. The sole
// socket owner generates it using OS entropy, sends once, verifies once.
// No active registration lookup or permission follows from PoP alone.
type probeChallenge struct {
	server string
	nonce probeToken
	issued,delivered,used bool
}

func newProbeChallenge(profile,server string) (*probeChallenge,error) {
	if profile!=controlProtocol || !validProbeDNS(server) { return nil,errControl }
	var n probeToken
	if _,err:=rand.Read(n[:]);err!=nil || n==(probeToken{}) { return nil,errControl }
	return &probeChallenge{server:server,nonce:n},nil
}

func (c *probeChallenge) message() ([]byte,error) {
	if c==nil || c.issued || c.used || !validProbeDNS(c.server) || c.nonce==(probeToken{}) { return nil,errControl }
	// Consume issuance before returning bytes. Actual complete write
	// must be confirmed by the sole writer before proof verification.
	c.issued=true
	return json.Marshal(struct {
		Type string `json:"type"`
		Server string `json:"server_identity"`
		Nonce string `json:"nonce"`
	}{"challenge",c.server,base64.RawURLEncoding.EncodeToString(c.nonce[:])})
}

// A failed/ambiguous write consumes the challenge permanently.
func (c *probeChallenge) completeWrite(success bool) bool {
	if c==nil { return false }
	if c.used || !c.issued || c.delivered || !success {
		c.used=true
		c.nonce=probeToken{}
		return false
	}
	c.delivered=true
	return true
}

type verifiedProbeKey struct {
	publicKey [32]byte
	fingerprint [32]byte
}

// This establishes only possession of the registration key. The caller
// must still validate approval/perimeter, current active registration,
// presence and the existing consent owner before authenticating a handle.
func (c *probeChallenge) verify(profile string,body []byte) (verifiedProbeKey,error) {
	var out verifiedProbeKey
	if c==nil || c.used { return out,errControl }
	c.used=true
	nonce:=c.nonce
	c.nonce=probeToken{}
	if !c.delivered || nonce==(probeToken{}) || profile!=controlProtocol { return out,errControl }
	keyText,sigText,err:=consent.DecodeProof(body)
	if err!=nil { return out,errControl }
	key,ok:=canonicalProbeBase64(keyText,32)
	sig,sigOK:=canonicalProbeBase64(sigText,64)
	if !ok || !sigOK || !identity.ValidPublicKey(key) { return out,errControl }
	transcript,err:=probeTranscript(profile,c.server,base64.RawURLEncoding.EncodeToString(nonce[:]),keyText)
	if err!=nil || !ed25519.Verify(ed25519.PublicKey(key),transcript,sig) { return out,errControl }
	copy(out.publicKey[:],key)
	out.fingerprint=sha256.Sum256(key)
	return out,nil
}

type probeCommand struct {
	seq uint64
	legacy consent.Command
	attach bool
	request probeToken
}

// Only the new attach object is parsed here; existing v1 command shapes
// and semantics use the actual consent parser, with no new legacy path.
func decodeProbeCommand(body []byte,expected uint64) (probeCommand,error) {
	var out probeCommand
	if expected==0 || expected==math.MaxUint64 || len(body)==0 || len(body)>controlMessageMax || !utf8.Valid(body) { return out,errControl }
	if old,err:=consent.DecodeCommand(body,expected);err==nil {
		return probeCommand{seq:expected,legacy:old},nil
	}
	d:=json.NewDecoder(bytes.NewReader(body))
	t,err:=d.Token()
	if err!=nil || t!=json.Delim('{') { return out,errControl }
	fields:=make(map[string]json.RawMessage,3)
	for d.More() {
		t,err=d.Token()
		k,ok:=t.(string)
		if err!=nil || !ok || len(fields)>=3 { return out,errControl }
		switch k {case "type","seq","request_id":default:return out,errControl}
		if _,exists:=fields[k];exists { return out,errControl }
		var value json.RawMessage
		if d.Decode(&value)!=nil { return out,errControl }
		fields[k]=value
	}
	t,err=d.Token()
	if err!=nil || t!=json.Delim('}') || len(fields)!=3 { return out,errControl }
	var extra any
	if d.Decode(&extra)!=io.EOF { return out,errControl }
	str:=func(k string)(string,bool){
		v:=fields[k]
		var value string
		if len(v)==0 || v[0]!='"' || json.Unmarshal(v,&value)!=nil { return "",false }
		return value,true
	}
	kind,ok:=str("type")
	req,reqOK:=str("request_id")
	seq,err:=strconv.ParseUint(string(fields["seq"]),10,64)
	if !ok || kind!="probe_attach" || !reqOK || err!=nil || seq!=expected ||
		len(req)!=64 || req!=strings.ToLower(req) { return out,errControl }
	var request probeToken
	n,err:=hex.Decode(request[:],[]byte(req))
	if err!=nil || n!=32 || request==(probeToken{}) { return out,errControl }
	return probeCommand{seq:seq,attach:true,request:request},nil
}

// Every command is consumed before dispatch. A new command cannot enter
// while the prior response is in flight. This is local socket sequencing,
// not an alternative to current consent/presence and Authority checks.
type probeSequence struct {
	next,pending uint64
	terminal bool
}

func newProbeSequence() probeSequence { return probeSequence{next:1} }

func (s *probeSequence) begin(body []byte) (probeCommand,error) {
	if s==nil || s.terminal || s.pending!=0 {
		if s!=nil { s.terminal=true }
		return probeCommand{},errControl
	}
	cmd,err:=decodeProbeCommand(body,s.next)
	if err!=nil { s.terminal=true; return probeCommand{},errControl }
	s.pending=cmd.seq
	s.next++
	return cmd,nil
}

func (s *probeSequence) complete(seq uint64,success bool) bool {
	if s==nil { return false }
	if s.terminal || s.pending==0 || seq!=s.pending || !success {
		s.terminal=true
		s.pending=0
		return false
	}
	s.pending=0
	return true
}

func probeAttachAck(cmd probeCommand,ticket probeToken,accepted bool) ([]byte,error) {
	if !cmd.attach || cmd.seq==0 || cmd.seq==math.MaxUint64 || cmd.request==(probeToken{}) ||
		accepted==(ticket==(probeToken{})) { return nil,errControl }
	result,tokenText:="rejected",""
	if accepted {
		result="ok"
		tokenText=hex.EncodeToString(ticket[:])
	}
	return json.Marshal(struct {
		Type string `json:"type"`
		Seq uint64 `json:"seq"`
		Request string `json:"request_id"`
		Result string `json:"result"`
		Ticket string `json:"ticket"`
	}{"probe_attach_ack",cmd.seq,hex.EncodeToString(cmd.request[:]),result,tokenText})
}
