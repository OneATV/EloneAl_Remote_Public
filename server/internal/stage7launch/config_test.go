package stage7launch

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)
func configFixture()Wire{
	pub:=func(b byte)string{return base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(string(b),32)))}
	dig:=func(b byte)string{return hex.EncodeToString([]byte(strings.Repeat(string(b),32)))}
	return Wire{RelayBind:"192.168.1.2:43871",AuthorityBind:"192.168.1.2:43872",TimeBind:"192.168.1.2:43873",
		ChronyUpstream:"192.168.1.1:123",Server:"relay.example",Deployment:pub(1),DescriptorSHA256:dig(2),
		TimePublic:pub(3),OtherEd25519Keys:[]string{pub(4),pub(5),pub(6)},PeerIDs:[]string{"123456789","987654321"},
		PeerRegistrationSHA256:[]string{dig(7),dig(8)},RelayLeafSHA256:dig(9),AuthorityDir:"/tmp/authority",
		RelayCertFile:"/tmp/cert",RelayKeyFile:"/tmp/key",RelayDescriptorFile:"/tmp/descriptor"}
}
func TestPinnedConfig(t *testing.T){
	raw,_:=json.Marshal(configFixture())
	if _,e:=parse(raw,sha256.Sum256(raw));e!=nil{t.Fatal(e)}
	if _,e:=parse(raw,[32]byte{1});e==nil{t.Fatal("unapproved bytes")}
	duplicate:=append([]byte("{\"Server\":\"evil.example\","),raw[1:]...)
	if _,e:=parse(duplicate,sha256.Sum256(duplicate));e==nil{t.Fatal("duplicate")}
	for _,change:=range []func(*Wire){
		func(w *Wire){w.RelayBind="0.0.0.0:43871"},
		func(w *Wire){w.TimeBind=w.AuthorityBind},
		func(w *Wire){w.PeerIDs[1]=w.PeerIDs[0]},
		func(w *Wire){w.PeerRegistrationSHA256[1]=w.PeerRegistrationSHA256[0]},
		func(w *Wire){w.OtherEd25519Keys[0]=w.TimePublic},
		func(w *Wire){w.RelayKeyFile=w.RelayCertFile},
	}{
		w:=configFixture();change(&w);raw,_:=json.Marshal(w)
		if _,e:=parse(raw,sha256.Sum256(raw));e==nil{t.Fatal("invalid configuration accepted")}
	}
}
