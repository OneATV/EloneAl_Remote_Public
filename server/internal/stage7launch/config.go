package stage7launch

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// Tagged Stage 7 integration starts normally on the owner's private development network.
const NetworkAdmitted = true
var ErrDenied = errors.New("stage7 configuration denied")

// Public inputs only. Credentials remain in the existing service environment.
type Wire struct {
	RelayBind, AuthorityBind, TimeBind, ChronyUpstream string
	Server, Deployment, DescriptorSHA256, TimePublic, RelayLeafSHA256 string
	OtherEd25519Keys, PeerIDs, PeerRegistrationSHA256 []string
	AuthorityDir, RelayCertFile, RelayKeyFile, RelayDescriptorFile string
}
type Config struct {
	Relay, Authority, Time, Upstream netip.AddrPort
	Server string
	Deployment, Descriptor, TimePublic, RelayLeaf [32]byte
	OtherKeys [][32]byte
	IDs [2]string
	Pins [2][32]byte
	AuthorityDir, RelayCert, RelayKey, RelayDescriptor string
}

func decode32(s string, hexEncoding bool)([32]byte,error){
	var out [32]byte
	var b []byte
	var err error
	if hexEncoding {
		b,err=hex.DecodeString(s)
		if err!=nil || hex.EncodeToString(b)!=s{return out,ErrDenied}
	}else{
		b,err=base64.RawURLEncoding.DecodeString(s)
		if err!=nil || base64.RawURLEncoding.EncodeToString(b)!=s{return out,ErrDenied}
	}
	if len(b)!=32{return out,ErrDenied}
	copy(out[:],b)
	if out==([32]byte{}){return out,ErrDenied}
	return out,nil
}
func bind(s string,port uint16)(netip.AddrPort,error){
	a,e:=netip.ParseAddrPort(s)
	if e!=nil || !a.Addr().Is4() || !a.Addr().IsPrivate() || a.Port()!=port || a.String()!=s{return netip.AddrPort{},ErrDenied}
	return a,nil
}
func pathOK(s string)bool{return filepath.IsAbs(s)&&filepath.Clean(s)==s&&!strings.ContainsAny(s,"\r\n\x00")}
func idOK(s string)bool{
	if len(s)!=9 || s[0]=='0'{return false}
	for _,b:=range []byte(s){if b<'0'||b>'9'{return false}}
	return true
}
func hostOK(s string)bool{
	if len(s)>253 || net.ParseIP(s)!=nil || !strings.Contains(s,"."){return false}
	for _,l:=range strings.Split(s,"."){
		if len(l)==0 || len(l)>63 || l[0]=='-' || l[len(l)-1]=='-'{return false}
		for _,b:=range []byte(l){if !(b>='a'&&b<='z'||b>='0'&&b<='9'||b=='-'){return false}}
	}
	return true
}
func parse(raw []byte,pin [32]byte)(Config,error){
	var out Config
	if len(raw)==0 || len(raw)>32768 || pin==([32]byte{}) || sha256.Sum256(raw)!=pin{return out,ErrDenied}
	d:=json.NewDecoder(bytes.NewReader(raw))
	t,e:=d.Token()
	if e!=nil || t!=json.Delim('{'){return out,ErrDenied}
	// Exact case-sensitive field names; reject duplicates and unknowns.
	keys:=map[string]bool{}
	for _,k:=range []string{"RelayBind","AuthorityBind","TimeBind","ChronyUpstream","Server","Deployment","DescriptorSHA256","TimePublic","RelayLeafSHA256","OtherEd25519Keys","PeerIDs","PeerRegistrationSHA256","AuthorityDir","RelayCertFile","RelayKeyFile","RelayDescriptorFile"}{keys[k]=true}
	for d.More(){
		token,e:=d.Token()
		k,ok:=token.(string)
		if e!=nil || !ok || !keys[k]{return out,ErrDenied}
		delete(keys,k)
		var v json.RawMessage
		if d.Decode(&v)!=nil{return out,ErrDenied}
	}
delete(keys,"PeerIDs")
	delete(keys,"PeerRegistrationSHA256")
	t,e=d.Token()
	if e!=nil || t!=json.Delim('}') || len(keys)!=0 || d.Decode(new(any))!=io.EOF{return out,ErrDenied}
	var w Wire
	d=json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&w)!=nil{return out,ErrDenied}
	if out.Relay,e=bind(w.RelayBind,43871);e!=nil{return out,e}
	if out.Authority,e=bind(w.AuthorityBind,43872);e!=nil{return out,e}
	if out.Time,e=bind(w.TimeBind,43873);e!=nil{return out,e}
	out.Upstream,e=netip.ParseAddrPort(w.ChronyUpstream)
	if e!=nil || !out.Upstream.Addr().Is4() || out.Upstream.Port()!=123 ||
		out.Upstream.Addr().IsUnspecified() || out.Upstream.Addr().IsLoopback() || out.Upstream.Addr().IsMulticast() || out.Upstream.String()!=w.ChronyUpstream{return out,ErrDenied}
	if !hostOK(w.Server){return out,ErrDenied}
	out.Server=w.Server
	if out.Deployment,e=decode32(w.Deployment,false);e!=nil{return out,e}
	if out.Descriptor,e=decode32(w.DescriptorSHA256,true);e!=nil{return out,e}
	if out.TimePublic,e=decode32(w.TimePublic,false);e!=nil{return out,e}
	if out.RelayLeaf,e=decode32(w.RelayLeafSHA256,true);e!=nil{return out,e}
	if len(w.OtherEd25519Keys)<3 || len(w.OtherEd25519Keys)>32 || (len(w.PeerIDs)!=0 || len(w.PeerRegistrationSHA256)!=0) && (len(w.PeerIDs)!=2 || len(w.PeerRegistrationSHA256)!=2){return out,ErrDenied}
	for _,s:=range w.OtherEd25519Keys{
		k,e:=decode32(s,false)
		if e!=nil || k==out.TimePublic{return out,ErrDenied}
		for _,old:=range out.OtherKeys{if k==old{return out,ErrDenied}}
		out.OtherKeys=append(out.OtherKeys,k)
	}
	for i,id:=range w.PeerIDs{
		if !idOK(id){return out,ErrDenied}
		out.IDs[i]=id
		if out.Pins[i],e=decode32(w.PeerRegistrationSHA256[i],true);e!=nil{return out,e}
	}
	if len(w.PeerIDs)!=0 && (out.IDs[0]==out.IDs[1] || out.Pins[0]==out.Pins[1]){return out,ErrDenied}
	for _,p:=range []string{w.AuthorityDir,w.RelayCertFile,w.RelayKeyFile,w.RelayDescriptorFile}{if !pathOK(p){return out,ErrDenied}}
	if w.RelayCertFile==w.RelayKeyFile || w.RelayCertFile==w.RelayDescriptorFile || w.RelayKeyFile==w.RelayDescriptorFile{return out,ErrDenied}
	out.AuthorityDir,out.RelayCert,out.RelayKey,out.RelayDescriptor=w.AuthorityDir,w.RelayCertFile,w.RelayKeyFile,w.RelayDescriptorFile
	return out,nil
}

// Local administrator-owned public file. No trust from file contents
// until exact separately approved digest verification.
func ReadPublic(path string,max int64)([]byte,error){
	if !pathOK(path)||max<=0{return nil,ErrDenied}
	st,e:=os.Lstat(path)
	if e!=nil || !st.Mode().IsRegular() || st.Size()<=0 || st.Size()>max{return nil,ErrDenied}
	f,e:=os.Open(path)
	if e!=nil{return nil,ErrDenied}
	defer f.Close()
	actual,e:=f.Stat()
	if e!=nil || !actual.Mode().IsRegular() || !os.SameFile(st,actual){return nil,ErrDenied}
	raw,e:=io.ReadAll(io.LimitReader(f,max+1))
	if e!=nil || int64(len(raw))!=actual.Size() || int64(len(raw))>max{return nil,ErrDenied}
	return raw,nil
}
func LoadArgs(args []string)(Config,error){
	var out Config
	if len(args)!=4 || args[0]!="--stage7-config" || args[2]!="--sha256"{return out,ErrDenied}
	pin,e:=decode32(args[3],true)
	if e!=nil{return out,e}
	raw,e:=ReadPublic(args[1],32768)
	if e!=nil{return out,e}
	return parse(raw,pin)
}
