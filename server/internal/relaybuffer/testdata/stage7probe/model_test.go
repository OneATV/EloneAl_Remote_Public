// Disconnected candidate. testdata is ignored by Go package discovery.
// No listener, sockets, timers, database, real registration or goroutines.
package stage7probe

import (
 "bytes"
 "crypto/ed25519"
 "crypto/sha256"
 "encoding/base64"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "math"
 "strconv"
 "strings"
 "testing"
 "unicode/utf8"
)
const profile = "eloneal-consent-probe-v2"
const domain = "EloneAl-Remote/consent-probe/v2"
type token [32]byte
type role uint8
const ( viewer role = 0; host role = 1 )
var rejected = errors.New("probe rejected")
func canonical(s string, size int) ([]byte,bool) {
 b,e:=base64.RawURLEncoding.DecodeString(s)
 return b,e==nil && len(b)==size && base64.RawURLEncoding.EncodeToString(b)==s
}
func transcript(p, identity, nonce, key string) ([]byte,error) {
 if p!=profile || len(identity)==0 || len(identity)>253 {return nil,rejected}
 for _,c:=range []byte(identity) {if !((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||c=='-'){return nil,rejected}}
 if _,ok:=canonical(nonce,32);!ok{return nil,rejected}
 if _,ok:=canonical(key,32);!ok{return nil,rejected}
 return []byte(domain+"\n"+identity+"\n"+nonce+"\n"+key),nil
}
// Fixture-only proof check. Actual active lookup, identity.ValidPublicKey,
// one-use challenge and existing proof parser remain integration obligations.
func verifyFixture(p,identity,nonce,key,sig string, fingerprint token) bool {
 b,e:=transcript(p,identity,nonce,key)
 k,ok:=canonical(key,32); s,sok:=canonical(sig,64)
 return e==nil&&ok&&sok&&sha256.Sum256(k)==fingerprint&&ed25519.Verify(ed25519.PublicKey(k),b,s)
}
func fields(b []byte,n int)(map[string]json.RawMessage,error){
 if len(b)==0||len(b)>2048||!utf8.Valid(b){return nil,rejected}
 d:=json.NewDecoder(bytes.NewReader(b))
 t,e:=d.Token();if e!=nil||t!=json.Delim('{'){return nil,rejected}
 m:=make(map[string]json.RawMessage,n)
 for d.More(){t,e:=d.Token();k,ok:=t.(string);if e!=nil||!ok||len(m)>=n{return nil,rejected}
  if _,dup:=m[k];dup{return nil,rejected};var v json.RawMessage
  if d.Decode(&v)!=nil{return nil,rejected};m[k]=v}
 t,e=d.Token();if e!=nil||t!=json.Delim('}')||len(m)!=n{return nil,rejected}
 var extra any;if d.Decode(&extra)!=io.EOF{return nil,rejected};return m,nil
}
func str(m map[string]json.RawMessage,k string)(string,bool){
 v:=m[k];var s string
 if len(v)==0||v[0]!='"'||json.Unmarshal(v,&s)!=nil{return "",false};return s,true
}
func fromHex(s string)(token,bool){
 var out token
 if len(s)!=64||s!=strings.ToLower(s){return out,false}
 b,e:=hex.DecodeString(s);if e!=nil{return out,false};copy(out[:],b)
 return out,out!=(token{})
}
func attachCommand(b []byte,expected uint64)(token,error){
 var zero token;m,e:=fields(b,3);if e!=nil||expected==0{return zero,rejected}
 k,ok:=str(m,"type");r,rok:=str(m,"request_id")
 seq,e:=strconv.ParseUint(string(m["seq"]),10,64)
 req,rvalid:=fromHex(r)
 if !ok||k!="probe_attach"||!rok||!rvalid||e!=nil||seq!=expected{return zero,rejected};return req,nil
}
func attachAck(seq uint64,req,ticket token,ok bool)([]byte,error){
 if seq==0||req==(token{})||ok==(ticket==(token{})){return nil,rejected}
 result,t:="rejected","";if ok{result,t="ok",hex.EncodeToString(ticket[:])}
 return json.Marshal(struct{
  Type string `json:"type"`; Seq uint64 `json:"seq"`; Request string `json:"request_id"`
  Result string `json:"result"`; Ticket string `json:"ticket"`
 }{"probe_attach_ack",seq,hex.EncodeToString(req[:]),result,t})
}
func firstFrame(b []byte)(token,error){
 var t token;if len(b)!=33||b[0]!=1{return t,rejected};copy(t[:],b[1:])
 if t==(token{}){return t,rejected};return t,nil
}

// A single serialized event owner, driven by monotonic milliseconds injected
// by tests. All IDs stand for non-reusable synthetic handles, not sockets.
// No caller-controlled live capabilities.
type pairState uint8
const ( reserved pairState=iota+1; half; both; forwarding; closing )
type ticketState struct {digest token; expires uint64; issued,used bool}
type pair struct {
 req token; handles [2]uint64; gen,deadline uint64; state pairState
 tickets [2]ticketState; slots [2]uint64; ack [2]bool; ackDeadline [2]uint64
 budgets [2]budget; chunks [2]chunk; received [2]uint64
}
type slot struct {id,deadline,gen uint64; upgraded,closing bool; r role}
type retained struct {handles [2]uint64; retired,terminal,reclaimed bool}
type chunk struct{size,sent uint32;deadline uint64}
type model struct {
 now,nextGen,nextSlot uint64; latched bool; current [2]uint64; accepted token
 pair *pair; slots map[uint64]*slot; retention map[token]retained
 attempts [12]uint64; attemptCount int
 highHandle [2]uint64; spent map[token]struct{}
 controls [2]*control; controlGen [2]uint64; controlMode,fixtureMode bool
}
func newModel()*model{return &model{slots:make(map[uint64]*slot),retention:make(map[token]retained),spent:make(map[token]struct{})}}
func plus(a,b uint64)(uint64,bool){if a>math.MaxUint64-b{return 0,false};return a+b,true}
func minimum(a,b uint64)uint64{if a<b{return a};return b}
func (m *model) revokeControls(){
 for i,c:=range m.controls{if c!=nil{c.revoke();m.controls[i]=nil}}
}
func (m *model) closePair(){
 p:=m.pair;if p==nil{return};p.state=closing
 for _,c:=range m.controls{if c!=nil&&c.request==p.req{c.revoke()}}
 for _,s:=range m.slots{if s.gen==p.gen{s.closing=true}}
 // Destroy ticket authority immediately; keep slots until owners exit.
 for i:=range p.tickets{p.tickets[i]=ticketState{}}
 r:=m.retention[p.req];r.retired=true;m.retention[p.req]=r
}
func (m *model) shutdown(){
 m.latched=true;m.closePair();m.revokeControls();for _,s:=range m.slots{s.closing=true}
 if r,ok:=m.retention[m.accepted];ok{r.terminal=true;m.retention[m.accepted]=r}
 m.current=[2]uint64{};m.accepted=token{}
}
func (m *model) slotsLive(p *pair)bool{
 for i,id:=range p.slots{if id!=0{s:=m.slots[id];if s==nil||s.closing||s.gen!=p.gen||s.r!=role(i){return false}}else if p.state==both||p.state==forwarding{return false}}
 return true
}
func (m *model) tick(now uint64)bool{
 if now<m.now{m.shutdown();return false};m.now=now
 if m.latched{return false}
 for _,c:=range m.controls{if c!=nil&&!c.terminal&&now>=c.deadline{c.revoke();m.closePair()}}
 if p:=m.pair;p!=nil&&p.state!=closing{
  expired:=now>=p.deadline||p.handles!=m.current||p.req!=m.accepted||!m.slotsLive(p)
  for _,c:=range p.chunks{if c.size!=0&&now>=c.deadline{expired=true}}
  for _,t:=range p.tickets{if t.issued&&!t.used&&now>=t.expires{expired=true}}
  for i,d:=range p.ackDeadline{if d!=0&&!p.ack[i]&&now>=d{expired=true}}
  if expired{m.closePair()}
 }
 for _,s:=range m.slots{if s.gen==0&&now>=s.deadline{s.closing=true}}
 return !m.latched
}
// External engine snapshot is a synthetic double. No route or permission.
func (m *model) route(now uint64,handles [2]uint64,req token){
 if !m.tick(now){return}
 // Synthetic engine handles increase per role, never revive retired IDs.
 for i,h:=range handles{if h!=0&&h!=m.current[i]&&h<=m.highHandle[i]{m.shutdown();return}}
 if handles!=m.current||req!=m.accepted{
  m.closePair();m.revokeControls();if r,ok:=m.retention[m.accepted];ok{r.terminal=true;m.retention[m.accepted]=r}
 }
 if r,ok:=m.retention[req];ok&&r.terminal{m.shutdown();return}
 for i,h:=range handles{if h>m.highHandle[i]{m.highHandle[i]=h}}
 m.current=handles;m.accepted=req
}
// Only the two admission adapters below may call this internal transition.
func (m *model) reserveTicket(now uint64,r role,handle uint64,req,random token)(token,error){
 var z token
 if !m.tick(now)||r>host||handle==0||m.current[r]!=handle||m.current[0]==0||m.current[1]==0||
  m.current[0]==m.current[1]||req==z||req!=m.accepted||random==z{return z,rejected}
 if m.pair==nil{
  if _,exists:=m.retention[req];exists{return z,rejected}
  if len(m.retention)>=32{m.shutdown();return z,rejected}
  d,ok:=plus(now,4000);g,gok:=plus(m.nextGen,1)
  if !ok||!gok{m.shutdown();return z,rejected}
  m.nextGen=g;m.retention[req]=retained{handles:m.current}
  m.pair=&pair{req:req,handles:m.current,gen:g,deadline:d,state:reserved}
 }
 p:=m.pair
 if p.state==closing||p.req!=req||p.handles!=m.current{return z,rejected}
 if p.tickets[r].issued{m.closePair();return z,rejected}
 d,ok:=plus(now,1000);if !ok{m.closePair();return z,rejected}
 hash:=sha256.Sum256(random[:])
 // Process-wide bounded rejection of repeated injected ticket bytes.
 // No eviction: conservative 64-issued-ticket cap for this model.
 if _,seen:=m.spent[hash];seen||len(m.spent)>=64{m.shutdown();return z,rejected}
 m.spent[hash]=struct{}{}
 p.tickets[r]=ticketState{digest:hash,expires:minimum(d,p.deadline),issued:true}
 return random,nil
}
// Isolated routing-only fixtures model trusted engine events, not Control.
// The first fixture attempt selects fixture mode permanently, even if
// reservation fails. A successfully bound Control selects Control mode.
func (m *model) issueFixture(now uint64,r role,handle uint64,req,random token)(token,error){
 if m.controlMode{return token{},rejected}
 m.fixtureMode=true
 return m.reserveTicket(now,r,handle,req,random)
}
// Single serialized command -> reservation -> issued ACK transition.
// Only the current authenticated issuing role with a live pending command
// can reach reserveTicket; the opposite routing handle must also exist.
func (m *model) issueControl(now uint64,c *control,seq uint64,req,random token)([]byte,error){
 if !m.controlMode||c==nil||c.owner!=m||c.r>host||m.controls[c.r]!=c||
  !c.authenticated||seq==0||c.pendingSeq!=seq||c.pendingRequest!=req||c.issued{return nil,rejected}
 if !c.live(now){return nil,rejected}
 ticket,e:=m.reserveTicket(now,c.r,c.handle,req,random)
 if e!=nil{c.revoke();m.closePair();return nil,rejected}
 p:=m.pair
 if p==nil||p.state==closing||!c.live(now){c.revoke();m.closePair();return nil,rejected}
 c.issued=true;c.issuedDigest=sha256.Sum256(ticket[:]);c.issuedGeneration=p.gen
 ack,e:=attachAck(seq,req,ticket,true)
 if e!=nil{c.revoke();m.closePair();return nil,e};return ack,nil
}
func (m *model) reserveSlot(now uint64)(uint64,error){
 if !m.tick(now)||len(m.slots)>=2{return 0,rejected}
 // Sliding window [now-59999,now], at most 12 reserved attempts.
 n:=0;for i:=0;i<m.attemptCount;i++{if now-m.attempts[i]<60000{m.attempts[n]=m.attempts[i];n++}}
 m.attemptCount=n;if n>=12{return 0,rejected}
 d,ok:=plus(now,1000);id,iok:=plus(m.nextSlot,1)
 if !ok||!iok{m.shutdown();return 0,rejected}
 m.attempts[n]=now;m.attemptCount++;m.nextSlot=id;m.slots[id]=&slot{id:id,deadline:d};return id,nil
}
func (m *model) upgraded(now,id uint64)bool{
 m.tick(now);s:=m.slots[id]
 // Duplicate completion is stale, not loss of an attached socket.
 if s==nil||s.upgraded{return false}
 if m.latched||s.closing||now>=s.deadline{m.lose(id);return false}
 s.upgraded=true;return true
}
func (m *model) attach(now,id uint64,b []byte)bool{
 m.tick(now);s:=m.slots[id];p:=m.pair
 if m.latched||s==nil||s.closing||!s.upgraded||s.gen!=0||now>=s.deadline{return false}
 raw,e:=firstFrame(b);if e!=nil||p==nil||p.state==closing{s.closing=true;return false}
 hash:=sha256.Sum256(raw[:])
 for i:=range p.tickets{
  t:=&p.tickets[i]
  if t.issued&&t.digest==hash{
   if t.used||now>=t.expires||now>=p.deadline||p.slots[i]!=0||p.handles!=m.current||p.req!=m.accepted{
    s.closing=true;if !t.used{m.closePair()};return false
   }
   t.used=true;p.slots[i]=id;s.gen=p.gen;s.r=role(i)
   p.state=half;if p.slots[0]!=0&&p.slots[1]!=0{p.state=both};return true
  }
 };s.closing=true;return false
}
func (m *model) startAck(now,id uint64)bool{
 m.tick(now);s:=m.slots[id];p:=m.pair
 if s==nil||s.closing||p==nil||p.state!=both||s.gen!=p.gen||p.ackDeadline[s.r]!=0{return false}
 d,ok:=plus(now,500);if !ok{m.closePair();return false}
 p.ackDeadline[s.r]=minimum(d,p.deadline);return true
}
func (m *model) ack(now,id uint64,success bool)bool{
 m.tick(now);s:=m.slots[id];p:=m.pair
 if s==nil||s.closing||p==nil||p.state!=both||s.gen!=p.gen||p.ack[s.r]||p.ackDeadline[s.r]==0{return false}
 if !success||now>=p.ackDeadline[s.r]{m.closePair();return false}
 p.ack[s.r]=true;if p.ack[0]&&p.ack[1]{if !m.slotsLive(p){m.closePair();return false};p.state=forwarding};return true
}
func (m *model) lose(id uint64){if s:=m.slots[id];s!=nil{s.closing=true;if m.pair!=nil&&s.gen==m.pair.gen{m.closePair()}}}
func (m *model) exit(id uint64)bool{
 s:=m.slots[id];if s==nil{return false}
 // Any actual owner exit is loss, even if a preceding close was omitted.
 m.lose(id);delete(m.slots,id);return true
}
func (m *model) retire()bool{
 p:=m.pair;if p==nil||p.state!=closing{return false}
 for _,s:=range m.slots{if s.gen==p.gen{return false}};m.pair=nil;return true
}
func (m *model) reclaim(req token,original [2]uint64,ownersGone,terminal bool)bool{
 r,ok:=m.retention[req]
 if !ok||!r.retired||!r.terminal||r.reclaimed||r.handles!=original||!ownersGone||!terminal||
  (m.pair!=nil&&m.pair.req==req)||m.accepted==req{return false}
 for _,h:=range m.current{if h!=0&&(h==original[0]||h==original[1]){return false}}
 // Reclaim original owner metadata only; keep process-lifetime spent ID.
 r.handles=[2]uint64{};r.reclaimed=true;m.retention[req]=r;return true
}
// Frame admission is owned by the pair. Actual RFC parser and allocation
// are outside this model; no payload or socket API is exposed.
type budget struct{ data,control,fragments,bytes,message uint32; fragmented bool }
func (b *budget) frame(kind byte,fin bool,n uint32)bool{
 if kind>=8 {if (kind!=8&&kind!=9&&kind!=10)||!fin||n>125||b.control>=16{return false};b.control++;return true}
 if b.data>=256||n>32768||b.bytes>640*1024-n{return false}
 switch kind{case 2:if b.fragmented{return false};b.message=0;b.fragments=0
 case 0:if !b.fragmented{return false}
 default:return false}
 if b.fragments>=64||b.message>32768-n{return false}
 b.fragments++;b.data++;b.message+=n;b.bytes+=n;b.fragmented=!fin
 if fin&&b.message==0{return false};return true
}
// Ingress charges opaque bytes once per direction, before rejecting.
// One bounded pending chunk per direction; downstream submission consumes
// its cursor, never recharges bytes. This is a serialized event model.
func (m *model) bridge(now,id uint64,kind byte,fin bool,n uint32)bool{
 if !m.tick(now){return false};p:=m.pair;s:=m.slots[id]
 if p==nil||s==nil||s.closing||p.state!=forwarding||s.gen!=p.gen||!m.slotsLive(p){return false}
 i:=s.r
 if kind<8{p.received[i]+=uint64(n);if p.received[i]>640*1024{m.closePair();return false}}
 if !p.budgets[i].frame(kind,fin,n){m.closePair();return false}
 if kind==8{m.closePair();return true}
 if kind<8&&n>0{
  if p.chunks[i].size!=0{m.closePair();return false}
  d,ok:=plus(now,500);if !ok{m.closePair();return false}
  p.chunks[i]=chunk{size:n,deadline:minimum(d,p.deadline)}
 }
 return true
}
func (m *model) forward(now,destination uint64,offset,n uint32)bool{
 if !m.tick(now){return false};p:=m.pair;s:=m.slots[destination]
 if p==nil||s==nil||s.closing||s.gen!=p.gen||p.state!=forwarding||!m.slotsLive(p){return false}
 c:=&p.chunks[1-s.r]
 if c.size==0||offset!=c.sent||n>c.size-c.sent||now>=c.deadline{m.closePair();return false}
 c.sent+=n;if c.sent==c.size{*c=chunk{}};return true
}

// Strict one-use control double. Identity and active key are independently
// supplied synthetic trusted inputs, not registration or a live lookup.
type control struct{
 handle,generation uint64; r role; identity,nonce,key,negotiated string
 active token; used,authenticated,terminal bool; next uint64
 pendingSeq uint64; pendingRequest token
 issued bool; issuedDigest token; issuedGeneration uint64
 owner *model; request token; deadline uint64
}
// All model/control calls are serialized by the same synthetic owner.
// A fresh registration is not a recovery path for an old handle or request.
func (m *model) bindControl(now uint64,c *control,req token,deadline uint64)bool{
 // Never admit Control into a fixture-used instance, including after
 // retirement/reclaim. Reject before changing the model clock or owner.
 if m.fixtureMode{return false}
 if !m.tick(now)||c==nil||c.owner!=nil||c.terminal||c.r>host||c.handle==0||c.handle!=m.current[c.r]||
 c.generation<=m.controlGen[c.r]||m.controls[c.r]!=nil||req==(token{})||req!=m.accepted||now>=deadline{return false}
 if retained,ok:=m.retention[req];ok&&retained.retired{return false}
 m.controlMode=true;m.controls[c.r]=c;m.controlGen[c.r]=c.generation;c.owner=m;c.request=req;c.deadline=deadline;return true
}
func (c *control) clearPending(){c.pendingSeq=0;c.pendingRequest=token{};c.issued=false;c.issuedDigest=token{};c.issuedGeneration=0}
func (c *control) revoke(){c.terminal=true;c.clearPending()}
func (c *control) live(now uint64)bool{
 m:=c.owner
 if m==nil||c.terminal||c.r>host||m.controls[c.r]!=c{return false}
 if !m.tick(now)||c.terminal||m.controls[c.r]!=c||m.current[c.r]!=c.handle||m.controlGen[c.r]!=c.generation||m.accepted!=c.request||now>=c.deadline{
  c.revoke();return false
 };return true
}
func (c *control) proof(b []byte)bool{
 if c.terminal||c.used{return false};c.used=true
 m,e:=fields(b,3);if e!=nil{c.terminal=true;return false}
 k,kok:=str(m,"type");pk,pok:=str(m,"public_key");sig,sok:=str(m,"signature")
 if !kok||k!="proof"||!pok||!sok||pk!=c.key||c.handle==0||c.generation==0||
  !verifyFixture(c.negotiated,c.identity,c.nonce,pk,sig,c.active){c.terminal=true;return false}
 c.authenticated=true;c.next=1;return true
}
func (c *control) command(now uint64,b []byte)(token,error){
 if !c.live(now)||!c.authenticated||c.pendingSeq!=0||c.next==0{return token{},rejected}
 seq:=c.next;req,e:=attachCommand(b,seq)
 if e!=nil||seq==math.MaxUint64||req!=c.request{c.revoke();c.owner.closePair();return token{},rejected}
 c.next++;c.pendingSeq=seq;c.pendingRequest=req;return req,nil
}
func decodeAck(b []byte,seq uint64,req token)(token,bool){
 m,e:=fields(b,5);if e!=nil{return token{},false}
 kind,kok:=str(m,"type");result,rok:=str(m,"result");request,qok:=str(m,"request_id");ticket,tok:=str(m,"ticket")
 got,err:=strconv.ParseUint(string(m["seq"]),10,64)
 r,rvalid:=fromHex(request)
 if !kok||kind!="probe_attach_ack"||!rok||!qok||!tok||err!=nil||got!=seq||seq==0||!rvalid||r!=req{return token{},false}
 if result!="ok"{return token{},false} // rejection is terminal, no ticket
 return fromHex(ticket)
}
func (c *control) acceptAck(now uint64,b []byte,handle,generation uint64,r role,request token)(token,bool){
 // Correlate the callback before touching time/state; a foreign event
 // must not mutate the new current owner or advance its clock.
 if c.terminal||handle!=c.handle||generation!=c.generation||r!=c.r||request!=c.pendingRequest||c.pendingSeq==0{return token{},false}
 if !c.live(now){return token{},false}
 p:=c.owner.pair
 ticket,ok:=decodeAck(b,c.pendingSeq,c.pendingRequest)
 ok=ok&&c.issued&&p!=nil&&p.state!=closing&&p.gen==c.issuedGeneration&&p.req==request&&
  p.tickets[c.r].issued&&!p.tickets[c.r].used&&now<p.tickets[c.r].expires&&sha256.Sum256(ticket[:])==c.issuedDigest
 c.clearPending()
 if !ok{c.revoke();c.owner.closePair();return token{},false};return ticket,true
}
func sample(x byte)(t token){for i:=range t{t[i]=x};return}
func frame(t token)[]byte{return append([]byte{1},t[:]...)}
func TestPoPVector(t *testing.T){
 seed:=make([]byte,32);for i:=range seed{seed[i]=byte(i)}
 k:=ed25519.NewKeyFromSeed(seed);pub:=k.Public().(ed25519.PublicKey)
 pk:=base64.RawURLEncoding.EncodeToString(pub);nonce:="ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"
 b,e:=transcript(profile,"relay.test",nonce,pk)
 if e!=nil||len(b)!=130{t.Fatal("transcript")}
 sig:=base64.RawURLEncoding.EncodeToString(ed25519.Sign(k,b))
 if sig!="wRc2FWwBqyIe8toOB6UknHoMYEQm9Lej7SzdDFb1OsFf8wEkeLKm6adctOWY8NbdQ9jhoFRrRRoDWNU_4QNMBg"{t.Fatal("vector")}
 fp:=sha256.Sum256(pub)
 if !verifyFixture(profile,"relay.test",nonce,pk,sig,fp){t.Fatal("valid")}
 if verifyFixture("eloneal-consent-v1","relay.test",nonce,pk,sig,fp)||verifyFixture(profile,"other.test",nonce,pk,sig,fp){t.Fatal("cross profile")}
 old:=bytes.Replace(b,[]byte(domain),[]byte("EloneAl-Remote/consent-pilot/v1"),1)
 if verifyFixture(profile,"relay.test",nonce,pk,base64.RawURLEncoding.EncodeToString(ed25519.Sign(k,old)),fp){t.Fatal("old signature")}
}
func TestStrictAttach(t *testing.T){
 req:=sample(7);hexReq:=hex.EncodeToString(req[:])
 good:=[]byte(`{"type":"probe_attach","seq":1,"request_id":"`+hexReq+`"}`)
 if got,e:=attachCommand(good,1);e!=nil||got!=req{t.Fatal("valid")}
 for _,bad:=range []string{string(good)+`{}`,`{"type":"probe_attach","seq":1,"seq":1,"request_id":"`+hexReq+`"}`,`{"type":"probe_attach","seq":2,"request_id":"`+hexReq+`"}`}{
  if _,e:=attachCommand([]byte(bad),1);e==nil{t.Fatal("bad command")}
 }
 if _,e:=attachAck(1,req,sample(9),true);e!=nil{t.Fatal(e)}
 if _,e:=attachAck(1,req,token{},true);e==nil{t.Fatal("empty ticket")}
}
func prepared(t *testing.T)(*model,uint64,uint64){
 m:=newModel();req:=sample(7);m.route(0,[2]uint64{1,2},req)
 if _,e:=m.issueFixture(10,viewer,1,req,sample(8));e!=nil{t.Fatal(e)}
 if _,e:=m.issueFixture(20,host,2,req,sample(9));e!=nil{t.Fatal(e)}
 a,e:=m.reserveSlot(30);if e!=nil{t.Fatal(e)};b,e:=m.reserveSlot(31);if e!=nil{t.Fatal(e)}
 if !m.upgraded(32,a)||!m.upgraded(33,b){t.Fatal("upgrade")};return m,a,b
}
func TestBothOrdersAndAckBarrier(t *testing.T){
 for _,reverse:=range []bool{false,true}{
  m,a,b:=prepared(t)
  if reverse {if !m.attach(40,b,frame(sample(9)))||!m.attach(41,a,frame(sample(8))){t.Fatal("attach")}}
  if !reverse {if !m.attach(40,a,frame(sample(8)))||!m.attach(41,b,frame(sample(9))){t.Fatal("attach")}}
  if _,e:=m.reserveSlot(42);e==nil{t.Fatal("third")}
  if !m.startAck(43,a)||!m.ack(44,a,true)||m.pair.state!=both{t.Fatal("barrier")}
  if !m.startAck(45,b)||!m.ack(46,b,true)||m.pair.state!=forwarding{t.Fatal("forward")}
  m.route(47,[2]uint64{3,2},sample(7));if m.pair.state!=closing||m.retire(){t.Fatal("early retire")}
  if !m.exit(a)||!m.exit(b)||!m.retire(){t.Fatal("retire")}
  if _,e:=m.issueFixture(48,viewer,3,sample(7),sample(10));e==nil{t.Fatal("replay")}
 }
}
func TestExpiredTicketAndLateAck(t *testing.T){
 m,a,_:=prepared(t);if m.attach(1010,a,frame(sample(8)))||m.pair.state!=closing{t.Fatal("expired")}
 m,a,b:=prepared(t);if !m.attach(40,a,frame(sample(8)))||!m.attach(41,b,frame(sample(9))){t.Fatal("attach")}
 if !m.startAck(42,a){t.Fatal("start")};m.route(43,[2]uint64{1,3},sample(7))
 if m.ack(44,a,true)||m.pair.state!=closing{t.Fatal("late ack")}
}
func TestFrameBudgets(t *testing.T){
 var b budget; if !b.frame(2,false,1){t.Fatal("start")}
 for i:=0;i<62;i++{if !b.frame(0,false,0){t.Fatal("continuation")}}
 if !b.frame(0,true,1)||b.frame(0,true,1){t.Fatal("fragment boundary")}
 for i:=0;i<16;i++{if !b.frame(9,true,0){t.Fatal("control")}}
 if b.frame(9,true,0){t.Fatal("control limit")}
}

func forwardingPair(t *testing.T)(*model,uint64,uint64){
 m,a,b:=prepared(t)
 if !m.attach(40,a,frame(sample(8)))||!m.attach(41,b,frame(sample(9)))||
 !m.startAck(42,a)||!m.ack(43,a,true)||!m.startAck(44,b)||!m.ack(45,b,true){t.Fatal("forwarding")}
 return m,a,b
}
func TestDuplicateUpgradeAndExit(t *testing.T){
 m,a,b:=forwardingPair(t)
 if m.upgraded(46,a)||m.pair.state!=forwarding||!m.slotsLive(m.pair){t.Fatal("stale completion changed owner")}
 if !m.exit(a)||m.pair.state!=closing||!m.slots[b].closing{t.Fatal("orphan")}
 if m.retire(){t.Fatal("premature retire")};if !m.exit(b)||!m.retire(){t.Fatal("retire")}
}
func TestDuplicateUpgradeBeforeAck(t *testing.T){
 m,a,b:=prepared(t);if !m.attach(40,a,frame(sample(8)))||!m.attach(41,b,frame(sample(9))){t.Fatal("attach")}
 if m.upgraded(42,a)||m.pair.state!=both||!m.slotsLive(m.pair){t.Fatal("stale upgrade")}
 if !m.startAck(43,a)||!m.ack(44,a,true){t.Fatal("ack")}
 m.lose(a);if m.ack(45,b,true)||m.pair.state!=closing{t.Fatal("late ack")}
}
func TestShutdownAndTicketReuse(t *testing.T){
 m,a,b:=forwardingPair(t);m.shutdown()
 if m.pair.state!=closing||!m.slots[a].closing||!m.slots[b].closing||m.retire(){t.Fatal("shutdown")}
 m.route(46,[2]uint64{3,4},sample(20));if _,e:=m.issueFixture(47,viewer,3,sample(20),sample(10));e==nil{t.Fatal("latched")}
 m,a,b=forwardingPair(t);m.route(46,[2]uint64{3,4},sample(20))
 if !m.exit(a)||!m.exit(b)||!m.retire(){t.Fatal("retire")}
 if m.reclaim(sample(7),[2]uint64{1,2},false,true)||!m.reclaim(sample(7),[2]uint64{1,2},true,true){t.Fatal("retention")}
 if _,e:=m.issueFixture(47,viewer,3,sample(20),sample(8));e==nil||!m.latched{t.Fatal("reused ticket")}
}
func TestRetentionCap(t *testing.T){
 m:=newModel()
 for i:=1;i<=32;i++{
  now:=uint64(i*10);handles:=[2]uint64{uint64(2*i),uint64(2*i+1)};req:=sample(byte(i))
  m.route(now,handles,req)
  if _,e:=m.issueFixture(now,viewer,handles[0],req,sample(byte(i+80)));e!=nil{t.Fatal("issue",i)}
  m.route(now+1,[2]uint64{},token{})
  if !m.retire()||!m.reclaim(req,handles,true,true){t.Fatal("retire",i)}
 }
 m.route(400,[2]uint64{100,101},sample(40))
 if _,e:=m.issueFixture(400,viewer,100,sample(40),sample(120));e==nil||!m.latched||len(m.retention)!=32{t.Fatal("cap")}
}
func TestBridgeTerminalAndCursor(t *testing.T){
 m,a,b:=forwardingPair(t)
 if !m.bridge(46,a,2,true,32768)||!m.forward(47,b,0,5)||!m.forward(48,b,5,0)||!m.forward(49,b,5,32763){t.Fatal("cursor")}
 if m.pair.received[viewer]!=32768{t.Fatal("double count")}
 if !m.bridge(50,a,2,true,5)||!m.forward(51,b,0,1)||m.forward(52,b,0,1)||m.pair.state!=closing{t.Fatal("prefix replay")}
 if m.bridge(53,a,2,true,1){t.Fatal("terminal")}
 m,a,b=forwardingPair(t)
 for i:=0;i<20;i++{now:=uint64(50+i*2);if !m.bridge(now,a,2,true,32768)||!m.forward(now+1,b,0,32768){t.Fatal("byte budget",i)}}
 if m.bridge(100,a,2,true,1)||m.pair.state!=closing{t.Fatal("byte overflow")}
 m,a,b=forwardingPair(t);if !m.bridge(46,a,2,true,1)||m.forward(546,b,0,1)||m.pair.state!=closing{t.Fatal("write expiry")}
 m,a,_=forwardingPair(t);if !m.bridge(46,a,8,true,0)||m.pair.state!=closing{t.Fatal("close")}
}
func TestControlOneUseAndAck(t *testing.T){
 seed:=make([]byte,32);for i:=range seed{seed[i]=byte(i)}
 priv:=ed25519.NewKeyFromSeed(seed);pub:=priv.Public().(ed25519.PublicKey)
 pk:=base64.RawURLEncoding.EncodeToString(pub);nonce:="ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"
 body,_:=transcript(profile,"relay.test",nonce,pk);sig:=base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv,body))
 makeControl:=func()*control{
  m:=newModel();m.route(0,[2]uint64{1,2},sample(7))
  c:=&control{handle:1,generation:2,r:viewer,identity:"relay.test",nonce:nonce,key:pk,negotiated:profile,active:sha256.Sum256(pub)}
  if !m.bindControl(0,c,sample(7),1000){t.Fatal("bind control")};return c
 }
 proof:=func(s string)[]byte{b,_:=json.Marshal(map[string]string{"type":"proof","public_key":pk,"signature":s});return b}
 c:=makeControl();if !c.proof(proof(sig))||c.proof(proof(sig)){t.Fatal("one use")}
 req:=sample(7);cmd:=[]byte(`{"type":"probe_attach","seq":1,"request_id":"`+hex.EncodeToString(req[:])+`"}`)
 if _,e:=c.command(10,cmd);e!=nil{t.Fatal(e)}
 ack,e:=c.owner.issueControl(10,c,1,req,sample(8));if e!=nil{t.Fatal("issue",e)}
 if _,ok:=c.acceptAck(11,ack,1,3,viewer,req);ok{t.Fatal("wrong generation")}
 if _,ok:=c.acceptAck(11,ack,1,2,viewer,req);!ok{t.Fatal("valid ack")}
 if c.next!=2||c.pendingSeq!=0||c.terminal{t.Fatal("replay precondition")}
 if _,e:=c.command(12,cmd);e==nil||!c.terminal||c.owner.latched||c.owner.now!=12{t.Fatal("sequence replay, not clock fault")}
 for _,oldDomain:=range []string{"EloneAl-Remote/device-link/v1","EloneAl-Remote/consent-pilot/v1"}{
  old:=bytes.Replace(body,[]byte(domain),[]byte(oldDomain),1);oldSig:=base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv,old))
  if makeControl().proof(proof(oldSig))||ed25519.Verify(pub,old,ed25519.Sign(priv,body)){t.Fatal("cross profile")}
 }
 if makeControl().proof(proof(sig+"=")){t.Fatal("padding")}
}

func TestFrameCountAndMessageBoundaries(t *testing.T){
 m,a,b:=forwardingPair(t)
 if !m.bridge(46,a,2,false,1)||!m.forward(47,b,0,1){t.Fatal("start")}
 for i:=0;i<63;i++{if !m.bridge(uint64(48+i),a,0,false,0){t.Fatal("fragment",i)}}
 if m.bridge(111,a,0,true,1)||m.pair.state!=closing{t.Fatal("65th fragment")}
 m,a,b=forwardingPair(t)
 for i:=0;i<256;i++{now:=uint64(50+2*i);if !m.bridge(now,a,2,true,1)||!m.forward(now+1,b,0,1){t.Fatal("frame",i)}}
 if m.bridge(562,a,2,true,1)||m.pair.state!=closing{t.Fatal("257th frame")}
 m,a,_=forwardingPair(t);for i:=0;i<16;i++{if !m.bridge(uint64(46+i),a,9,true,0){t.Fatal("control",i)}}
 if m.bridge(62,a,9,true,0)||m.pair.state!=closing{t.Fatal("17th control")}
 m,a,_=forwardingPair(t);if m.bridge(46,a,2,true,32769)||m.pair.state!=closing{t.Fatal("message size")}
}
func TestExactUpgradeAckPairAndRateBoundaries(t *testing.T){
 m:=newModel();id,e:=m.reserveSlot(0);if e!=nil{t.Fatal(e)}
 if m.upgraded(1000,id)||!m.slots[id].closing{t.Fatal("upgrade equality")}
 m,a,b:=prepared(t);if !m.attach(40,a,frame(sample(8)))||!m.attach(41,b,frame(sample(9)))||!m.startAck(42,a){t.Fatal("attach")}
 if m.ack(542,a,true)||m.pair.state!=closing{t.Fatal("ack equality")}
 m,a,b=forwardingPair(t);if m.bridge(4010,a,2,true,1)||m.pair.state!=closing||!m.slots[b].closing{t.Fatal("pair equality")}
 m=newModel();for i:=0;i<12;i++{id,e=m.reserveSlot(uint64(i));if e!=nil{t.Fatal(e)};m.lose(id);if !m.exit(id){t.Fatal("exit")}}
 if _,e=m.reserveSlot(59999);e==nil{t.Fatal("rate cap")}
 if _,e=m.reserveSlot(60000);e!=nil{t.Fatal("rate recovery")}
 m.tick(59999);if !m.latched{t.Fatal("clock backwards")}
}
func TestAsymmetricRelayTimeline(t *testing.T){
 // Shared times with the native model's asymmetric_dual_owner_trace.
 // Opaque lengths here are synthetic, not actual TLS ciphertext vectors.
 m:=newModel();req:=sample(7);m.route(0,[2]uint64{1,2},req)
 if _,e:=m.issueFixture(100,viewer,1,req,sample(8));e!=nil{t.Fatal(e)}
 if _,e:=m.issueFixture(300,host,2,req,sample(9));e!=nil{t.Fatal(e)}
 a,e:=m.reserveSlot(310);if e!=nil{t.Fatal(e)};b,e:=m.reserveSlot(310);if e!=nil{t.Fatal(e)}
 if !m.upgraded(311,a)||!m.upgraded(311,b)||!m.attach(320,a,frame(sample(8)))||!m.attach(320,b,frame(sample(9)))||
 !m.startAck(321,a)||!m.ack(322,a,true)||!m.startAck(323,b)||!m.ack(324,b,true){t.Fatal("attach barrier")}
 for _,x:=range []struct{send,receive,from,to uint64;size uint32}{{325,326,a,b,182},{327,328,b,a,182},{340,350,a,b,36},{360,370,b,a,72},{390,400,a,b,36}}{
  if !m.bridge(x.send,x.from,2,true,x.size)||!m.forward(x.receive,x.to,0,x.size){t.Fatal("synthetic transfer")}
 }
 if m.pair.state!=forwarding||m.now>=m.pair.deadline{t.Fatal("envelope")}
 m.shutdown()
}

func pendingControl(t *testing.T)(*model,*control,[]byte){
 m:=newModel();req:=sample(7);m.route(0,[2]uint64{1,2},req)
 // Trusted fixture stands for a successfully consumed PoP. The dedicated
 // PoP test exercises the actual signature/JSON boundary.
 c:=&control{handle:1,generation:2,r:viewer,used:true,authenticated:true,next:1}
 if !m.bindControl(0,c,req,100){t.Fatal("bind")}
 cmd:=[]byte(`{"type":"probe_attach","seq":1,"request_id":"`+hex.EncodeToString(req[:])+`"}`)
 if _,e:=c.command(10,cmd);e!=nil{t.Fatal(e)}
 ack,e:=m.issueControl(10,c,1,req,sample(8));if e!=nil{t.Fatal(e)}
 return m,c,ack
}
func TestControlLateAckAfterActualInvalidation(t *testing.T){
 for _,mode:=range []string{"end","replace","shutdown","deadline","pair-close"}{
  m,c,ack:=pendingControl(t)
  now:=uint64(12)
  switch mode{
  case "end":m.route(11,[2]uint64{1,2},token{})
  case "replace":m.route(11,[2]uint64{3,2},sample(9))
  case "shutdown":m.shutdown()
  case "deadline":now=100
  case "pair-close":
   if m.pair==nil||!c.issued{t.Fatal("issued precondition")};m.closePair()
  }
  if _,ok:=c.acceptAck(now,ack,1,2,viewer,sample(7));ok||!c.terminal||c.pendingSeq!=0{t.Fatal("late accepted",mode)}
  if mode=="replace"{
   fresh:=&control{handle:3,generation:3,r:viewer,used:true,authenticated:true,next:1}
   if !m.retire()||!m.bindControl(13,fresh,sample(9),200){t.Fatal("new owner")}
   cmd:=[]byte(`{"type":"probe_attach","seq":1,"request_id":"`+hex.EncodeToString(fresh.request[:])+`"}`)
   if _,e:=fresh.command(13,cmd);e!=nil{t.Fatal("fresh pending")}
   freshAck,e:=m.issueControl(13,fresh,1,fresh.request,sample(19));if e!=nil{t.Fatal("fresh issue")}
   if _,ok:=fresh.acceptAck(12,ack,1,2,viewer,sample(7));ok||fresh.terminal||m.now!=13||fresh.pendingSeq!=1||!fresh.issued{t.Fatal("stale event mutated new owner")}
   if _,ok:=fresh.acceptAck(14,freshAck,3,3,viewer,sample(9));!ok{t.Fatal("fresh ACK rejected")}
  }
 }
}
func TestControlAckConsumeAndMalformed(t *testing.T){
 _,c,ack:=pendingControl(t)
 if _,ok:=c.acceptAck(11,ack,1,2,viewer,sample(7));!ok{t.Fatal("valid")}
 if _,ok:=c.acceptAck(12,ack,1,2,viewer,sample(7));ok{t.Fatal("duplicate")}
 _,c,ack=pendingControl(t)
 if _,ok:=c.acceptAck(11,append(ack,byte('x')),1,2,viewer,sample(7));ok||!c.terminal||c.pendingSeq!=0{t.Fatal("malformed")}
 if _,ok:=c.acceptAck(12,ack,1,2,viewer,sample(7));ok{t.Fatal("resurrected")}
}
func TestPendingSlotShutdownAndLifetimeDigests(t *testing.T){
 m:=newModel();id,e:=m.reserveSlot(0);if e!=nil{t.Fatal(e)}
 m.shutdown();if !m.slots[id].closing||m.upgraded(1,id)||!m.exit(id){t.Fatal("pending shutdown")}
 m=newModel()
 for i:=1;i<=32;i++{
  now:=uint64(i*10);req:=sample(byte(i));handles:=[2]uint64{uint64(2*i),uint64(2*i+1)}
  m.route(now,handles,req)
  if _,e:=m.issueFixture(now,viewer,handles[0],req,sample(byte(2*i+64)));e!=nil{t.Fatal(e)}
  if _,e:=m.issueFixture(now,host,handles[1],req,sample(byte(2*i+65)));e!=nil{t.Fatal(e)}
  m.route(now+1,[2]uint64{},token{})
  if !m.retire()||m.reclaim(req,handles,true,false)||!m.reclaim(req,handles,true,true){t.Fatal("reclaim")}
 }
 if len(m.spent)!=64||len(m.retention)!=32{t.Fatal("lifetime caps")}
 m.route(400,[2]uint64{100,101},sample(40))
 if _,e:=m.issueFixture(400,viewer,100,sample(40),sample(200));e==nil||!m.latched{t.Fatal("33rd request")}
}

func TestControlIssueRequiresLivePendingBeforeFirstPair(t *testing.T){
 for _,mode:=range []string{"expiry","malformed","no-command","foreign"}{
  m:=newModel();req:=sample(7);m.route(0,[2]uint64{1,2},req)
  c:=&control{handle:1,generation:2,r:viewer,used:true,authenticated:true,next:1}
  if !m.bindControl(0,c,req,100){t.Fatal("bind")}
  cmd:=[]byte(`{"type":"probe_attach","seq":1,"request_id":"`+hex.EncodeToString(req[:])+`"}`)
  now:=uint64(11);issuer:=c
  switch mode{
  case "expiry":if _,e:=c.command(10,cmd);e!=nil{t.Fatal(e)};now=100
  case "malformed":if _,e:=c.command(10,[]byte("{}"));e==nil||!c.terminal{t.Fatal("malformed")}
  case "foreign":if _,e:=c.command(10,cmd);e!=nil{t.Fatal(e)};copyControl:=*c;issuer=&copyControl
  }
  if m.pair!=nil||len(m.spent)!=0||len(m.retention)!=0{t.Fatal("precondition")}
  if _,e:=m.issueControl(now,issuer,1,req,sample(8));e==nil{t.Fatal("issued",mode)}
  if _,e:=m.issueFixture(now,viewer,1,req,sample(8));e==nil{t.Fatal("fixture bypass")}
  if m.pair!=nil||len(m.spent)!=0||len(m.retention)!=0||m.nextGen!=0{t.Fatal("side effect",mode)}
  if mode=="expiry"&&(!c.terminal||c.pendingSeq!=0||m.now!=100){t.Fatal("expiry cause")}
  if mode=="foreign"&&(c.terminal||c.pendingSeq!=1||m.now!=10){t.Fatal("foreign mutated owner")}
 }
}
func TestControlIssueAckCorrelation(t *testing.T){
 m,c,ack:=pendingControl(t)
 if _,e:=m.issueControl(11,c,1,sample(7),sample(10));e==nil||len(m.spent)!=1{t.Fatal("double issue")}
 bad,e:=attachAck(1,sample(7),sample(9),true);if e!=nil{t.Fatal(e)}
 if _,ok:=c.acceptAck(12,bad,1,2,viewer,sample(7));ok||!c.terminal||m.pair.state!=closing{t.Fatal("wrong ticket")}
 if _,ok:=c.acceptAck(13,ack,1,2,viewer,sample(7));ok{t.Fatal("late valid")}
}

func TestFixtureControlModesAreLifetimeExclusive(t *testing.T){
 m:=newModel();req:=sample(7);handles:=[2]uint64{1,2};m.route(0,handles,req)
 raw,e:=m.issueFixture(10,viewer,1,req,sample(8));if e!=nil{t.Fatal("fixture issue",e)}
 p:=m.pair
 if p==nil||!m.fixtureMode||m.controlMode||p.state!=reserved||!p.tickets[viewer].issued||
 p.tickets[viewer].used||p.tickets[viewer].expires<=11{t.Fatal("live fixture precondition")}
 prior:=p.tickets[viewer];retainedBefore:=m.retention[req]
 c:=&control{handle:1,generation:2,r:viewer,used:true,authenticated:true,next:1}
 if m.bindControl(11,c,req,100){t.Fatal("mixed mode bind")}
 if m.controlMode||!m.fixtureMode||m.controls[viewer]!=nil||m.controlGen[viewer]!=0||c.owner!=nil||
 m.now!=10||m.pair!=p||p.tickets[viewer]!=prior||m.retention[req]!=retainedBefore||
 len(m.spent)!=1||len(m.retention)!=1||m.nextGen!=1{t.Fatal("bind side effect")}
 // The previously issued ticket remains usable ONLY in fixture mode.
 id,e:=m.reserveSlot(12);if e!=nil{t.Fatal(e)}
 if !m.upgraded(13,id)||!m.attach(14,id,frame(raw))||m.controlMode||!p.tickets[viewer].used{t.Fatal("fixture attachment")}
 if _,e:=m.issueControl(15,c,1,req,sample(9));e==nil{t.Fatal("unbound control issue")}
 m.route(16,[2]uint64{},token{})
 if !m.exit(id)||!m.retire()||!m.reclaim(req,handles,true,true){t.Fatal("retire/reclaim")}
 freshReq:=sample(9);m.route(17,[2]uint64{3,4},freshReq)
 fresh:=&control{handle:3,generation:3,r:viewer,used:true,authenticated:true,next:1}
 if m.bindControl(18,fresh,freshReq,200)||m.controlMode||fresh.owner!=nil||
 !m.fixtureMode||len(m.spent)!=1||len(m.retention)!=1||m.nextGen!=1||m.now!=17{t.Fatal("mode reset")}
 // The first fixture attempt selects the mode even on failed reservation.
 failed:=newModel();failed.route(0,handles,req)
 if _,e:=failed.issueFixture(1,viewer,1,req,token{});e==nil||!failed.fixtureMode||failed.pair!=nil{t.Fatal("failed fixture precondition")}
 other:=&control{handle:1,generation:2,r:viewer,used:true,authenticated:true,next:1}
 if failed.bindControl(2,other,req,100)||failed.controlMode||other.owner!=nil{t.Fatal("failed fixture switched mode")}
 // Inverse direction: successful Control binding prevents fixture mode,
 // before any reservation or even proof/command processing.
 clean:=newModel();clean.route(0,handles,req)
 valid:=&control{handle:1,generation:2,r:viewer,used:true,authenticated:true,next:1}
 if !clean.bindControl(0,valid,req,100){t.Fatal("control bind")}
 if _,e:=clean.issueFixture(1,viewer,1,req,sample(8));e==nil||clean.fixtureMode||!clean.controlMode||
 clean.pair!=nil||len(clean.spent)!=0||len(clean.retention)!=0||clean.now!=0{t.Fatal("inverse mode bypass")}
 cmd:=[]byte(`{"type":"probe_attach","seq":1,"request_id":"`+hex.EncodeToString(req[:])+ `"}`)
 if _,e:=valid.command(2,cmd);e!=nil{t.Fatal("control command",e)}
 ack,e:=clean.issueControl(3,valid,1,req,sample(8));if e!=nil{t.Fatal("control issue",e)}
 if _,ok:=valid.acceptAck(4,ack,1,2,viewer,req);!ok{t.Fatal("control ack")}
}
