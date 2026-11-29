package publicapi

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "crypto/tls"
 "encoding/base64"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "net"
 "net/http"
 "time"

 "github.com/gorilla/websocket"
 "elonealremote/server/internal/consent"
 "elonealremote/server/internal/identity"
 "elonealremote/server/internal/presence"
)

const productDataProtocol = "eloneal-data-v1"
const productDataPath = "/v1/session/data"
const productInputProtocol = "eloneal-input-v1"
const productInputPath = "/v1/session/input"
const productFilesProtocol = "eloneal-files-v1"
const productFilesPath = "/v1/session/files"
const productPasswordProtocol = "eloneal-password-v1"
const productPasswordPath = "/v1/session/password"
const productDataChunk = 32 << 10

type productDataProof struct {
 Type string `json:"type"`
 RequestID string `json:"request_id"`
 PublicKey string `json:"public_key"`
 Signature string `json:"signature"`
}

// Read exactly four canonical, distinct string fields. JSON duplicate-key
// or mixed-type substitution must not change the authenticated request.
func readProductDataProof(c *websocket.Conn)(productDataProof,error){
 var p productDataProof
 if err:=c.SetReadDeadline(time.Now().Add(10*time.Second));err!=nil{return p,err}
 kind,data,err:=c.ReadMessage()
 if err!=nil{return p,err}
 if kind!=websocket.TextMessage || len(data)>1024 {return p,errors.New("invalid proof frame")}
 dec:=json.NewDecoder(bytes.NewReader(data))
 tok,err:=dec.Token()
 if err!=nil || tok!=json.Delim('{'){return p,errors.New("invalid proof object")}
 values:=make(map[string]string,4)
 for dec.More(){
  token,err:=dec.Token()
  name,ok:=token.(string)
  if err!=nil || !ok || len(values)>=4 {return p,errors.New("invalid proof name")}
  if _,dupe:=values[name];dupe{return p,errors.New("duplicate proof field")}
  if name!="type" && name!="request_id" && name!="public_key" && name!="signature" {
   return p,errors.New("unknown proof field")
  }
  var value string
  if dec.Decode(&value)!=nil{return p,errors.New("non-string proof field")}
  values[name]=value
 }
 end,err:=dec.Token()
 if err!=nil || end!=json.Delim('}') || len(values)!=4{return p,errors.New("incomplete proof")}
 var extra any
 if dec.Decode(&extra)!=io.EOF{return p,errors.New("trailing proof bytes")}
 p.Type=values["type"];p.RequestID=values["request_id"]
 p.PublicKey=values["public_key"];p.Signature=values["signature"]
 return p,nil
}

func productDataTranscript(serverID,nonce,requestID,key string) []byte {
 return []byte("EloneAl-Remote/product-data/v1\n"+serverID+"\n"+nonce+"\n"+requestID+"\n"+key)
}
func validProductProof(p productDataProof,serverID,nonce string)([32]byte,[32]byte,bool){
 return validProductProofKind(p,serverID,nonce,0)
}
func validProductProofFor(p productDataProof,serverID,nonce string,input bool)([32]byte,[32]byte,bool){
 kind:=0
 if input {kind=1}
 return validProductProofKind(p,serverID,nonce,kind)
}
func validProductProofKind(p productDataProof,serverID,nonce string,kind int)([32]byte,[32]byte,bool){
 var request,keyArray [32]byte
 if p.Type!="proof" || len(p.RequestID)!=64{return request,keyArray,false}
 raw,err:=hex.DecodeString(p.RequestID)
 if err!=nil || len(raw)!=32 || hex.EncodeToString(raw)!=p.RequestID{return request,keyArray,false}
 copy(request[:],raw)
 if request==([32]byte{}){return request,keyArray,false}
 key,ok:=rawLinkBytes(p.PublicKey,32)
 sig,sigOK:=rawLinkBytes(p.Signature,64)
 if !ok || !sigOK || !identity.ValidPublicKey(key){return request,keyArray,false}
 transcript:=productDataTranscript(serverID,nonce,p.RequestID,p.PublicKey)
 if kind==1 {transcript=[]byte("EloneAl-Remote/product-input/v1\n"+serverID+"\n"+nonce+"\n"+p.RequestID+"\n"+p.PublicKey)}
 if kind==2 {transcript=[]byte("EloneAl-Remote/product-files/v1\n"+serverID+"\n"+nonce+"\n"+p.RequestID+"\n"+p.PublicKey)}
 if kind==3 {transcript=[]byte("EloneAl-Remote/product-password/v1\n"+serverID+"\n"+nonce+"\n"+p.RequestID+"\n"+p.PublicKey)}
 if !ed25519.Verify(ed25519.PublicKey(key),transcript,sig){
  return request,keyArray,false
 }
 copy(keyArray[:],key)
 return request,keyArray,true
}

// WebSocket binary-message framing adapted to the already authorized
// opaque stream bridge. Relay never parses or decrypts media content.
type wsOpaqueConn struct{
 raw *websocket.Conn
 reader io.Reader
}
func (w *wsOpaqueConn) Read(dst []byte)(int,error){
 if len(dst)==0{return 0,nil}
 for {
  if w.reader==nil{
   kind,r,err:=w.raw.NextReader()
   if err!=nil{return 0,err}
   if kind!=websocket.BinaryMessage{return 0,errors.New("binary message required")}
   w.reader=r
  }
  n,err:=w.reader.Read(dst)
  if errors.Is(err,io.EOF){
   w.reader=nil
   if n>0{return n,nil}
   continue
  }
  return n,err
 }
}
func (w *wsOpaqueConn) Write(p []byte)(int,error){
 if len(p)==0{return 0,nil}
 if len(p)>productDataChunk{return 0,errors.New("data chunk too large")}
 if err:=w.raw.WriteMessage(websocket.BinaryMessage,p);err!=nil{return 0,err}
 return len(p),nil
}
func(w *wsOpaqueConn) Close()error{return w.raw.Close()}
func(w *wsOpaqueConn) LocalAddr()net.Addr{return w.raw.UnderlyingConn().LocalAddr()}
func(w *wsOpaqueConn) RemoteAddr()net.Addr{return w.raw.UnderlyingConn().RemoteAddr()}
// Gorilla WebSocket reads become permanently unusable after a timeout.
// The enclosing session hub closes the socket upon cancellation or revoked
// consent, so no per-Read deadline is needed or safe for this wrapper.
func(w *wsOpaqueConn) SetDeadline(t time.Time)error{return w.raw.SetWriteDeadline(t)}
func(w *wsOpaqueConn) SetReadDeadline(t time.Time)error{return nil}
func(w *wsOpaqueConn) SetWriteDeadline(t time.Time)error{return w.raw.SetWriteDeadline(t)}

// Data traffic is accepted ONLY for a matching currently authenticated
// control-generation handle, one exact accepted invitation and a fresh
// request-specific Ed25519 proof. The E2E media permission is still
// independently enforced on the endpoints.
func newProductDataHandler(ctx context.Context,serverID string,p *consentPilot)http.Handler{
 return newProductStreamHandler(ctx,serverID,p,0)
}
func newProductInputHandler(ctx context.Context,serverID string,p *consentPilot)http.Handler{
 return newProductStreamHandler(ctx,serverID,p,1)
}
func newProductFilesHandler(ctx context.Context,serverID string,p *consentPilot)http.Handler{
 return newProductStreamHandler(ctx,serverID,p,2)
}
func newProductPasswordHandler(ctx context.Context,serverID string,p *consentPilot)http.Handler{
 return newProductStreamHandler(ctx,serverID,p,3)
}
func newProductStreamHandler(ctx context.Context,serverID string,p *consentPilot,kind int)http.Handler{
 path,protocol:=productDataPath,productDataProtocol
 if kind==1 {path,protocol=productInputPath,productInputProtocol}
 if kind==2 {path,protocol=productFilesPath,productFilesProtocol}
  if kind==3 {path,protocol=productPasswordPath,productPasswordProtocol}
 upgrader:=websocket.Upgrader{HandshakeTimeout:5*time.Second,
  Subprotocols:[]string{protocol},
  CheckOrigin:func(r *http.Request)bool{return len(r.Header.Values("Origin"))==0}}
 slots:=make(chan struct{},256)
 return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  w.Header().Set("Cache-Control","no-store")
  protocols:=websocket.Subprotocols(r)
  if ctx.Err()!=nil || r.TLS==nil || r.TLS.Version!=tls.VersionTLS13 ||
    r.Method!=http.MethodGet || r.URL.Path!=path ||
    r.URL.RawQuery!="" || r.URL.RawPath!="" || len(r.Header.Values("Origin"))!=0 ||
    len(protocols)!=1 || protocols[0]!=protocol{
    w.WriteHeader(http.StatusForbidden);return
  }
  select{
  case slots<-struct{}{}:defer func(){<-slots}()
  default:w.WriteHeader(http.StatusServiceUnavailable);return
  }
  c,err:=upgrader.Upgrade(w,r,nil)
  if err!=nil{return}
  defer c.Close()
  c.SetReadLimit(1024)
  var nonceBytes [32]byte
  if _,err=rand.Read(nonceBytes[:]);err!=nil{return}
  nonce:=base64.RawURLEncoding.EncodeToString(nonceBytes[:])
  if writeLink(c,map[string]any{"type":"challenge","server_identity":serverID,"nonce":nonce})!=nil{return}
  proof,err:=readProductDataProof(c)
  if err!=nil{return}
  // The authentication deadline must NOT carry over to long-lived video.
  if c.SetReadDeadline(time.Time{})!=nil{return}
  request,key,ok:=validProductProofKind(proof,serverID,nonce,kind)
  if !ok{return}
  q,cancel:=context.WithTimeout(ctx,3*time.Second)
  id,err:=p.lookup(q,key[:])
  expired:=q.Err()!=nil
  cancel()
  if err!=nil || expired || !presence.ValidID(id){return}
  p.mu.Lock()
  peer:=p.live[id]
  now:=time.Now()
  if peer==nil || !bytes.Equal(p.known[id],key[:]) ||
   peer.last.IsZero() || now.Before(peer.last) ||
   !now.Before(peer.last.Add(presence.Freshness)) || p.productHub==nil {
   p.mu.Unlock();return
  }
  events,err:=p.engine.Events(peer.handle)
  accepted:=false
  if err==nil{
   for _,event:=range events {
    if event.ID==proof.RequestID && (event.State==consent.Accepted ||
      kind==3 && event.State==consent.Pending){
     accepted=true;break
    }
   }
  }
  if !accepted{p.mu.Unlock();return}
  hub:=p.productHub
  if kind==1 {hub=p.inputHub}
  if kind==2 {hub=p.filesHub}
  if kind==3 {hub=p.passwordHub}
  if hub==nil {p.mu.Unlock();return}
  c.SetReadLimit(productDataChunk)
  done,err:=hub.JoinWithDone(request,peer.handle,&wsOpaqueConn{raw:c})
  p.mu.Unlock()
  if err!=nil{return}
  // The hub now owns all data reads and raw socket retirement.
  select{
  case <-done:
  case <-ctx.Done():
   hub.Stop(request)
   <-done
  case <-r.Context().Done():
   hub.Stop(request)
   <-done
  }
 })
}
