package publicapi

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "crypto/tls"
 "encoding/base64"
 "encoding/hex"
 "errors"
 "io"
 "net"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
 "time"

 "elonealremote/server/internal/consent"
 "elonealremote/server/internal/presence"
 "github.com/gorilla/websocket"
)

func TestProductProofBindsRequestServerAndNonce(t *testing.T){
 pub,private,err:=ed25519.GenerateKey(rand.Reader)
 if err!=nil{t.Fatal(err)}
 var req [32]byte
 req[0]=9
 requestID:=hex.EncodeToString(req[:])
 key:=base64.RawURLEncoding.EncodeToString(pub)
 sign:=func(server,nonce,id string)productDataProof{
  sig:=ed25519.Sign(private,productDataTranscript(server,nonce,id,key))
  return productDataProof{"proof",id,key,base64.RawURLEncoding.EncodeToString(sig)}
 }
 p:=sign("relay.example","nonce-one",requestID)
 got,keyBytes,ok:=validProductProof(p,"relay.example","nonce-one")
 if !ok || got!=req || !bytes.Equal(keyBytes[:],pub){t.Fatal("valid proof rejected")}
 if _,_,ok:=validProductProof(p,"relay.example","nonce-two");ok{t.Fatal("replayed nonce accepted")}
 if _,_,ok:=validProductProof(p,"other.example","nonce-one");ok{t.Fatal("wrong server accepted")}
 other:=req;other[1]=1
 if _,_,ok:=validProductProof(p,"relay.example","nonce-one");!ok{t.Fatal("original changed unexpectedly")}
 p.RequestID=hex.EncodeToString(other[:])
 if _,_,ok:=validProductProof(p,"relay.example","nonce-one");ok{t.Fatal("swapped request accepted")}
 p.RequestID=strings.ToUpper(requestID)
 if _,_,ok:=validProductProof(p,"relay.example","nonce-one");ok{t.Fatal("noncanonical request accepted")}
}
func TestProductControlCreatesAndRevokesExactHubPair(t *testing.T){
 var keys [2][32]byte
 keys[0][0]=1;keys[1][0]=2
 ids:=[2]string{"100000001","100000002"}
 lookup:=func(_ context.Context,key []byte)(string,error){
  for i,k:=range keys{if bytes.Equal(k[:],key){return ids[i],nil}}
  return "",errors.New("not registered")
 }
 p,err:=newProductConsentPilot(lookup,4,4)
 if err!=nil{t.Fatal(err)}
 defer p.productHub.StopAll()
 peers:=[2]*consentPeer{}
 for i:=range peers{
  peers[i],err=p.openLocked(ids[i],keys[i][:],io.NopCloser(strings.NewReader("")))
  if err!=nil{t.Fatal(err)}
 }
 ctx:=context.Background()
 if _,err=p.tickLocked(ctx,peers[0],consent.Command{Type:"create",TargetID:ids[1]},nil);err!=nil{t.Fatal(err)}
 events,err:=p.engine.Events(peers[0].handle)
 if err!=nil || len(events)!=1 || events[0].State!=consent.Pending{t.Fatalf("pending: %+v %v",events,err)}
 requestID:=events[0].ID
 if _,err=p.tickLocked(ctx,peers[1],consent.Command{Type:"decide",RequestID:requestID,Decision:consent.Accepted},nil);err!=nil{t.Fatal(err)}
 if !p.engine.LivePair(requestID,peers[0].handle,peers[1].handle){t.Fatal("accepted control pair not live")}
 raw,err:=hex.DecodeString(requestID);if err!=nil{t.Fatal(err)}
 var request [32]byte;copy(request[:],raw)
 viewer,serverA:=net.Pipe()
 host,serverB:=net.Pipe()
 defer viewer.Close();defer host.Close()
 doneA,err:=p.productHub.JoinWithDone(request,peers[0].handle,serverA)
 if err!=nil{t.Fatal(err)}
 doneB,err:=p.productHub.JoinWithDone(request,peers[1].handle,serverB)
 if err!=nil{t.Fatal(err)}
 if doneA!=doneB{t.Fatal("data roles attached to different sessions")}
 _=viewer.SetWriteDeadline(time.Now().Add(2*time.Second))
 _=host.SetReadDeadline(time.Now().Add(2*time.Second))
 sent:=make(chan error,1)
 go func(){_,err:=viewer.Write([]byte("encrypted payload"));sent<-err}()
 output:=make([]byte,len("encrypted payload"))
 if _,err:=io.ReadFull(host,output);err!=nil || string(output)!="encrypted payload"{
  t.Fatalf("relay payload: %s %v",output,err)
 }
 if err:=<-sent;err!=nil{t.Fatal(err)}
 if _,err=p.tickLocked(ctx,peers[0],consent.Command{Type:"end",RequestID:requestID},nil);err!=nil{t.Fatal(err)}
 if p.engine.LivePair(requestID,peers[0].handle,peers[1].handle){t.Fatal("ended control still active")}
 select{
 case <-doneA:
 case <-time.After(3*time.Second):t.Fatal("End did not cancel product data pair")
 }
 p.remove(peers[0])
 if _,err:=p.productHub.JoinWithDone(request,peers[0].handle,serverA);err==nil{
  t.Fatal("old control joined after logout")
 }
}

func TestProductDataRejectsMissingTLSAndUnauthenticatedLink(t *testing.T){
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 handler,err:=NewProductRelayHandler(ctx,"relay.example","test",
  http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.WriteHeader(http.StatusNoContent)}),
  func(context.Context,[]byte)(string,error){return "",errors.New("not registered")},
  presence.New(),8)
 if err!=nil{t.Fatal(err)}
 for _,tc:=range []struct{tls *tls.ConnectionState;sub string}{
  {nil,productDataProtocol},
  {&tls.ConnectionState{Version:tls.VersionTLS13},"invalid-protocol"},
 }{
  req:=httptest.NewRequest(http.MethodGet,"https://relay.example/v1/session/data",nil)
  req.TLS=tc.tls
  req.Header.Set("Sec-WebSocket-Protocol",tc.sub)
  w:=httptest.NewRecorder()
  handler.ServeHTTP(w,req)
  if w.Result().StatusCode!=http.StatusForbidden{t.Fatalf("unexpected status: %d",w.Result().StatusCode)}
 }
}

func TestProductProofJSONRejectsDuplicateAndUnknownFields(t *testing.T) {
 bad:=[]string{
  `{"type":"proof","type":"proof","request_id":"x","public_key":"y","signature":"z"}`,
  `{"type":"proof","request_id":"x","public_key":"y","signature":"z","admin":true}`,
  `{"type":"proof","request_id":1,"public_key":"y","signature":"z"}`,
  `{"type":"proof","request_id":"x","public_key":"y","signature":"z"}true`,
 }
 for _,payload:=range bad{
  result:=make(chan error,1)
  server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   c,err:=(&websocket.Upgrader{CheckOrigin:func(*http.Request)bool{return true}}).Upgrade(w,r,nil)
   if err!=nil{result<-err;return}
   defer c.Close()
   _,err=readProductDataProof(c)
   result<-err
  }))
  dial:=websocket.Dialer{HandshakeTimeout:2*time.Second}
  c,_,err:=dial.Dial("ws"+strings.TrimPrefix(server.URL,"http"),nil)
  if err!=nil{server.Close();t.Fatal(err)}
  if err=c.WriteMessage(websocket.TextMessage,[]byte(payload));err!=nil{c.Close();server.Close();t.Fatal(err)}
  select{
  case err:=<-result:
   if err==nil{t.Fatal("malformed or ambiguous JSON accepted")}
  case <-time.After(3*time.Second):t.Fatal("proof parser hung")
  }
  _=c.Close()
  server.Close()
 }
}
