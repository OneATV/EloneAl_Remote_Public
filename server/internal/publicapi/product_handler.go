package publicapi

import (
 "context"
 "errors"
 "net/http"
 "net/netip"

 "elonealremote/server/internal/presence"
 "elonealremote/server/internal/consent"

 "github.com/gorilla/websocket"
)

// NewProductRelayHandler mounts one shared product control owner and its
// independent E2E byte streams. Legacy Stage 7 probe pools are NOT used.
// The existing enrollment handler supplies Ed25519 device registration.
// Perimeter deployment still requires a real TLS 1.3 listener and firewall;
// the caller never takes enrollment authorization from an HTTP header.
func NewProductRelayHandler(ctx context.Context,serverID,version string,
 enrollment http.Handler,lookup ActiveLookup,registry *presence.Registry,
 maxDevices int)(http.Handler,error){
 if ctx==nil || ctx.Err()!=nil || serverID=="" || version=="" ||
  enrollment==nil || lookup==nil || registry==nil ||
  maxDevices<2 || maxDevices>1024{return nil,errors.New("invalid product relay configuration")}
 const maxSessions=256
 pilot,err:=newProductConsentPilot(lookup,maxDevices,maxSessions)
 if err!=nil{return nil,err}
 shared:=newSharedLinkHandler(ctx,serverID,nil,lookup,registry,maxDevices,
  pilot,netip.Addr{},true,nil)
 // Product always requires the consent-capable control protocol; an
 // identity-only heartbeat must not occupy the same device's presence slot.
 link:=http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  requested:=websocket.Subprotocols(r)
  if len(requested)!=1 || requested[0]!=consent.Protocol {
   w.WriteHeader(http.StatusForbidden);return
  }
  shared.ServeHTTP(w,r)
 })
 base,err:=NewPerimeterPilotHandler(serverID,version,enrollment,link)
 if err!=nil{return nil,err}
 data:=newProductDataHandler(ctx,serverID,pilot)
 input:=newProductInputHandler(ctx,serverID,pilot)
 files:=newProductFilesHandler(ctx,serverID,pilot)
 password:=newProductPasswordHandler(ctx,serverID,pilot)
 context.AfterFunc(ctx,func(){pilot.productHub.StopAll();pilot.inputHub.StopAll();pilot.filesHub.StopAll();pilot.passwordHub.StopAll()})
 return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.URL!=nil {
   switch r.URL.Path {
   case productDataPath: data.ServeHTTP(w,r);return
   case productInputPath: input.ServeHTTP(w,r);return
   case productFilesPath: files.ServeHTTP(w,r);return
   case productPasswordPath: password.ServeHTTP(w,r);return
   }
  }
  base.ServeHTTP(w,r)
 }),nil
}
