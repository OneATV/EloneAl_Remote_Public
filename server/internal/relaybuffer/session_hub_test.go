package relaybuffer

import(
    "bytes"
    "errors"
    "io"
    "net"
    "sync/atomic"
    "testing"
    "time"

    "elonealremote/server/internal/consent"
)

func openHub(t *testing.T)(*SessionHub,*consent.Engine,[4]*consent.Connection){
    t.Helper()
    h,err:=NewSessionHub(4);if err!=nil{t.Fatal(err)}
    e:=consent.New()
    var peers [4]*consent.Connection
    for i,id:=range []string{"100000001","100000002","100000003","100000004"}{
        peers[i],err=e.Open(id);if err!=nil{t.Fatal(err)}
    }
    t.Cleanup(h.StopAll)
    return h,e,peers
}
func idFor(v byte)[32]byte{var r [32]byte;r[0]=v;return r}
func joinPair(t *testing.T,h *SessionHub,id [32]byte,a,b *consent.Connection)(net.Conn,net.Conn){
    t.Helper()
    inA,rawA:=net.Pipe()
    inB,rawB:=net.Pipe()
    t.Cleanup(func(){_=inA.Close();_=inB.Close()})
    if err:=h.Join(id,a,rawA);err!=nil{t.Fatal(err)}
    if err:=h.Join(id,b,rawB);err!=nil{t.Fatal(err)}
    return inA,inB
}
func transmit(t *testing.T,a,b net.Conn,p []byte){
    t.Helper()
    _=a.SetDeadline(time.Now().Add(2*time.Second))
    _=b.SetDeadline(time.Now().Add(2*time.Second))
    sent:=make(chan error,1)
    go func(){_,err:=a.Write(p);sent<-err}()
    got:=make([]byte,len(p))
    _,err:=io.ReadFull(b,got)
    if err!=nil||!bytes.Equal(got,p){t.Fatalf("wire corruption %v %x",err,got)}
    if err:=<-sent;err!=nil{t.Fatal(err)}
}
func TestSessionHubConcurrentIndependentStreams(t *testing.T){
    h,_,p:=openHub(t)
    var alive atomic.Bool;alive.Store(true)
    for _,spec:=range []struct{ id byte; viewer,host *consent.Connection }{
        {1,p[0],p[1]},{2,p[2],p[3]},
    }{
        if err:=h.Register(idFor(spec.id),spec.viewer,spec.host,alive.Load);err!=nil{t.Fatal(err)}
    }
    a,b:=joinPair(t,h,idFor(1),p[0],p[1])
    c,d:=joinPair(t,h,idFor(2),p[2],p[3])
    transmit(t,a,b,[]byte("first E2E session"))
    transmit(t,d,c,[]byte("second E2E session"))
    h.Stop(idFor(1))
    transmit(t,c,d,[]byte("second remains independent"))
    _=a.SetReadDeadline(time.Now().Add(time.Second))
    if _,err:=a.Read(make([]byte,1));err==nil{t.Fatal("revoked stream still live")}
}
func TestSessionHubRejectsWrongActorsAndStopsOnWithdrawal(t *testing.T){
    h,_,p:=openHub(t)
    var live atomic.Bool;live.Store(true)
    id:=idFor(3)
    if err:=h.Register(id,p[0],p[1],live.Load);err!=nil{t.Fatal(err)}
    attacker,raw:=net.Pipe();defer attacker.Close()
    if err:=h.Join(id,p[2],raw);!errors.Is(err,ErrSession){t.Fatal(err)}
    _=attacker.SetReadDeadline(time.Now().Add(time.Second))
    if _,err:=attacker.Read(make([]byte,1));err==nil{t.Fatal("wrong actor socket not closed")}
    a,b:=joinPair(t,h,id,p[0],p[1])
    transmit(t,a,b,[]byte("authorized"))
    live.Store(false)
    // Trusted server always calls Stop when End or withdrawal is delivered.
    h.Stop(id)
    if err:=h.Register(id,p[0],p[1],live.Load);!errors.Is(err,ErrSession){t.Fatal("withdrawn authorization reused")}
}
func TestSessionHubNoImplicitSessionOrDuplicateAttach(t *testing.T){
    h,_,p:=openHub(t)
    id:=idFor(4)
    a,raw:=net.Pipe();defer a.Close()
    if err:=h.Join(id,p[0],raw);!errors.Is(err,ErrSession){t.Fatal(err)}
    if err:=h.Register(id,p[0],p[1],func()bool{return true});err!=nil{t.Fatal(err)}
    if err:=h.Register(id,p[0],p[1],func()bool{return true});!errors.Is(err,ErrSession){t.Fatal("duplicate admitted")}
    first,raw1:=net.Pipe();defer first.Close()
    if err:=h.Join(id,p[0],raw1);err!=nil{t.Fatal(err)}
    duplicate,raw2:=net.Pipe();defer duplicate.Close()
    if err:=h.Join(id,p[0],raw2);!errors.Is(err,ErrSession){t.Fatal("duplicate joined")}
    h.Stop(id)
    if err:=h.Join(id,p[1],raw2);!errors.Is(err,ErrSession){t.Fatal("retired session joined")}
}
func TestSessionHubRejectsUnboundAuthorization(t *testing.T){
    h,_,p:=openHub(t)
    if err:=h.Register(idFor(5),p[0],p[0],func()bool{return true});!errors.Is(err,ErrSession){t.Fatal(err)}
    if err:=h.Register(idFor(5),p[0],p[1],func()bool{return false});!errors.Is(err,ErrSession){t.Fatal(err)}
    if err:=h.Register([32]byte{},p[0],p[1],func()bool{return true});!errors.Is(err,ErrSession){t.Fatal(err)}
}
