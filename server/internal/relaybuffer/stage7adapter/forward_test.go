//go:build stage7_adapter_candidate

package stage7adapter

import (
	"bytes"
	"context"
	"io"
	"sync"
	"testing"
	"time"
)

func TestPumpClaimAndRetirementBarrier(t *testing.T) {
	o,c,now:=pairFixture(t)
	gen,raw:=pairIssue(t,o,c,now)
	a,ga,_:=pairAttach(t,o,c,now,raw[0])
	b,gb,_:=pairAttach(t,o,c,now,raw[1])
	ids:=[2]uint64{a,b}
	guards:=[2]*deadlineGuard{ga,gb}
	if _,err:=o.claimPumpsLocked(now,c,gen,ids,guards);err==nil { t.Fatal("before ACK") }
	for _,id:=range ids {
		if _,err:=o.startAckLocked(now,c,id,gen);err!=nil { t.Fatal(err) }
		if !o.finishAckLocked(now,c,id,gen,true) { t.Fatal("ACK") }
	}
	if _,err:=o.claimPumpsLocked(now,c,gen,[2]uint64{b,a},guards);err==nil { t.Fatal("wrong roles") }
	if _,err:=o.claimPumpsLocked(now,c,gen,ids,guards);err!=nil { t.Fatal(err) }
	if _,err:=o.claimPumpsLocked(now,c,gen,ids,guards);err==nil { t.Fatal("duplicate claim") }
	_=ga.Close();_=gb.Close()
	if o.exitedLocked(a,ga,true) || o.exitedLocked(b,gb,true) { t.Fatal("refunded before pumps joined") }
	o.pumpsExitedLocked(gen)
	if !o.exitedLocked(a,ga,true) || !o.exitedLocked(b,gb,true) || !o.retireLocked() { t.Fatal("retirement") }
}

// In-memory conn for the forwarding core, no TLS handshake, network
// or listener. Production endpoint constructor still requires actual TLS.
type forwardMemoryConn struct {
	recordedConn
	input *bytes.Reader
	output bytes.Buffer
	afterRead func()
}
func (c *forwardMemoryConn) Read(p []byte)(int,error){
	n,err:=c.input.Read(p)
	if c.afterRead!=nil { c.afterRead() }
	return n,err
}
func (c *forwardMemoryConn) Write(p []byte)(int,error){return c.output.Write(p)}

func TestForwardDirectionOpaqueAndLocalPong(t *testing.T) {
	o,c,now:=pairFixture(t)
	gen,raw:=pairIssue(t,o,c,now)
	var ends [2]*forwardEndpoint
	for i:=range ends {
		id,g,_:=pairAttach(t,o,c,now,raw[i])
		rd:=readerFor(t,wireData)
		if _,err:=rd.next(bytes.NewReader(masked(true,opBinary,ticket())));err!=nil { t.Fatal(err) }
		wr:=writerFor(t,wireData)
		if err:=wr.writeFrame(io.Discard,opBinary,[]byte{2});err!=nil { t.Fatal(err) }
		if rd.beginOpaque()!=nil || wr.beginOpaque()!=nil { t.Fatal("codec transition") }
		conn:=&forwardMemoryConn{input:bytes.NewReader(nil)}
		ends[i]=&forwardEndpoint{id:id,guard:g,conn:conn,reader:rd,writer:wr,writeTurn:make(chan struct{},1)}
	}
	for _,e:=range ends {
		if _,err:=o.startAckLocked(now,c,e.id,gen);err!=nil { t.Fatal(err) }
		if !o.finishAckLocked(now,c,e.id,gen,true) { t.Fatal("ACK") }
	}
	if _,err:=o.claimPumpsLocked(now,c,gen,[2]uint64{ends[0].id,ends[1].id},[2]*deadlineGuard{ends[0].guard,ends[1].guard});err!=nil { t.Fatal(err) }
	src:=ends[0].conn.(*forwardMemoryConn)
	dst:=ends[1].conn.(*forwardMemoryConn)
	p:=[]byte{0x16,0x03,0x03,0x00,0x01,0xff}
	in:=append(masked(true,opPing,[]byte{7}),masked(true,opBinary,p)...)
	in=append(in,masked(true,opClose,nil)...)
	src.input=bytes.NewReader(in)
	r:=forwardingRoute{lock:&sync.Mutex{},owner:o,snapshotLocked:func()currentPair{return c},now:func()time.Time{return now}}
	if err:=forwardDirection(context.Background(),r,gen,ends[0],ends[1]);err==nil { t.Fatal("close ignored") }
	if !bytes.Equal(src.output.Bytes(),[]byte{0x8a,1,7}) { t.Fatal("pong routed incorrectly") }
	want:=append([]byte{0x82,byte(len(p))},p...)
	if !bytes.Equal(dst.output.Bytes(),want) { t.Fatal("opaque bytes changed") }
}

func TestForwardPermitRevocation(t *testing.T) {
	o,c,now:=pairFixture(t)
	gen,raw:=pairIssue(t,o,c,now)
	a,ga,_:=pairAttach(t,o,c,now,raw[0])
	b,gb,_:=pairAttach(t,o,c,now,raw[1])
	for _,id:=range []uint64{a,b} {
		if _,err:=o.startAckLocked(now,c,id,gen);err!=nil { t.Fatal(err) }
		if !o.finishAckLocked(now,c,id,gen,true) { t.Fatal("ACK") }
	}
	r:=forwardingRoute{lock:&sync.Mutex{},owner:o,snapshotLocked:func()currentPair{return c},now:func()time.Time{return now}}
	src,dst:=&forwardEndpoint{id:a,guard:ga},&forwardEndpoint{id:b,guard:gb}
	if _,err:=o.claimPumpsLocked(now,c,gen,[2]uint64{a,b},[2]*deadlineGuard{ga,gb});err!=nil { t.Fatal(err) }
	if _,err:=r.permit(gen,src,dst);err!=nil { t.Fatal(err) }
	c.handles[1]=nil
	if _,err:=r.permit(gen,src,dst);err==nil || !ga.rawClosed.Load() || !gb.rawClosed.Load() { t.Fatal("revocation did not close pair") }
}

func TestForwardRejectsUnclaimedPair(t *testing.T) {
	o,c,now:=pairFixture(t)
	gen,raw:=pairIssue(t,o,c,now)
	a,ga,_:=pairAttach(t,o,c,now,raw[0])
	b,gb,_:=pairAttach(t,o,c,now,raw[1])
	for _,id:=range []uint64{a,b} {
		if _,err:=o.startAckLocked(now,c,id,gen);err!=nil { t.Fatal(err) }
		if !o.finishAckLocked(now,c,id,gen,true) { t.Fatal("ACK") }
	}
	r:=forwardingRoute{lock:&sync.Mutex{},owner:o,snapshotLocked:func()currentPair{return c},now:func()time.Time{return now}}
	src,dst:=&forwardEndpoint{id:a,guard:ga},&forwardEndpoint{id:b,guard:gb}
	if _,err:=r.permit(gen,src,dst);err==nil || !ga.rawClosed.Load() || !gb.rawClosed.Load() { t.Fatal("unclaimed pump admitted") }
}

func TestForwardReadCannotBorrowRefreshedRoutingDeadline(t *testing.T) {
	o,c,now:=pairFixture(t)
	gen,raw:=pairIssue(t,o,c,now)
	var ends [2]*forwardEndpoint
	for i:=range ends {
		id,g,_:=pairAttach(t,o,c,now,raw[i])
		rd:=readerFor(t,wireData)
		if _,err:=rd.next(bytes.NewReader(masked(true,opBinary,ticket())));err!=nil { t.Fatal(err) }
		wr:=writerFor(t,wireData)
		if err:=wr.writeFrame(io.Discard,opBinary,[]byte{2});err!=nil { t.Fatal(err) }
		if rd.beginOpaque()!=nil || wr.beginOpaque()!=nil { t.Fatal("codec transition") }
		conn:=&forwardMemoryConn{input:bytes.NewReader(nil)}
		ends[i]=&forwardEndpoint{id:id,guard:g,conn:conn,reader:rd,writer:wr,writeTurn:make(chan struct{},1)}
	}
	for _,e:=range ends {
		if _,err:=o.startAckLocked(now,c,e.id,gen);err!=nil { t.Fatal(err) }
		if !o.finishAckLocked(now,c,e.id,gen,true) { t.Fatal("ACK") }
	}
	if _,err:=o.claimPumpsLocked(now,c,gen,[2]uint64{ends[0].id,ends[1].id},[2]*deadlineGuard{ends[0].guard,ends[1].guard});err!=nil { t.Fatal(err) }
	src:=ends[0].conn.(*forwardMemoryConn)
	dst:=ends[1].conn.(*forwardMemoryConn)
	original:=now.Add(time.Second)
	c.validUntil=original
	src.input=bytes.NewReader(masked(true,opBinary,[]byte{7,8,9}))
	src.afterRead=func(){now=original;c.validUntil=original.Add(time.Second)}
	route:=forwardingRoute{lock:&sync.Mutex{},owner:o,snapshotLocked:func()currentPair{return c},now:func()time.Time{return now}}
	if err:=forwardDirection(context.Background(),route,gen,ends[0],ends[1]);err==nil { t.Fatal("expired read admitted") }
	if dst.output.Len()!=0 { t.Fatal("late bytes forwarded") }
}
