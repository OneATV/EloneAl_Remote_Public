//go:build stage7_adapter_candidate

package stage7adapter

import (
	"time"
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

func masked(fin bool,opcode byte,p []byte) []byte {
	first := opcode
	if fin { first |= 0x80 }
	h := []byte{first,0x80}
	if len(p) < 126 {
		h[1] |= byte(len(p))
	} else {
		h[1] |= 126
		h = append(h,byte(len(p)>>8),byte(len(p)))
	}
	h = append(h,1,2,3,4)
	for i,b := range p { h = append(h,b^byte(i%4+1)) }
	return h
}

func readerFor(t *testing.T,p wireProfile) *frameReader {
	t.Helper()
	r,e := newFrameReader(p,make([]byte,p.messageMax()))
	if e != nil { t.Fatal(e) }
	return r
}

func writerFor(t *testing.T,p wireProfile) *frameWriter {
	t.Helper()
	w,e := newFrameWriter(p)
	if e != nil { t.Fatal(e) }
	return w
}

func ticket() []byte {
	p := make([]byte,33)
	p[0],p[32] = 1,9
	return p
}

func activeReader(t *testing.T) *frameReader {
	t.Helper()
	r := readerFor(t,wireData)
	if _,e := r.next(bytes.NewReader(masked(true,opBinary,ticket()))); e != nil { t.Fatal(e) }
	if e := r.beginOpaque(); e != nil { t.Fatal(e) }
	return r
}

func activeWriter(t *testing.T) *frameWriter {
	t.Helper()
	w := writerFor(t,wireData)
	if e := w.writeFrame(io.Discard,opBinary,[]byte{2}); e != nil { t.Fatal(e) }
	if e := w.beginOpaque(); e != nil { t.Fatal(e) }
	return w
}

func TestFragmentedTicketAndControlInterleave(t *testing.T) {
	r := readerFor(t,wireData)
	p := ticket()
	in := append(masked(false,opBinary,p[:17]),masked(true,opPing,[]byte{7})...)
	in = append(in,masked(true,opContinuation,p[17:])...)
	src := bytes.NewReader(in)
	e,err := r.next(src)
	if err != nil || e.opcode != opPing || !bytes.Equal(e.payload,[]byte{7}) { t.Fatal(e,err) }
	e,err = r.next(src)
	if err != nil || e.opcode != opBinary || !bytes.Equal(e.payload,p) { t.Fatal(e,err) }
	if r.budget.data != 2 || r.budget.service != 1 || r.budget.bytes != 0 { t.Fatal(r.budget) }
	if err := r.beginOpaque(); err != nil { t.Fatal(err) }
	e,err = r.next(bytes.NewReader(masked(true,opBinary,[]byte{9,8})))
	if err != nil || !bytes.Equal(e.payload,[]byte{9,8}) || r.budget.bytes != 2 { t.Fatal(e,err) }
}

func TestBarrierAndInitialTypes(t *testing.T) {
	for _,p := range [][]byte{{1},append([]byte{1},make([]byte,32)...),append([]byte{2},make([]byte,32)...)} {
		r := readerFor(t,wireData)
		if _,err := r.next(bytes.NewReader(masked(true,opBinary,p))); err == nil { t.Fatal("invalid ticket") }
	}
	r := readerFor(t,wireData)
	if _,err := r.next(bytes.NewReader(masked(true,opBinary,ticket()))); err != nil { t.Fatal(err) }
	src := bytes.NewReader(masked(true,opBinary,[]byte{1,2}))
	if _,err := r.next(src); err == nil || src.Len() != 2 { t.Fatal("early payload consumed") }
	if err := r.beginOpaque(); err == nil { t.Fatal("revived reader") }
	w := writerFor(t,wireData)
	if err := w.writeFrame(io.Discard,opBinary,[]byte{2}); err != nil { t.Fatal(err) }
	if err := w.writeFrame(io.Discard,opBinary,[]byte{9}); err == nil { t.Fatal("early write") }
	if err := w.beginOpaque(); err == nil { t.Fatal("revived writer") }
}

func TestInvalidHeaderNeverReadsPayload(t *testing.T) {
	cases := [][]byte{
		{0x82,0x01,9}, // missing mask
		{0xc2,0x81,1,2,3,4,9}, // RSV
		{0x83,0x81,1,2,3,4,9}, // unknown opcode
		{0x82,0xfe,0,125,1,2,3,4,9}, // noncanonical 16-bit
		{0x82,0xff,0,0,0,0,0,0,0,126,1,2,3,4,9}, // noncanonical 64-bit
		{0x82,0xff,0x80,0,0,0,0,0,0,0,1,2,3,4,9}, // high bit
		{0x82,0xfe,0x80,1,1,2,3,4,9}, // over 32KiB
		{0x89,0xfe,0,126,1,2,3,4,9}, // oversized control
		{0x09,0x81,1,2,3,4,9}, // fragmented ping
		{0x88,0x81,1,2,3,4,9}, // close length one
		{0x80,0x81,1,2,3,4,9}, // orphan continuation
		{0x81,0x81,1,2,3,4,9}, // text in binary profile
	}
	for i,b := range cases {
		r := activeReader(t)
		src := bytes.NewReader(b)
		if _,err := r.next(src); err == nil || src.Len() == 0 { t.Fatalf("case %d consumed payload or accepted",i) }
		if _,err := r.next(bytes.NewReader(masked(true,opBinary,[]byte{1}))); err == nil { t.Fatal("revived") }
	}
}

func TestFragmentAndMessageBounds(t *testing.T) {
	r := activeReader(t)
	var in []byte
	in = append(in,masked(false,opBinary,[]byte{1})...)
	for i:=1;i<fragmentMax;i++ { in = append(in,masked(false,opContinuation,nil)...) }
	in = append(in,masked(true,opContinuation,[]byte{9})...)
	src := bytes.NewReader(in)
	if _,err := r.next(src); err == nil || src.Len()!=1 { t.Fatal("fragment bound") }

	r = activeReader(t)
	in = append(masked(false,opBinary,make([]byte,dataMessageMax)),masked(true,opContinuation,[]byte{9})...)
	src = bytes.NewReader(in)
	if _,err := r.next(src); err == nil || src.Len()!=1 { t.Fatal("message bound") }

	r = readerFor(t,wireControl)
	in = append(masked(false,opText,[]byte{0xd0}),masked(true,opContinuation,[]byte{0x90})...)
	e,err := r.next(bytes.NewReader(in))
	if err != nil || string(e.payload)!="А" { t.Fatal(e,err) }
	r = readerFor(t,wireControl)
	if _,err := r.next(bytes.NewReader(masked(true,opText,[]byte{0xff}))); err == nil { t.Fatal("bad utf8") }
}

func TestByteAndFrameBudgets(t *testing.T) {
	r := activeReader(t)
	full := masked(true,opBinary,make([]byte,dataMessageMax))
	for i:=0;i<dataByteMax/dataMessageMax;i++ {
		if _,err := r.next(bytes.NewReader(full)); err != nil { t.Fatal(i,err) }
	}
	src := bytes.NewReader(masked(true,opBinary,[]byte{9}))
	if _,err := r.next(src); err == nil || src.Len()!=1 { t.Fatal("byte cap") }

	r = activeReader(t)
	for i:=1;i<dataFrameMax;i++ {
		if _,err := r.next(bytes.NewReader(masked(true,opBinary,[]byte{1}))); err != nil { t.Fatal(i,err) }
	}
	src = bytes.NewReader(masked(true,opBinary,[]byte{9}))
	if _,err := r.next(src); err == nil || src.Len()!=1 { t.Fatal("frame cap") }

	r = activeReader(t)
	for i:=0;i<serviceFrameMax;i++ {
		if _,err := r.next(bytes.NewReader(masked(true,opPing,nil))); err != nil { t.Fatal(i,err) }
	}
	src = bytes.NewReader(masked(true,opPong,[]byte{9}))
	if _,err := r.next(src); err == nil || src.Len()!=1 { t.Fatal("service cap") }
}

func TestCloseValidationAndTerminalState(t *testing.T) {
	for _,p := range [][]byte{nil,{3,232},{3,240},{3,232,'o','k'},append([]byte{3,232},bytes.Repeat([]byte{'x'},123)...)} {
		r := activeReader(t)
		e,err := r.next(bytes.NewReader(masked(true,opClose,p)))
		if err != nil || e.opcode!=opClose || !bytes.Equal(e.payload,p) { t.Fatal(e,err) }
		if _,err := r.next(bytes.NewReader(nil)); err == nil { t.Fatal("read after close") }
		w := activeWriter(t)
		if err := w.writeFrame(io.Discard,opClose,p); err != nil { t.Fatal(err) }
		if err := w.writeFrame(io.Discard,opPong,nil); err == nil { t.Fatal("write after close") }
	}
	for _,p := range [][]byte{{0},{3,236},{3,237},{3,238},{3,247},{3,232,0xff}} {
		r := activeReader(t)
		if _,err := r.next(bytes.NewReader(masked(true,opClose,p))); err == nil { t.Fatal("invalid close",p) }
		w := activeWriter(t)
		var dst bytes.Buffer
		if err := w.writeFrame(&dst,opClose,p); err == nil || dst.Len()!=0 { t.Fatal("reflected invalid close",p) }
	}
}

type shortWriter struct { calls int }
func (w *shortWriter) Write(p []byte) (int,error) { w.calls++; return len(p)-1,nil }
type stalledReader struct{}
func (stalledReader) Read([]byte) (int,error) { return 0,nil }

func TestNoRetryAndCanonicalOutput(t *testing.T) {
	w := activeWriter(t)
	var dst bytes.Buffer
	p := bytes.Repeat([]byte{0x9a},126)
	if err := w.writeFrame(&dst,opBinary,p); err != nil { t.Fatal(err) }
	out := dst.Bytes()
	if len(out)!=130 || out[0]!=0x82 || out[1]!=126 || binary.BigEndian.Uint16(out[2:4])!=126 || !bytes.Equal(out[4:],p) { t.Fatal("noncanonical output") }
	s := &shortWriter{}
	if err := w.writeFrame(s,opBinary,[]byte{1}); err == nil || s.calls!=1 { t.Fatal("short header retried") }
	if err := w.writeFrame(s,opBinary,[]byte{1}); err == nil || s.calls!=1 { t.Fatal("write after failure") }
	r := activeReader(t)
	if _,err := r.next(stalledReader{}); err == nil { t.Fatal("zero progress") }
	r = activeReader(t)
	p = masked(true,opBinary,[]byte{1,2})
	if _,err := r.next(bytes.NewReader(p[:len(p)-1])); err == nil { t.Fatal("partial payload") }
}

func TestClientOnlyCloseAndZeroValueDenial(t *testing.T) {
	p := []byte{3,242} // 1010: valid only from client
	r := activeReader(t)
	e,err := r.next(bytes.NewReader(masked(true,opClose,p)))
	if err != nil || e.opcode != opClose || !bytes.Equal(e.payload,p) { t.Fatal(e,err) }
	w := activeWriter(t)
	var dst bytes.Buffer
	if err := w.writeFrame(&dst,opClose,p); err == nil || dst.Len()!=0 { t.Fatal("server emitted 1010") }
	var zeroReader frameReader
	src := bytes.NewReader(masked(true,opPing,nil))
	if _,err := zeroReader.next(src); err == nil || src.Len()!=6 { t.Fatal("zero reader accepted") }
	var zeroWriter frameWriter
	if err := zeroWriter.writeFrame(&dst,opPing,nil); err == nil || dst.Len()!=0 { t.Fatal("zero writer accepted") }
}

func TestWriterLimits(t *testing.T) {
	w := activeWriter(t)
	full := make([]byte,dataMessageMax)
	for i:=0;i<dataByteMax/dataMessageMax;i++ {
		if err := w.writeFrame(io.Discard,opBinary,full); err != nil { t.Fatal(i,err) }
	}
	var dst bytes.Buffer
	if err := w.writeFrame(&dst,opBinary,[]byte{1}); err == nil || dst.Len()!=0 { t.Fatal("opaque output byte cap") }
	w = activeWriter(t)
	for i:=1;i<dataFrameMax;i++ {
		if err := w.writeFrame(io.Discard,opBinary,[]byte{1}); err != nil { t.Fatal(i,err) }
	}
	if err := w.writeFrame(&dst,opBinary,[]byte{1}); err == nil || dst.Len()!=0 { t.Fatal("data output frame cap") }
	w = writerFor(t,wireControl)
	for i:=0;i<serviceFrameMax;i++ {
		if err := w.writeFrame(io.Discard,opPong,nil); err != nil { t.Fatal(i,err) }
	}
	if err := w.writeFrame(&dst,opPong,nil); err == nil || dst.Len()!=0 { t.Fatal("service output frame cap") }
}

type payloadShortWriter struct { calls int }
func (w *payloadShortWriter) Write(p []byte) (int,error) {
	w.calls++
	if w.calls == 1 { return len(p),nil }
	return len(p)-1,nil
}

func TestPartialPayloadWriteNotRetried(t *testing.T) {
	w := activeWriter(t)
	dst := &payloadShortWriter{}
	if err := w.writeFrame(dst,opBinary,[]byte{1,2}); err == nil || dst.calls!=2 { t.Fatal("partial payload accepted") }
	if err := w.writeFrame(dst,opBinary,[]byte{3}); err == nil || dst.calls!=2 { t.Fatal("terminal writer reused") }
}

func TestLiveFrameBudgetRefreshesWithoutLifetimeExhaustion(t *testing.T){
    b:=frameBudget{stream:true}
    for i:=0;i<1024;i++{
        if !b.charge(false,1024,true,wireData){t.Fatal("live data stopped",i)}
    }
    b.window=time.Now().Add(-2*time.Second)
    if !b.charge(false,32,true,wireData) || b.data!=1 || b.bytes!=32{t.Fatal("window did not refresh",b)}
    if b.charge(false,16*1024*1024,true,wireData){t.Fatal("window byte ceiling not enforced")}
}
