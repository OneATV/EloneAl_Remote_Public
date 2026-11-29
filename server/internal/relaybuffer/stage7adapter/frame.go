//go:build stage7_adapter_candidate

package stage7adapter

import (
	"encoding/binary"
	"errors"
	"io"
	"time"
	"unicode/utf8"
)

const (
	opContinuation byte = 0
	opText byte = 1
	opBinary byte = 2
	opClose byte = 8
	opPing byte = 9
	opPong byte = 10
	dataMessageMax = 32 * 1024
	controlMessageMax = 2048
	dataByteMax = 640 * 1024
	controlByteMax = 512 * 1024
	dataFrameMax = 256
	serviceFrameMax = 16
	fragmentMax = 64
)

var errFrame = errors.New("stage7 websocket frame denied")

type wireProfile uint8

const (
	wireData wireProfile = iota + 1
	wireControl
)

type wirePhase uint8

const (
	wireInitial wirePhase = iota
	wireAwaitBarrier
	wireActive
)

func (p wireProfile) messageMax() int {
	if p == wireData {
		return dataMessageMax
	}
	if p == wireControl {
		return controlMessageMax
	}
	return 0
}

func (p wireProfile) byteMax() uint64 {
	if p == wireData {
		return dataByteMax
	}
	return controlByteMax
}

func (p wireProfile) dataOpcode() byte {
	if p == wireData {
		return opBinary
	}
	return opText
}

type frameBudget struct {
	data, service int
	bytes uint64
	stream bool
	window time.Time
}

// Charge before reading/writing any payload. An invalid or exhausted
// frame is terminal; no refund. Initial ticket and ACK count as data
// frames but not as opaque stream bytes. Each direction has its own
// budget. Pair ownership must conserve bytes across read and forwarding.
func (b *frameBudget) charge(service bool, n uint64, countBytes bool, p wireProfile) bool {
	frames,services,bytesLimit:=dataFrameMax,serviceFrameMax,p.byteMax()
	if b.stream && p==wireData {
		now:=time.Now()
		if b.window.IsZero() || now.Sub(b.window)>=time.Second {
			b.window=now;b.data=0;b.service=0;b.bytes=0
		}
		frames,services,bytesLimit=8192,128,16*1024*1024
	}
	if service {
		if b.service >= services || n > 125 {
			return false
		}
		b.service++
		return true
	}
	if b.data >= frames {
		return false
	}
	b.data++
	if countBytes {
		if b.bytes > bytesLimit || n > bytesLimit-b.bytes {
			return false
		}
		b.bytes += n
	}
	return true
}

type frameHeader struct {
	fin bool
	opcode byte
	n uint64
	mask [4]byte
}

// A progressing, bounded exact read. A zero-progress or malformed
// io.Reader result is fatal; the owner supplies the immutable deadline.
// This does not open a socket or set/rearm a deadline.
func readExact(r io.Reader, dst []byte) error {
	for len(dst) != 0 {
		n, err := r.Read(dst)
		if n < 0 || n > len(dst) || err != nil || n == 0 {
			return errFrame
		}
		dst = dst[n:]
	}
	return nil
}

// Server-side ingress requires masking, no extensions, canonical length.
// Never allocate a payload from a declared length. No payload is read here.
func readHeader(r io.Reader) (frameHeader, error) {
	var h frameHeader
	var raw [14]byte
	if err := readExact(r, raw[:2]); err != nil {
		return h, err
	}
	if raw[0]&0x70 != 0 || raw[1]&0x80 == 0 {
		return h, errFrame
	}
	h.fin = raw[0]&0x80 != 0
	h.opcode = raw[0]&0x0f
	switch h.opcode {
	case opContinuation, opText, opBinary, opClose, opPing, opPong:
	default:
		return h, errFrame
	}
	discriminator := raw[1]&0x7f
	offset := 2
	switch discriminator {
	case 126:
		if err := readExact(r, raw[2:4]); err != nil {
			return h, err
		}
		h.n = uint64(binary.BigEndian.Uint16(raw[2:4]))
		if h.n < 126 {
			return h, errFrame
		}
		offset = 4
	case 127:
		if err := readExact(r, raw[2:10]); err != nil {
			return h, err
		}
		h.n = binary.BigEndian.Uint64(raw[2:10])
		if h.n < 65536 || h.n>>63 != 0 {
			return h, errFrame
		}
		offset = 10
	default:
		h.n = uint64(discriminator)
	}
	if err := readExact(r, raw[offset:offset+4]); err != nil {
		return h, err
	}
	copy(h.mask[:], raw[offset:offset+4])
	return h, nil
}

func unmask(p []byte, key [4]byte) {
	for i := range p {
		p[i] ^= key[i&3]
	}
}

// RFC6455 wire statuses plus registered service statuses 1012–1014;
// 1004, 1005, 1006, 1015 and unassigned protocol codes are not echoed.
// 1010 is a client-only extension-negotiation failure status.
func validClose(p []byte, fromClient bool) bool {
	if len(p) == 0 {
		return true
	}
	if len(p) < 2 || len(p) > 125 {
		return false
	}
	code := binary.BigEndian.Uint16(p[:2])
	valid := code >= 3000 && code <= 4999
	switch code {
	case 1000, 1001, 1002, 1003, 1007, 1008, 1009, 1011, 1012, 1013, 1014:
		valid = true
	case 1010:
		valid = fromClient
	}
	return valid && utf8.Valid(p[2:])
}

type frameEvent struct {
	opcode byte
	payload []byte
}

// One reader owner, one caller-owned fixed message buffer for the
// entire lifetime, one bounded control scratch. Returned slices are
// borrowed until next() or retirement; never enqueue them, and finish
// forwarding/consuming before next(). Control events can interrupt a
// fragmented message without overwriting its accumulated payload.
type frameReader struct {
	profile wireProfile
	phase wirePhase
	budget frameBudget
	buf []byte
	control [125]byte
	used, fragments int
	fragmented bool
	closed bool
}

func newFrameReader(p wireProfile, buf []byte) (*frameReader, error) {
	if p.messageMax() == 0 || len(buf) != p.messageMax() {
		return nil, errFrame
	}
	r := &frameReader{profile:p, buf:buf[:len(buf):len(buf)]}
	if p == wireControl {
		r.phase = wireActive
	}
	return r,nil
}

func (r *frameReader) fail() (frameEvent,error) {
	r.closed = true
	return frameEvent{},errFrame
}

// Only the pair owner calls this after both initial ACK submissions
// complete and current handles/generation are revalidated. A codec
// state transition alone does NOT establish authorization.
func (r *frameReader) beginOpaque() error {
	if r.closed || r.profile != wireData || r.phase != wireAwaitBarrier || r.fragmented {
		r.closed = true
		return errFrame
	}
	r.phase = wireActive
	return nil
}

func (r *frameReader) next(src io.Reader) (frameEvent,error) {
	if r.closed || src == nil || r.profile.messageMax() == 0 || len(r.buf) != r.profile.messageMax() {
		return r.fail()
	}
	for {
		h,err := readHeader(src)
		if err != nil {
			return r.fail()
		}
		if h.opcode >= opClose {
			if !r.budget.charge(true,h.n,false,r.profile) ||
				!h.fin || (h.opcode == opClose && h.n == 1) {
				return r.fail()
			}
			p := r.control[:int(h.n):int(h.n)]
			if readExact(src,p) != nil {
				return r.fail()
			}
			unmask(p,h.mask)
			if h.opcode == opClose {
				if !validClose(p,true) {
					return r.fail()
				}
				r.closed = true
			}
			return frameEvent{h.opcode,p},nil
		}
		if !r.budget.charge(false,h.n,r.phase == wireActive,r.profile) ||
			r.phase == wireAwaitBarrier {
			return r.fail()
		}
		if h.opcode == opContinuation {
			if !r.fragmented {
				return r.fail()
			}
		} else {
			if r.fragmented || h.opcode != r.profile.dataOpcode() {
				return r.fail()
			}
			r.used,r.fragments = 0,0
		}
		max := len(r.buf)
		if r.phase == wireInitial {
			max = 33
		}
		if r.fragments >= fragmentMax || r.used > max ||
			h.n > uint64(max-r.used) {
			return r.fail()
		}
		// Reject an impossible final size before consuming payload.
		total := r.used+int(h.n)
		if h.fin && (total == 0 || (r.phase == wireInitial && total != 33)) {
			return r.fail()
		}
		r.fragments++
		p := r.buf[r.used:total]
		if readExact(src,p) != nil {
			return r.fail()
		}
		unmask(p,h.mask)
		r.used = total
		r.fragmented = !h.fin
		if !h.fin {
			continue
		}
		message := r.buf[:r.used:r.used]
		if r.profile == wireControl && !utf8.Valid(message) {
			return r.fail()
		}
		if r.phase == wireInitial {
			if message[0] != 1 {
				return r.fail()
			}
			var nonzero byte
			for _, b := range message[1:] {
				nonzero |= b
			}
			if nonzero == 0 {
				return r.fail()
			}
			r.phase = wireAwaitBarrier
		}
		r.used,r.fragments = 0,0
		return frameEvent{r.profile.dataOpcode(),message},nil
	}
}

// One writer owner; server emits unmasked, unfragmented frames only.
// Caller sets the fixed per-operation deadline before writeFrame and
// closes the pair on failure. No retry of short or failed writes, no
// hidden queue or automatic pong/close response.
type frameWriter struct {
	profile wireProfile
	phase wirePhase
	budget frameBudget
	closed bool
}

func newFrameWriter(p wireProfile) (*frameWriter,error) {
	if p.messageMax() == 0 {
		return nil,errFrame
	}
	w := &frameWriter{profile:p}
	if p == wireControl {
		w.phase = wireActive
	}
	return w,nil
}

func (w *frameWriter) beginOpaque() error {
	if w.closed || w.profile != wireData || w.phase != wireAwaitBarrier {
		w.closed = true
		return errFrame
	}
	w.phase = wireActive
	return nil
}

func writeExact(dst io.Writer,p []byte) error {
	if len(p) == 0 {
		return nil
	}
	n,err := dst.Write(p)
	if err != nil || n != len(p) {
		return errFrame
	}
	return nil
}

func (w *frameWriter) writeFrame(dst io.Writer,opcode byte,p []byte) error {
	if w.closed || dst == nil || w.profile.messageMax() == 0 {
		w.closed = true
		return errFrame
	}
	service := opcode == opClose || opcode == opPing || opcode == opPong
	n := uint64(len(p))
	if !w.budget.charge(service,n,w.phase == wireActive,w.profile) {
		w.closed = true
		return errFrame
	}
	if service {
		if opcode == opClose && !validClose(p,false) {
			w.closed = true
			return errFrame
		}
	} else if opcode != w.profile.dataOpcode() || n == 0 ||
		n > uint64(w.profile.messageMax()) || w.phase == wireAwaitBarrier ||
		(w.phase == wireInitial && (len(p) != 1 || p[0] != 2)) ||
		(w.profile == wireControl && !utf8.Valid(p)) {
		w.closed = true
		return errFrame
	}
	var h [4]byte
	h[0] = 0x80|opcode
	size := 2
	if n < 126 {
		h[1] = byte(n)
	} else {
		h[1] = 126
		binary.BigEndian.PutUint16(h[2:4],uint16(n))
		size = 4
	}
	if writeExact(dst,h[:size]) != nil || writeExact(dst,p) != nil {
		w.closed = true
		return errFrame
	}
	if opcode == opClose {
		w.closed = true
	} else if !service && w.phase == wireInitial {
		w.phase = wireAwaitBarrier
	}
	return nil
}
