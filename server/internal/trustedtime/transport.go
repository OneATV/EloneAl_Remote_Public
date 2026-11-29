package trustedtime

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	maxWorkers = 16
	ratePerSecond = 32
	burst = 32
	exchangeMax = 500 * time.Millisecond
	tokenUnit = uint64(time.Second)
)

// One accept-loop owner, integer token accounting. Every accepted
// connection costs one token, including malformed requests.
type limiter struct {
	last time.Time
	credit uint64
}
func newLimiter(now time.Time) limiter {
	return limiter{last:now,credit:burst*tokenUnit}
}
func (l *limiter) take(now time.Time) bool {
	ns,ok := elapsed(now,l.last)
	if !ok { return false }
	l.last = now
	if ns >= tokenUnit { l.credit = burst*tokenUnit } else {
		l.credit = min(burst*tokenUnit,l.credit+ns*ratePerSecond)
	}
	if l.credit < tokenUnit { return false }
	l.credit -= tokenUnit
	return true
}

func readRequest(r io.Reader) ([requestSize]byte,error) {
	var req [requestSize]byte
	if _,err:=io.ReadFull(r,req[:]); err!=nil { return [requestSize]byte{},errDenied }
	var extra [1]byte
	n,err:=r.Read(extra[:])
	if n!=0 || err!=io.EOF { return [requestSize]byte{},errDenied }
	return req,nil
}

// Exact fixed request, write-half-close, no trailing bytes. No signing
// until framing and deadline are satisfied; no error payload or retry.
func exchange(ctx context.Context, conn net.Conn, s *signer, until time.Time) {
	defer conn.Close()
	if ctx.Err()!=nil || !time.Now().Before(until) || conn.SetDeadline(until)!=nil { return }
	stop := context.AfterFunc(ctx,func(){ _=conn.Close() })
	defer stop()
	req,err:=readRequest(conn)
	if err!=nil || ctx.Err()!=nil || !time.Now().Before(until) { return }
	reply,err:=s.reply(req[:],func() bool { return ctx.Err()==nil && time.Now().Before(until) })
	if err!=nil || ctx.Err()!=nil || !time.Now().Before(until) { return }
	// net.Conn.Write returns a non-nil error for a short write.
	// Close after the exact response; client must receive exact EOF.
	_,_=conn.Write(reply[:])
}

// Private single-run adapter; never creates or mounts a listener.
// The future owner supplies an explicitly approved private bind and
// a healthy signer. Only this function owns listener and connections.
func serve(ctx context.Context, listener *net.TCPListener, approved netip.AddrPort, s *signer) error {
	if listener==nil { return errDenied }
	defer listener.Close()
	if ctx==nil || ctx.Err()!=nil || s==nil || !approved.IsValid() ||
		approved.Port()==0 || !approved.Addr().Is4() || !approved.Addr().IsPrivate() {
		return errDenied
	}
	local,ok:=listener.Addr().(*net.TCPAddr)
	if !ok { return errDenied }
	bound:=local.AddrPort()
	if netip.AddrPortFrom(bound.Addr().Unmap(),bound.Port())!=approved { return errDenied }
	run,cancel:=context.WithCancel(ctx)
	var workers sync.WaitGroup
	slots:=make(chan struct{},maxWorkers)
	stop:=context.AfterFunc(run,func(){ _=listener.Close() })
	defer func(){
		cancel()
		_ = listener.Close()
		stop()
		workers.Wait()
	}()
	limit:=newLimiter(time.Now())
	for {
		conn,err:=listener.AcceptTCP()
		if err!=nil {
			if run.Err()!=nil { return nil }
			return err
		}
		accepted:=time.Now()
		if run.Err()!=nil { _=conn.Close(); return nil }
		if !limit.take(accepted) { _=conn.Close(); continue }
		select {
		case slots<-struct{}{}:
			workers.Add(1)
			go func(c *net.TCPConn, until time.Time){
				defer workers.Done()
				defer func(){ <-slots }()
				exchange(run,c,s,until)
			}(conn,accepted.Add(exchangeMax))
		default:
			_=conn.Close()
		}
	}
}
