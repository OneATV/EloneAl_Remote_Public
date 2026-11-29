//go:build stage7_adapter_candidate

package stage7adapter

import (
	"errors"
	"net"
	"sync"
	"time"
)

// Wraps an externally supplied already bound listener. No socket bind
// or serving call is made by construction. One token before Accept,
// max eight accepted raw owners including legacy, TLS handshake and
// upgraded connections. If raw close is uncertain, retain its token.
// Closing interrupts both a blocked Accept and a wait for capacity.
type candidateListener struct {
	raw net.Listener
	tokens chan struct{}
	done chan struct{}
	mu sync.Mutex
	closed bool
	active []*deadlineGuard
	occupied []bool
	closeOnce sync.Once
	closeErr error
}

func WrapCandidateListener(raw net.Listener) (net.Listener,error) {
	return WrapCandidateListenerCapacity(raw,8)
}

func WrapCandidateListenerCapacity(raw net.Listener,capacity int)(net.Listener,error){
	if raw==nil || capacity<1 || capacity>4096{return nil,errPhase}
	return &candidateListener{raw:raw,tokens:make(chan struct{},capacity),done:make(chan struct{}),active:make([]*deadlineGuard,capacity),occupied:make([]bool,capacity)},nil
}

func (l *candidateListener) Accept()(net.Conn,error){
	select {
	case <-l.done:return nil,net.ErrClosed
	case l.tokens<-struct{}{}:
	}
	// Reserve a fixed record before entering the underlying accept.
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		<-l.tokens
		return nil,net.ErrClosed
	}
	index:=-1
	for i,used:=range l.occupied {if !used{l.occupied[i]=true;index=i;break}}
	l.mu.Unlock()
	if index<0 {<-l.tokens;return nil,errPhase}
	release:=func(){
		l.mu.Lock()
		l.active[index]=nil
		l.occupied[index]=false
		l.mu.Unlock()
		<-l.tokens
	}
	raw,err:=l.raw.Accept()
	accepted:=time.Now()
	if err!=nil{
		if raw==nil {release()} else if e:=raw.Close();e==nil || errors.Is(e,net.ErrClosed){release()}
		return nil,err
	}
	if raw==nil {release();return nil,errPhase}
	g,err:=newDeadlineGuard(raw,accepted,time.Now,release)
	if err!=nil {
		// Constructor owns raw close and returns capacity only on
		// confirmed closure. A failed setter rejects this connection.
		return nil,err
	}
	l.mu.Lock()
	if l.closed{
		l.mu.Unlock()
		_=g.Close()
		return nil,net.ErrClosed
	}
	l.active[index]=g
	l.mu.Unlock()
	return g,nil
}

func (l *candidateListener) Addr() net.Addr{return l.raw.Addr()}

// Complete listener shutdown, distinct from probe-only disable.
// Closing all raw owners also covers hijacked sockets. Existing HTTP
// and probe workers must still be joined by their startup owner.
func (l *candidateListener) Close()error{
	l.closeOnce.Do(func(){
		l.mu.Lock()
		l.closed=true
		close(l.done)
		work:=append([]*deadlineGuard(nil),l.active...)
		l.mu.Unlock()
		l.closeErr=l.raw.Close()
		for _,g:=range work {if g!=nil{_=g.Close()}}
	})
	return l.closeErr
}
