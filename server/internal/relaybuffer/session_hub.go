package relaybuffer

import (
    "context"
    "errors"
    "net"
    "sync"
    "time"

    "elonealremote/server/internal/consent"
)

// SessionHub routes opaque E2E streams only after the trusted control owner
// verifies an accepted request and passes its EXACT authenticated Connection
// handles. It never accepts a device ID or an HTTP client claim as proof.
// A separate Hub is owned by each server deployment, not by each pair.
var ErrSession = errors.New("remote session unavailable")

const (
    attachWindow = 15 * time.Second // One-time transport establishment only.
    revocationCheck = 2 * time.Second
    maxHubSessions = 1024
)

type liveSession struct {
    request [32]byte
    viewer, host *consent.Connection
    live func() bool
    ctx context.Context
    cancel context.CancelFunc
    ready chan struct{}
    slots [2]net.Conn
    joined bool
}

// The live predicate MUST check the original accepted request and two
// authenticated control generations, registration, presence and withdrawal.
// Product server callers must invoke Stop immediately on End/withdrawal;
// the periodic check is a backup for missed network/control teardown.
type SessionHub struct {
    mu sync.Mutex
    sessions map[[32]byte]*liveSession
    capacity int
    attachTimeout time.Duration
}

func NewSessionHub(capacity int) (*SessionHub,error) {
    return NewSessionHubWithWindow(capacity,attachWindow)
}
// Pre-authorization password transport needs enough time for a user to type
// a password. It remains a pending-only, separately authenticated channel.
func NewSessionHubWithWindow(capacity int,window time.Duration) (*SessionHub,error){
    if capacity<1 || capacity>maxHubSessions || window<=0 ||
        window>time.Minute{return nil,ErrSession}
    return &SessionHub{sessions:make(map[[32]byte]*liveSession),
        capacity:capacity,attachTimeout:window},nil
}

func (h *SessionHub) Register(request [32]byte, viewer,host *consent.Connection,
    live func()bool)error{
    if h==nil || request==([32]byte{}) || viewer==nil || host==nil ||
        viewer==host || live==nil || !live() {return ErrSession}
    ctx,cancel:=context.WithCancel(context.Background())
    s:=&liveSession{request:request,viewer:viewer,host:host,live:live,
        ctx:ctx,cancel:cancel,ready:make(chan struct{})}
    h.mu.Lock()
    if len(h.sessions)>=h.capacity || h.sessions[request]!=nil {
        h.mu.Unlock();cancel();return ErrSession
    }
    h.sessions[request]=s
    h.mu.Unlock()
    go h.run(s)
    return nil
}

// Join is called only by the server's authenticated data-socket handler,
// which passes the ORIGINAL consent.Connection handle, never a client ID.
// The raw connection is transferred (and closed on rejection).
// Join is kept for plain net.Conn owners and compatibility with existing
// in-memory tests. The product WS adapter uses JoinWithDone to retain
// its upgraded handler until this session closes.
func (h *SessionHub) Join(request [32]byte, actor *consent.Connection, wire net.Conn) error {
    _,err:=h.JoinWithDone(request,actor,wire)
    return err
}

// JoinWithDone atomically binds an already authenticated peer's *original*
// control handle to an exclusive data slot and returns the session's done
// signal. All rejected connections are closed here, not retained.
func (h *SessionHub) JoinWithDone(request [32]byte, actor *consent.Connection, wire net.Conn) (<-chan struct{},error) {
    if wire==nil {return nil,ErrSession}
    if h==nil || request==([32]byte{}) || actor==nil {
        _=wire.Close();return nil,ErrSession
    }
    h.mu.Lock()
    s:=h.sessions[request]
    if s==nil || s.ctx.Err()!=nil || s.joined {
        h.mu.Unlock();_=wire.Close();return nil,ErrSession
    }
    role:= -1
    switch actor {
    case s.viewer:role=0
    case s.host:role=1
    }
    if role<0 || s.slots[role]!=nil {
        h.mu.Unlock();_=wire.Close();return nil,ErrSession
    }
    s.slots[role]=wire
    if s.slots[0]!=nil && s.slots[1]!=nil {
        s.joined=true
        close(s.ready)
    }
    done:=s.ctx.Done()
    h.mu.Unlock()
    return done,nil
}

func (h *SessionHub) run(s *liveSession){
    defer h.retire(s)
    timer:=time.NewTimer(h.attachTimeout)
    defer timer.Stop()
    select{
    case <-s.ctx.Done():return
    case <-timer.C:return
    case <-s.ready:
    }
    if !s.live() || s.ctx.Err()!=nil{return}
    // Once paired, there is no maximum lifetime. Bridge returns on
    // disconnect/backpressure; the monitor revokes on lost authorization.
    outcome:=make(chan error,1)
    go func(){outcome<-Bridge(s.ctx,s.slots[0],s.slots[1])}()
    ticker:=time.NewTicker(revocationCheck)
    defer ticker.Stop()
    for {
        select {
        case <-outcome:return
        case <-s.ctx.Done():
            <-outcome
            return
        case <-ticker.C:
            if !s.live(){s.cancel()}
        }
    }
}

func (h *SessionHub) retire(s *liveSession){
    h.mu.Lock()
    if h.sessions[s.request]==s{delete(h.sessions,s.request)}
    sockets:=s.slots
    h.mu.Unlock()
    s.cancel()
    for _,c:=range sockets{if c!=nil{_=c.Close()}}
}

// Stop is called on End, withdrawal, logout or server shutdown. Cancels the
// two directions immediately; concurrent/other sessions remain unaffected.
func (h *SessionHub) Stop(request [32]byte){
    if h==nil{return}
    h.mu.Lock()
    s:=h.sessions[request]
    var sockets [2]net.Conn
    if s!=nil{
        delete(h.sessions,request)
        sockets=s.slots
    }
    h.mu.Unlock()
    if s!=nil{
        s.cancel()
        for _,c:=range sockets{if c!=nil{_=c.Close()}}
    }
}

func (h *SessionHub) StopAll(){
    if h==nil{return}
    h.mu.Lock()
    type retiring struct{
        s *liveSession
        sockets [2]net.Conn
    }
    sessions:=make([]retiring,0,len(h.sessions))
    for _,s:=range h.sessions{sessions=append(sessions,retiring{s,s.slots})}
    h.sessions=make(map[[32]byte]*liveSession)
    h.mu.Unlock()
    for _,entry:=range sessions{
        entry.s.cancel()
        for _,c:=range entry.sockets{if c!=nil{_=c.Close()}}
    }
}
