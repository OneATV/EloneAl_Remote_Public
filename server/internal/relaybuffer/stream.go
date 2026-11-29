package relaybuffer

import (
    "context"
    "errors"
    "io"
    "net"
    "time"
)

const (
    streamBuffer = 32 * 1024
    // Operation deadlines protect bounded buffers from a stalled receiver.
    // They do NOT impose a maximum duration on an otherwise live session.
    streamWriteTimeout = 5 * time.Second
    streamReadCheck = 2 * time.Second
)

var ErrStream = errors.New("invalid opaque stream configuration")

// Bridge forwards only opaque bytes between two already authenticated and
// authorized endpoints. The caller owns the authorization, E2E protocol,
// revocation context and independent session routing. Several Bridges may
// run concurrently; no process-global pair or cumulative byte quota exists.
// Cancellation or failure closes both sockets and joins both pumps.
func Bridge(ctx context.Context, left, right net.Conn) error {
    if left!=nil {defer left.Close()}
    if right!=nil {defer right.Close()}
    if ctx==nil || left==nil || right==nil || left==right {return ErrStream}
    if err:=ctx.Err();err!=nil{return err}
    stop:=context.AfterFunc(ctx,func(){_ = left.Close();_ = right.Close()})
    defer stop()

    done:=make(chan error,2)
    go func(){done<-copyOpaque(ctx,right,left)}()
    go func(){done<-copyOpaque(ctx,left,right)}()

    var result error
    remaining:=2
    select{
    case result=<-done:remaining--
    case <-ctx.Done():result=ctx.Err()
    }
    _=left.Close()
    _=right.Close()
    for ;remaining>0;remaining--{<-done}
    if err:=ctx.Err();err!=nil{return err}
    return result
}

func copyOpaque(ctx context.Context,dst,src net.Conn)error{
    buf:=make([]byte,streamBuffer)
    defer clear(buf)
    for{
        if err:=ctx.Err();err!=nil{return err}
        if err:=src.SetReadDeadline(time.Now().Add(streamReadCheck));err!=nil{return err}
        n,readErr:=src.Read(buf)
        if n<0 || n>len(buf){return io.ErrNoProgress}
        if n>0 {
            if err:=ctx.Err();err!=nil{return err}
            // One deadline for the entire bounded chunk, even when a
            // legitimate net.Conn reports partial successful writes.
            if err:=dst.SetWriteDeadline(time.Now().Add(streamWriteTimeout));err!=nil{return err}
            remaining:=buf[:n]
            for len(remaining)>0 {
                if err:=ctx.Err();err!=nil{return err}
                written,err:=dst.Write(remaining)
                if err!=nil{return err}
                if written<=0 || written>len(remaining){return io.ErrNoProgress}
                remaining=remaining[written:]
            }
        }
        if readErr!=nil{
            var network net.Error
            if n==0 && errors.As(readErr,&network)&&network.Timeout()&&ctx.Err()==nil{continue}
            return readErr
        }
        if n==0{return io.ErrNoProgress}
    }
}
