package relaybuffer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func streamPair(t *testing.T) (net.Conn, net.Conn, context.CancelFunc, <-chan error) {
	t.Helper()
	a, left := net.Pipe()
	b, right := net.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	t.Cleanup(func() { a.Close(); b.Close() })
	_ = a.SetDeadline(time.Now().Add(3 * time.Second))
	_ = b.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan error, 1)
	go func() { done <- Bridge(ctx, left, right) }()
	return a, b, cancel, done
}

func awaitBridge(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(4 * time.Second):
		t.Fatal("bridge did not retire")
		return nil
	}
}

func TestBridgeBidirectionalStream(t *testing.T) {
	a, b, cancel, done := streamPair(t)
	for _, pair := range [][2]net.Conn{{a, b}, {b, a}} {
		data := bytes.Repeat([]byte{0x16, 0x03, 0x03, 0x00, 0x20, 0xff}, 20000)
		sent := make(chan error, 1)
		go func() { _, err := pair[0].Write(data); sent <- err }()
		got := make([]byte, len(data))
		if _, err := io.ReadFull(pair[1], got); err != nil {
			t.Fatal(err)
		}
		if err := <-sent; err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			t.Fatal("stream altered")
		}
	}
	cancel()
	if err := awaitBridge(t, done); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestBridgeEitherDisconnect(t *testing.T) {
	for _, closeLeft := range []bool{true, false} {
		a, b, _, done := streamPair(t)
		if !closeLeft {
			a, b = b, a
		}
		a.Close()
		if err := awaitBridge(t, done); err == nil {
			t.Fatal("missing terminal error")
		}
		if _, err := b.Read(make([]byte, 1)); err == nil {
			t.Fatal("other stream survived")
		}
	}
}

func TestBridgeCancelBlockedWrite(t *testing.T) {
	a, _, cancel, done := streamPair(t)
	sent := make(chan error, 1)
	go func() { _, err := a.Write([]byte{1}); sent <- err }()
	select {
	case err := <-sent:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("pump did not read")
	}
	cancel()
	if err := awaitBridge(t, done); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestBridgeWithoutSessionDeadline(t *testing.T) {
    a,left:=net.Pipe()
    defer a.Close()
    b,right:=net.Pipe()
    defer b.Close()
    ctx,cancel:=context.WithCancel(context.Background())
    defer cancel()
    done:=make(chan error,1)
    go func(){done<-Bridge(ctx,left,right)}()
    sending:=make(chan error,1)
    go func(){_,err:=a.Write([]byte("stream"));sending<-err}()
    msg:=make([]byte,6)
    if _,err:=io.ReadFull(b,msg);err!=nil||string(msg)!="stream"{t.Fatalf("bridge lost data: %s %v",msg,err)}
    if err:=<-sending;err!=nil{t.Fatal(err)}
    cancel()
    if err:=awaitBridge(t,done);!errors.Is(err,context.Canceled){t.Fatal(err)}
}

func TestBridgeDeadline(t *testing.T) {
	a, left := net.Pipe()
	defer a.Close()
	b, right := net.Pipe()
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Bridge(ctx, left, right) }()
	if err := awaitBridge(t, done); err == nil {
		t.Fatal("deadline not enforced")
	}
	if _, err := a.Read(make([]byte, 1)); err == nil {
		t.Fatal("left not closed")
	}
}

func TestConcurrentBridgesDoNotShareLifetime(t *testing.T) {
    a1,left1:=net.Pipe()
    b1,right1:=net.Pipe()
    defer a1.Close();defer b1.Close()
    a2,left2:=net.Pipe()
    b2,right2:=net.Pipe()
    defer a2.Close();defer b2.Close()
    ctx1,cancel1:=context.WithCancel(context.Background())
    defer cancel1()
    ctx2,cancel2:=context.WithCancel(context.Background())
    defer cancel2()
    done1,done2:=make(chan error,1),make(chan error,1)
    go func(){done1<-Bridge(ctx1,left1,right1)}()
    go func(){done2<-Bridge(ctx2,left2,right2)}()
    cancel1()
    if err:=awaitBridge(t,done1);!errors.Is(err,context.Canceled){t.Fatal(err)}
    payload:=[]byte("independent encrypted stream")
    sent:=make(chan error,1)
    go func(){_,err:=a2.Write(payload);sent<-err}()
    output:=make([]byte,len(payload))
    if _,err:=io.ReadFull(b2,output);err!=nil||!bytes.Equal(output,payload){
        t.Fatalf("second session damaged: %s %v",output,err)
    }
    if err:=<-sent;err!=nil{t.Fatal(err)}
    cancel2()
    if err:=awaitBridge(t,done2);!errors.Is(err,context.Canceled){t.Fatal(err)}
}
