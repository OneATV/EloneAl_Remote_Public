package relaybuffer

import (
	"bytes"
	"errors"
	"sync"
	"testing"
)

func mustReceive(t *testing.T, endpoint *Endpoint, want []byte) {
	t.Helper()
	got, err := endpoint.TryReceive()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("received %x error %v; want %x", got, err, want)
	}
}

func TestEachDirectionFIFOAndNoLoopback(t *testing.T) {
	a, b := NewPair()
	if err := a.TrySend([]byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := a.TrySend([]byte("two")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.TryReceive(); !errors.Is(err, ErrEmpty) {
		t.Fatalf("loopback permitted: %v", err)
	}
	if err := b.TrySend([]byte("back")); err != nil {
		t.Fatal(err)
	}
	mustReceive(t, b, []byte("one"))
	mustReceive(t, b, []byte("two"))
	mustReceive(t, a, []byte("back"))
	if _, err := b.TryReceive(); !errors.Is(err, ErrEmpty) {
		t.Fatalf("not empty: %v", err)
	}
}

func TestInputCopiedAndReceiverOwnsDequeue(t *testing.T) {
	a, b := NewPair()
	input := []byte("secret-ciphertext")
	if err := a.TrySend(input); err != nil {
		t.Fatal(err)
	}
	input[0] = 'X'
	mustReceive(t, b, []byte("secret-ciphertext"))
	if _, err := b.TryReceive(); !errors.Is(err, ErrEmpty) {
		t.Fatal(err)
	}
}

func TestExactBoundAndOversizeTerminal(t *testing.T) {
	a, b := NewPair()
	max := bytes.Repeat([]byte{0xa5}, MaxItemBytes)
	if err := a.TrySend(max); err != nil {
		t.Fatal(err)
	}
	mustReceive(t, b, max)
	if err := a.TrySend(bytes.Repeat([]byte{1}, MaxItemBytes+1)); !errors.Is(err, ErrInvalidItem) {
		t.Fatal(err)
	}
	if err := a.TrySend([]byte("late")); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if _, err := b.TryReceive(); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

func TestEmptySendFailsClosed(t *testing.T) {
	a, b := NewPair()
	if err := a.TrySend(nil); !errors.Is(err, ErrInvalidItem) {
		t.Fatal(err)
	}
	if err := b.TrySend([]byte("not accepted")); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

func TestByteBudgetOverflowTerminatesAndWipes(t *testing.T) {
	a, b := NewPair()
	data := bytes.Repeat([]byte{0x9c}, MaxItemBytes)
	for i := 0; i < 2; i++ {
		if err := a.TrySend(data); err != nil {
			t.Fatal(err)
		}
	}
	p := a.pair
	// Keep references for evidence that closing destroys all queued buffers.
	queued := append([][]byte(nil), p.leftToRight.items...)
	if err := a.TrySend([]byte{1}); !errors.Is(err, ErrBackpressure) {
		t.Fatalf("got %v", err)
	}
	for _, s := range queued {
		if !bytes.Equal(s, make([]byte, len(s))) {
			t.Fatal("queued buffer not cleared")
		}
	}
	if !p.closed || p.leftToRight.bytes != 0 || p.rightToLeft.bytes != 0 || len(p.leftToRight.items) != 0 {
		t.Fatal("pair not terminally cleaned")
	}
	if _, err := b.TryReceive(); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

func TestItemBudgetOverflowEvenWithTinyFragments(t *testing.T) {
	a, b := NewPair()
	for i := 0; i < MaxQueuedItems; i++ {
		if err := a.TrySend([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.TrySend([]byte{9}); !errors.Is(err, ErrBackpressure) {
		t.Fatalf("got %v", err)
	}
	if _, err := b.TryReceive(); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

func TestStopByEitherPeerAndIdempotence(t *testing.T) {
	for index := 0; index < 2; index++ {
		a, b := NewPair()
		if err := a.TrySend([]byte{42}); err != nil {
			t.Fatal(err)
		}
		if index == 0 {
			a.Stop()
		} else {
			b.Stop()
		}
		a.Stop()
		b.Stop()
		for _, peer := range []*Endpoint{a, b} {
			if err := peer.TrySend([]byte{9}); !errors.Is(err, ErrClosed) {
				t.Fatal(err)
			}
			if _, err := peer.TryReceive(); !errors.Is(err, ErrClosed) {
				t.Fatal(err)
			}
		}
	}
}

func TestForgedOrForeignEndpointDoesNotAccessOrClosePair(t *testing.T) {
	a, b := NewPair()
	c, d := NewPair()
	fake := &Endpoint{pair: a.pair, left: true}
	for _, endpoint := range []*Endpoint{nil, {}, fake} {
		if err := endpoint.TrySend([]byte{3}); !errors.Is(err, ErrInvalidEndpoint) {
			t.Fatalf("invalid Send: %v", err)
		}
		if _, err := endpoint.TryReceive(); !errors.Is(err, ErrInvalidEndpoint) {
			t.Fatalf("invalid Receive: %v", err)
		}
		endpoint.Stop()
	}
	if err := a.TrySend([]byte{1}); err != nil {
		t.Fatal(err)
	}
	mustReceive(t, b, []byte{1})
	if err := c.TrySend([]byte{2}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.TryReceive(); !errors.Is(err, ErrEmpty) {
		t.Fatal(err)
	}
	mustReceive(t, d, []byte{2})
}

func TestConcurrentSendStopIsTerminal(t *testing.T) {
	a, b := NewPair()
	var wg sync.WaitGroup
	wg.Add(3)
	for _, peer := range []*Endpoint{a, b} {
		peer := peer
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				if err := peer.TrySend([]byte{1}); err != nil {
					return
				}
				_, _ = peer.TryReceive()
			}
		}()
	}
	go func() { defer wg.Done(); a.Stop() }()
	wg.Wait()
	if err := a.TrySend([]byte{1}); !errors.Is(err, ErrClosed) {
		t.Fatalf("late send %v", err)
	}
	if _, err := b.TryReceive(); !errors.Is(err, ErrClosed) {
		t.Fatalf("late receive %v", err)
	}
}
