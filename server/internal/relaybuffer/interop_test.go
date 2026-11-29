package relaybuffer

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestTrustedTLSInterop is an opt-in ordinary synthetic integration test.
// No product listener, device credentials, screen or input. Go forwards
// bytes on loopback between the two Rust test endpoints.
func TestTrustedTLSInterop(t *testing.T) {
	if os.Getenv("ELONEAL_RUN_TLS_INTEROP") != "1" {
		t.Skip("set ELONEAL_RUN_TLS_INTEROP=1 for Rust/Go loopback test")
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := listener.SetDeadline(time.Now().Add(90 * time.Second)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "cargo", "test", "-p", "er-crypto", "--locked", "trusted_tls::tests::trusted_stream_loopback", "--", "--exact", "--nocapture")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "ELONEAL_TRUSTED_TEST_RELAY="+listener.Addr().String())
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	left, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	right, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer right.Close()
	_ = listener.Close()
	bridgeCtx, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	// The Rust test validates both endpoints, then disconnects. EOF or a
	// closed connection is normal here; a premature error fails Rust.
	_ = Bridge(bridgeCtx, left, right)
	err = cmd.Wait()
	waited = true
	if err != nil {
		t.Fatal(err)
	}
	if bridgeCtx.Err() != nil {
		t.Fatal(bridgeCtx.Err())
	}
}
