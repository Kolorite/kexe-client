package vesus

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

func TestStealthConnRoundTripAndCover(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	seed := make([]byte, 32)
	_, _ = rand.Read(seed)

	cli, err := NewStealthConn(c1, "test-secret", seed, false)
	if err != nil {
		t.Fatalf("client stealth init: %v", err)
	}
	srv, err := NewStealthConn(c2, "test-secret", seed, true)
	if err != nil {
		t.Fatalf("server stealth init: %v", err)
	}
	defer cli.Close()
	defer srv.Close()

	cli.StartMutualCover()
	srv.StartMutualCover()

	// Exceeds 32KB to exercise both anti-ML framing and full-size frames.
	payload := make([]byte, 48*1024)
	_, _ = rand.Read(payload)

	errCh := make(chan error, 1)
	go func() {
		_, werr := cli.Write(payload)
		errCh <- werr
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(srv, got); err != nil {
		t.Fatalf("server read failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("client write failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("decrypted payload mismatch")
	}
}

func TestStealthConnRejectsWrongSecret(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	seed := make([]byte, 32)
	_, _ = rand.Read(seed)

	cli, _ := NewStealthConn(c1, "secret-a", seed, false)
	srv, _ := NewStealthConn(c2, "secret-b", seed, true)
	defer cli.Close()
	defer srv.Close()

	go func() {
		_, _ = cli.Write([]byte("hello"))
	}()

	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 32)
	if _, err := srv.Read(buf); err == nil {
		t.Fatal("expected AEAD authentication failure for mismatched secret")
	}
}
