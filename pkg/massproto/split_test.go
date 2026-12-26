package massproto

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

func TestPairHeaderRoundTrip(t *testing.T) {
	for _, role := range []byte{RoleDuplex, RoleAsymmetric} {
		var id [16]byte
		_, _ = rand.Read(id[:])

		var buf bytes.Buffer
		if err := WritePairHeader(&buf, role, id); err != nil {
			t.Fatalf("write header: %v", err)
		}
		gotRole, gotID, err := ReadPairHeader(&buf)
		if err != nil {
			t.Fatalf("read header: %v", err)
		}
		if gotRole != role || gotID != id {
			t.Fatalf("header mismatch: role=%d id=%x", gotRole, gotID)
		}
	}
}

func TestDuplexSessionPingAndLargeStream(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	srvSess := NewDuplexSession(s, func(target string, stream net.Conn) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
	})
	cliSess := NewDuplexSession(c, nil)
	defer srvSess.Close()
	defer cliSess.Close()

	if !cliSess.IsDuplex() {
		t.Fatal("expected duplex session")
	}
	if _, err := cliSess.Ping(2 * time.Second); err != nil {
		t.Fatalf("duplex ping failed: %v", err)
	}

	st, err := cliSess.Open("echo.local:443")
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer st.Close()

	payload := make([]byte, 1536*1024)
	_, _ = rand.Read(payload)

	writeErr := make(chan error, 1)
	go func() {
		_, werr := st.Write(payload)
		writeErr <- werr
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("duplex stream echo payload mismatch")
	}
}

func TestStreamReadBufOverflowClosesStream(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	sess := NewDuplexSession(s, nil)
	defer sess.Close()
	go func() { _, _ = io.Copy(io.Discard, c) }()

	st := newMassStream(sess, 99, false)
	big := make([]byte, maxStreamReadBuf+1)
	st.pushData(big)

	st.rMu.Lock()
	closed := st.closed
	bufNil := st.rbuf == nil
	st.rMu.Unlock()
	if !closed || !bufNil {
		t.Fatal("expected stream to force-close and release rbuf on overflow")
	}
}

func TestDuplexStreamHalfClose(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	srvSess := NewDuplexSession(s, func(target string, stream net.Conn) {
		defer stream.Close()
		req, err := io.ReadAll(stream)
		if err != nil {
			return
		}
		_, _ = stream.Write(append([]byte("REPLY:"), req...))
		if cw, ok := stream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	})
	cliSess := NewDuplexSession(c, nil)
	defer srvSess.Close()
	defer cliSess.Close()

	st, err := cliSess.Open("halfclose.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	cw, ok := st.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("massStream must implement CloseWrite()")
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("read after CloseWrite failed: %v", err)
	}
	if string(got) != "REPLY:ping" {
		t.Fatalf("unexpected half-close reply: %q", string(got))
	}
}
