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
	var id [16]byte
	_, _ = rand.Read(id[:])

	var buf bytes.Buffer
	if err := WritePairHeader(&buf, RoleUplink, id); err != nil {
		t.Fatalf("write header: %v", err)
	}
	role, gotID, err := ReadPairHeader(&buf)
	if err != nil {
		t.Fatalf("read header: %v", err)
	}
	if role != RoleUplink || gotID != id {
		t.Fatalf("header mismatch: role=%d id=%x", role, gotID)
	}
}

func TestPairMatcher(t *testing.T) {
	m := NewPairMatcher()
	var id [16]byte
	_, _ = rand.Read(id[:])

	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer a1.Close()
	defer a2.Close()
	defer b1.Close()
	defer b2.Close()

	if _, _, ready := m.Submit(RoleUplink, id, a1); ready {
		t.Fatal("pair should not be ready after uplink only")
	}
	up, down, ready := m.Submit(RoleDownlink, id, b1)
	if !ready || up != a1 || down != b1 {
		t.Fatal("pair matcher returned wrong channels")
	}
}

func TestSplitSessionPingAndStream(t *testing.T) {
	cUp, sUp := net.Pipe()
	cDown, sDown := net.Pipe()
	defer cUp.Close()
	defer sUp.Close()
	defer cDown.Close()
	defer sDown.Close()

	srvSess := NewSplitSession(sDown, sUp, func(target string, stream net.Conn) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
	})
	cliSess := NewSplitSession(cUp, cDown, nil)
	defer srvSess.Close()
	defer cliSess.Close()

	if _, err := cliSess.Ping(2 * time.Second); err != nil {
		t.Fatalf("ping failed: %v", err)
	}

	st, err := cliSess.Open("echo.local:443")
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer st.Close()

	payload := make([]byte, 64*1024)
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
		t.Fatal("stream echo payload mismatch")
	}
}
