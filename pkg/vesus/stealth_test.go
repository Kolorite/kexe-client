package vesus

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"kexe-client/pkg/toshus"
)

func TestStealthConnRoundTripAllModes(t *testing.T) {
	modes := []struct {
		name     string
		protoVer byte
		cipherID byte
	}{
		{"v2-aes-128-gcm", toshus.ProtoV2, toshus.CipherAES128GCM},
		{"v2-chacha20", toshus.ProtoV2, toshus.CipherChaCha20Poly1305},
		{"v26-aes-128-gcm", toshus.ProtoV26, toshus.CipherAES128GCM},
	}

	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()

			seed := make([]byte, 32)
			_, _ = rand.Read(seed)

			cli, err := NewStealthConnV2(c1, "test-secret", seed, m.protoVer, m.cipherID, false)
			if err != nil {
				t.Fatalf("client stealth init: %v", err)
			}
			srv, err := NewStealthConnV2(c2, "test-secret", seed, m.protoVer, m.cipherID, true)
			if err != nil {
				t.Fatalf("server stealth init: %v", err)
			}
			defer cli.Close()
			defer srv.Close()

			cli.SetPacing(true)
			cli.StartMutualCover()
			srv.StartMutualCover()

			payload := make([]byte, 96*1024)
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
		})
	}
}

func TestStealthConnRejectsWrongSecretV2(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	seed := make([]byte, 32)
	_, _ = rand.Read(seed)

	cli, _ := NewStealthConnV2(c1, "secret-a", seed, toshus.ProtoV2, toshus.CipherAES128GCM, false)
	srv, _ := NewStealthConnV2(c2, "secret-b", seed, toshus.ProtoV2, toshus.CipherAES128GCM, true)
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

func TestUTLSClientHelloCarriesAuthSessionID(t *testing.T) {
	const secret = "session-id-auth-test-2026"
	for _, fp := range []string{"firefox", "chrome"} {
		t.Run(fp, func(t *testing.T) {
			c, s := net.Pipe()
			defer c.Close()
			defer s.Close()

			rawCh := make(chan []byte, 1)
			go func() {
				_, _, raw, _, _ := toshus.ReadTLSRecord(s)
				rawCh <- raw
				_ = s.Close()
			}()

			uConn := utls.UClient(c, &utls.Config{
				ServerName:         "www.example.com",
				InsecureSkipVerify: true,
			}, pickHelloID(fp))
			if err := uConn.BuildHandshakeState(); err != nil {
				t.Fatalf("BuildHandshakeState: %v", err)
			}
			uConn.HandshakeState.Hello.SessionId = toshus.BuildAuthSessionID(secret)
			if err := uConn.MarshalClientHello(); err != nil {
				t.Fatalf("MarshalClientHello: %v", err)
			}
			_ = uConn.Handshake()

			raw := <-rawCh
			if !toshus.VerifyClientHelloSessionID(raw, secret) {
				t.Fatalf("%s ClientHello did not carry valid HMAC SessionID (len=%d)", fp, len(raw))
			}
			if toshus.VerifyClientHelloSessionID(raw, "wrong-secret") {
				t.Fatalf("%s ClientHello accepted wrong secret", fp)
			}
		})
	}
}

func TestVisionDecouplerSplitsInnerTLSHandshake(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	cli, _ := NewStealthConnV2(c1, "vision-sec", seed, toshus.ProtoV26, toshus.CipherAES128GCM, false)
	srv, _ := NewStealthConnV2(c2, "vision-sec", seed, toshus.ProtoV26, toshus.CipherAES128GCM, true)
	defer cli.Close()
	defer srv.Close()

	inner := make([]byte, 512)
	inner[0] = 0x02
	inner[9] = 0x16
	inner[10] = 0x03
	inner[11] = 0x01
	_, _ = rand.Read(inner[12:])

	go func() {
		_, _ = cli.Write(inner)
	}()

	got := make([]byte, len(inner))
	if _, err := io.ReadFull(srv, got); err != nil {
		t.Fatalf("read decoupled inner TLS failed: %v", err)
	}
	if !bytes.Equal(got, inner) {
		t.Fatal("decoupled inner TLS payload mismatch")
	}
}
