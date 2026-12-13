package vesus

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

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
		{"v1-compat", toshus.ProtoV1, toshus.CipherChaCha20Poly1305},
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
