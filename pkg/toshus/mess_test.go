package toshus

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"net"
	"testing"
)

func TestBuildMirrorMap(t *testing.T) {
	m := BuildMirrorMap("www.microsoft.com:443", []string{"dl.google.com", "example.org:8443"})
	if m["www.microsoft.com"] != "www.microsoft.com:443" {
		t.Fatalf("unexpected default mirror: %q", m["www.microsoft.com"])
	}
	if m["dl.google.com"] != "dl.google.com:443" {
		t.Fatalf("expected implicit port 443, got %q", m["dl.google.com"])
	}
	if m["example.org"] != "example.org:8443" {
		t.Fatalf("expected explicit port 8443, got %q", m["example.org"])
	}
}

func makeFakeTLSRecord(recType byte, payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = recType
	out[1] = 0x03
	out[2] = 0x03
	binary.BigEndian.PutUint16(out[3:5], uint16(len(payload)))
	copy(out[5:], payload)
	return out
}

func makeFakeServerHello(serverRandom []byte) []byte {
	body := make([]byte, 40)
	body[0] = 0x02 // ServerHello
	body[4] = 0x03
	body[5] = 0x03
	copy(body[6:38], serverRandom)
	return makeFakeTLSRecord(0x16, body)
}

func TestExtractServerRandom(t *testing.T) {
	var rnd [32]byte
	_, _ = rand.Read(rnd[:])
	rec := makeFakeServerHello(rnd[:])
	got, ok := ExtractServerRandom(rec[0], rec[5:])
	if !ok || !bytes.Equal(got, rnd[:]) {
		t.Fatal("failed to extract ServerRandom")
	}

	hrrRec := makeFakeServerHello(hrrMagic)
	if _, ok := ExtractServerRandom(hrrRec[0], hrrRec[5:]); ok {
		t.Fatal("HelloRetryRequest magic must be ignored")
	}
}

func TestMESSHandshakeRoundTrip(t *testing.T) {
	const secret = "unit-test-secret-key"
	var wantRandom [32]byte
	_, _ = rand.Read(wantRandom[:])

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	decoyClient, decoyServer := net.Pipe()
	defer decoyServer.Close()

	go func() {
		_, _, _, _, _ = ReadTLSRecord(decoyServer)
		_, _ = decoyServer.Write(makeFakeServerHello(wantRandom[:]))
		buf := make([]byte, 256)
		for {
			if _, err := decoyServer.Read(buf); err != nil {
				return
			}
		}
	}()

	type srvRes struct {
		seed []byte
		ok   bool
	}
	resCh := make(chan srvRes, 1)
	go func() {
		seed, _, ok := MESSServerHandshake(serverConn, secret, "example.com:443", nil, func(string) (net.Conn, error) {
			return decoyClient, nil
		})
		resCh <- srvRes{seed: seed, ok: ok}
	}()

	clientHello := makeFakeTLSRecord(0x16, make([]byte, 48))
	if _, err := clientConn.Write(clientHello); err != nil {
		t.Fatalf("write client hello: %v", err)
	}

	recType, payload, _, isTLS, err := ReadTLSRecord(clientConn)
	if err != nil || !isTLS {
		t.Fatalf("read server hello: err=%v isTLS=%v", err, isTLS)
	}
	sr, ok := ExtractServerRandom(recType, payload)
	if !ok {
		t.Fatal("missing ServerRandom")
	}

	cliSeed, err := SendMESSAuthAndWaitACK(clientConn, secret, sr)
	if err != nil {
		t.Fatalf("client MESS auth failed: %v", err)
	}

	srv := <-resCh
	if !srv.ok {
		t.Fatal("server rejected valid MESS auth")
	}
	if !bytes.Equal(cliSeed, srv.seed) {
		t.Fatal("derived session seeds do not match")
	}
}
