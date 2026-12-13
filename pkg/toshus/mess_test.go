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

func TestMESSHandshakeRoundTripV1Compat(t *testing.T) {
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

	resCh := make(chan ServerHandshakeResult, 1)
	go func() {
		resCh <- MESSServerHandshakeV2(serverConn, secret, "example.com:443", nil, func(string) (net.Conn, error) {
			return decoyClient, nil
		}, true)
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
		t.Fatalf("client MESS v1 auth failed: %v", err)
	}

	srv := <-resCh
	if !srv.OK || srv.ProtoVer != ProtoV1 || srv.Cipher != CipherChaCha20Poly1305 {
		t.Fatalf("unexpected v1 server result: %+v", srv)
	}
	if !bytes.Equal(cliSeed, srv.SessionSeed) {
		t.Fatal("derived v1 session seeds do not match")
	}
}

func TestMESS2HandshakePFSAndCipherNegotiation(t *testing.T) {
	cases := []struct {
		name     string
		cliCaps  byte
		srvAES   bool
		wantCiph byte
	}{
		{"both-aes", CapAESGCM | CapDuplex, true, CipherAES128GCM},
		{"client-arm32-no-aes", CapDuplex, true, CipherChaCha20Poly1305},
		{"server-no-aes", CapAESGCM | CapDuplex, false, CipherChaCha20Poly1305},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const secret = "mass2-pfs-secret"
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

			resCh := make(chan ServerHandshakeResult, 1)
			go func() {
				resCh <- MESSServerHandshakeV2(serverConn, secret, "example.com:443", nil, func(string) (net.Conn, error) {
					return decoyClient, nil
				}, tc.srvAES)
			}()

			if _, err := clientConn.Write(makeFakeTLSRecord(0x16, make([]byte, 48))); err != nil {
				t.Fatalf("write client hello: %v", err)
			}
			recType, payload, _, isTLS, err := ReadTLSRecord(clientConn)
			if err != nil || !isTLS {
				t.Fatalf("read server hello: %v", err)
			}
			sr, ok := ExtractServerRandom(recType, payload)
			if !ok {
				t.Fatal("missing ServerRandom")
			}

			cliRes, err := SendMESS2AuthAndWaitACK(clientConn, secret, sr, tc.cliCaps)
			if err != nil {
				t.Fatalf("MESS2 client auth failed: %v", err)
			}
			srvRes := <-resCh
			if !srvRes.OK || srvRes.ProtoVer != ProtoV2 {
				t.Fatalf("server rejected valid MESS2 auth: %+v", srvRes)
			}
			if cliRes.Cipher != tc.wantCiph || srvRes.Cipher != tc.wantCiph {
				t.Fatalf("cipher mismatch: cli=%d srv=%d want=%d", cliRes.Cipher, srvRes.Cipher, tc.wantCiph)
			}
			if !bytes.Equal(cliRes.SessionSeed, srvRes.SessionSeed) {
				t.Fatal("X25519 PFS session seeds do not match")
			}
		})
	}
}
