package toshus

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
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
	body[0] = 0x02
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

func TestMESSRawProxiesUnauthenticatedClientHello(t *testing.T) {
	const secret = "unit-test-secret-key"
	var wantRandom [32]byte
	_, _ = rand.Read(wantRandom[:])

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	decoyClient, decoyServer := net.Pipe()
	defer decoyServer.Close()

	gotTail := make(chan []byte, 1)
	go func() {
		_, _, _, _, _ = ReadTLSRecord(decoyServer)
		_, _ = decoyServer.Write(makeFakeServerHello(wantRandom[:]))
		buf := make([]byte, 64)
		n, _ := decoyServer.Read(buf)
		gotTail <- append([]byte(nil), buf[:n]...)
		_ = decoyServer.Close()
	}()

	resCh := make(chan ServerHandshakeResult, 1)
	go func() {
		resCh <- MESSServerHandshakeV2(serverConn, secret, "example.com:443", nil, func(string) (net.Conn, error) {
			return decoyClient, nil
		}, true)
	}()

	body := make([]byte, 96)
	body[0] = 0x01
	body[4] = 0x03
	body[5] = 0x03
	body[38] = 32
	_, _ = rand.Read(body[39:71])
	if _, err := clientConn.Write(makeFakeTLSRecord(0x16, body)); err != nil {
		t.Fatalf("write client hello: %v", err)
	}
	if _, _, _, isTLS, err := ReadTLSRecord(clientConn); err != nil || !isTLS {
		t.Fatalf("read server hello: err=%v isTLS=%v", err, isTLS)
	}
	probePayload := []byte("scanner-followup-bytes")
	_, _ = clientConn.Write(probePayload)
	_ = clientConn.Close()

	if got := <-gotTail; !bytes.Equal(got, probePayload) {
		t.Fatalf("raw proxy did not forward probe bytes intact: got %q", got)
	}
	if srv := <-resCh; srv.OK {
		t.Fatalf("unauthenticated probe must never authenticate: %+v", srv)
	}
}

func TestMESSServerHalfClosePreservesDecoyResponse(t *testing.T) {
	decoyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer decoyLn.Close()

	wantResp := "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello-decoy"
	go func() {
		dc, err := decoyLn.Accept()
		if err != nil {
			return
		}
		defer dc.Close()
		_, _ = io.ReadAll(dc)
		time.Sleep(25 * time.Millisecond)
		_, _ = dc.Write([]byte(wantResp))
	}()

	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()

	go func() {
		sc, err := srvLn.Accept()
		if err != nil {
			return
		}
		defer sc.Close()
		_ = MESSServerHandshakeV2(sc, "secret", decoyLn.Addr().String(), nil, func(addr string) (net.Conn, error) {
			return net.Dial("tcp", addr)
		}, true)
	}()

	cc, err := net.Dial("tcp", srvLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	_ = cc.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := cc.Write([]byte("GET / HTTP/1.0\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	if tc, ok := cc.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	got, err := io.ReadAll(cc)
	if err != nil {
		t.Fatalf("read decoy response after half-close failed: %v", err)
	}
	if string(got) != wantResp {
		t.Fatalf("truncated decoy response on half-close: got %q, want %q", string(got), wantResp)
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

func TestMESS26HandshakeZeroChoreography(t *testing.T) {
	const secret = "mass26-stealth-secret"
	var wantRandom [32]byte
	var pairID [16]byte
	_, _ = rand.Read(wantRandom[:])
	_, _ = rand.Read(pairID[:])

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

	if _, err := clientConn.Write(makeFakeTLSRecord(0x16, make([]byte, 48))); err != nil {
		t.Fatal(err)
	}
	recType, payload, _, isTLS, err := ReadTLSRecord(clientConn)
	if err != nil || !isTLS {
		t.Fatalf("read server hello: err=%v isTLS=%v", err, isTLS)
	}
	sr, ok := ExtractServerRandom(recType, payload)
	if !ok {
		t.Fatal("missing ServerRandom")
	}

	const wantRole = byte(0x03)
	cliRes, err := SendMESS26AuthAndWaitACK(clientConn, secret, sr, CapAESGCM|CapDuplex, wantRole, pairID)
	if err != nil {
		t.Fatalf("MESS26 client auth failed: %v", err)
	}
	srvRes := <-resCh
	if !srvRes.OK || srvRes.ProtoVer != ProtoV26 || !srvRes.HasMeta {
		t.Fatalf("unexpected MESS26 server result: %+v", srvRes)
	}
	if srvRes.Role != wantRole || srvRes.PairID != pairID {
		t.Fatalf("metadata mismatch: role=%d id=%x", srvRes.Role, srvRes.PairID)
	}
	if cliRes.Cipher != CipherAES128GCM || srvRes.Cipher != CipherAES128GCM {
		t.Fatalf("cipher mismatch: cli=%d srv=%d", cliRes.Cipher, srvRes.Cipher)
	}
	if !bytes.Equal(cliRes.SessionSeed, srvRes.SessionSeed) {
		t.Fatal("MESS26 session seeds do not match")
	}
}

func buildMinimalClientHelloWithSNI(sni string) []byte {
	name := []byte(sni)
	sniExt := make([]byte, 4+2+1+2+len(name))
	binary.BigEndian.PutUint16(sniExt[0:2], 0x0000)
	binary.BigEndian.PutUint16(sniExt[2:4], uint16(len(sniExt)-4))
	binary.BigEndian.PutUint16(sniExt[4:6], uint16(3+len(name)))
	sniExt[6] = 0x00
	binary.BigEndian.PutUint16(sniExt[7:9], uint16(len(name)))
	copy(sniExt[9:], name)

	body := make([]byte, 0, 64+len(sniExt))
	body = append(body, 0x01, 0, 0, 0)
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	extLen := make([]byte, 2)
	binary.BigEndian.PutUint16(extLen, uint16(len(sniExt)))
	body = append(body, extLen...)
	body = append(body, sniExt...)
	return makeFakeTLSRecord(0x16, body)
}

func TestMESSRejectsUnknownSNIWithAlert(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	dialed := false
	mirrors := BuildMirrorMap("www.asus.com:443", nil)
	resCh := make(chan ServerHandshakeResult, 1)
	go func() {
		resCh <- MESSServerHandshakeV2(s, "sec", "www.asus.com:443", mirrors, func(string) (net.Conn, error) {
			dialed = true
			return nil, io.EOF
		}, true)
	}()

	ch := buildMinimalClientHelloWithSNI("foreign-probe.example")
	if _, err := c.Write(ch); err != nil {
		t.Fatal(err)
	}
	var alert [7]byte
	if _, err := io.ReadFull(c, alert[:]); err != nil {
		t.Fatalf("expected TLS alert, got err=%v", err)
	}
	wantAlert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70}
	if !bytes.Equal(alert[:], wantAlert) {
		t.Fatalf("unexpected alert bytes: %x, want %x", alert[:], wantAlert)
	}
	srv := <-resCh
	if srv.OK || dialed {
		t.Fatalf("unknown SNI must be rejected without dialing decoy (ok=%v dialed=%v)", srv.OK, dialed)
	}
}

func TestBuildAndVerifyAuthSessionID(t *testing.T) {
	const secret = "sid-secret-v27"
	sid := BuildAuthSessionID(secret)
	if len(sid) != 32 {
		t.Fatalf("expected 32B SessionID, got %d", len(sid))
	}
	body := make([]byte, 96)
	body[0] = 0x01
	body[4] = 0x03
	body[5] = 0x03
	body[38] = 32
	copy(body[39:71], sid)
	rec := makeFakeTLSRecord(0x16, body)

	if !VerifyClientHelloSessionID(rec, secret) {
		t.Fatal("expected valid SessionID to verify")
	}
	if VerifyClientHelloSessionID(rec, "wrong") {
		t.Fatal("expected wrong secret to fail SessionID verification")
	}
}
