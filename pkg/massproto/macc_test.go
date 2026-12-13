package massproto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	randv2 "math/rand/v2"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"kexe-client/pkg/toshus"
	"kexe-client/pkg/vesus"
)

// lossyUDPProxy forwards C2S beacons intact and randomly drops S2C packets at dropRate.
func startLossyUDPProxy(t *testing.T, serverAddr *net.UDPAddr, dropRate float64) (*net.UDPAddr, *atomic.Int64, func()) {
	t.Helper()
	cliSide, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	srvSide, err := net.DialUDP("udp4", nil, serverAddr)
	if err != nil {
		_ = cliSide.Close()
		t.Fatal(err)
	}
	var clientAddr atomic.Pointer[net.UDPAddr]
	var dropped atomic.Int64
	stop := make(chan struct{})

	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, err := cliSide.ReadFromUDP(buf)
			if err != nil {
				return
			}
			clientAddr.Store(raddr)
			_, _ = srvSide.Write(buf[:n])
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, err := srvSide.Read(buf)
			if err != nil {
				return
			}
			ca := clientAddr.Load()
			if ca == nil {
				continue
			}
			if randv2.Float64() < dropRate {
				dropped.Add(1)
				continue
			}
			_, _ = cliSide.WriteToUDP(buf[:n], ca)
		}
	}()

	return cliSide.LocalAddr().(*net.UDPAddr), &dropped, func() {
		close(stop)
		_ = cliSide.Close()
		_ = srvSide.Close()
	}
}

func TestMACCAsymmetricWithPacketLoss(t *testing.T) {
	hub := NewMACCHub()
	defer hub.Close()
	if err := hub.ListenUDP("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	srvUDPAddr := hub.conns[0].LocalAddr().(*net.UDPAddr)

	proxyAddr, dropped, stopProxy := startLossyUDPProxy(t, srvUDPAddr, 0.015) // 1.5% random S2C loss
	defer stopProxy()

	cliTCP, srvTCP := net.Pipe()
	defer cliTCP.Close()
	defer srvTCP.Close()

	var connID [8]byte
	_, _ = rand.Read(connID[:])
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	keys, err := vesus.DeriveMACCKeys("test-secret-macc", seed, toshus.CipherAES128GCM)
	if err != nil {
		t.Fatal(err)
	}

	payload := make([]byte, 2*1024*1024) // 2 MB download test
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	srvSess := NewAsymmetricServerSession(srvTCP, hub, connID, keys, func(target string, st net.Conn) {
		defer st.Close()
		if target == "udp://echo" {
			var hdr [2]byte
			buf := make([]byte, 256)
			for {
				if _, err := io.ReadFull(st, hdr[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(hdr[:]))
				if _, err := io.ReadFull(st, buf[:n]); err != nil {
					return
				}
				out := make([]byte, 2+n)
				binary.BigEndian.PutUint16(out[:2], uint16(n))
				copy(out[2:], buf[:n])
				if _, err := st.Write(out); err != nil {
					return
				}
			}
		}
		_, _ = st.Write(payload)
	})
	defer srvSess.Close()

	cliUDP, err := net.DialUDP("udp4", nil, proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	cliSess := NewAsymmetricClientSession(cliTCP, cliUDP, connID, keys, nil)
	defer cliSess.Close()

	// Wait for NAT beacon handshake (up to 1s).
	deadline := time.Now().Add(time.Second)
	for !cliSess.IsMACCActive() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !cliSess.IsMACCActive() {
		t.Fatal("MACC UDP failed to activate")
	}

	// 1. Bulk 2 MB TCP download under 1.5% UDP loss.
	st, err := cliSess.Open("download.test:443")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(st)
	_ = st.Close()
	if err != nil {
		t.Fatalf("download failed: %v", err)
	}
	if len(got) != len(payload) {
		t.Fatalf("length mismatch: got %d want %d", len(got), len(payload))
	}
	gotHash := sha256.Sum256(got)
	if gotHash != wantHash {
		t.Fatal("SHA-256 mismatch on 2MB MACC download under 1.5% loss!")
	}

	// 2. Datagram stream check.
	ust, err := cliSess.Open("udp://echo")
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("macc-datagram-ping")
	frame := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(msg)))
	copy(frame[2:], msg)
	if _, err := ust.Write(frame); err != nil {
		t.Fatal(err)
	}
	_ = ust.SetReadDeadline(time.Now().Add(2 * time.Second))
	var rh [2]byte
	if _, err := io.ReadFull(ust, rh[:]); err != nil {
		t.Fatalf("datagram echo hdr failed: %v", err)
	}
	rb := make([]byte, binary.BigEndian.Uint16(rh[:]))
	if _, err := io.ReadFull(ust, rb); err != nil || !bytes.Equal(rb, msg) {
		t.Fatalf("datagram echo mismatch: got %q err %v", rb, err)
	}
	_ = ust.Close()

	udpRx, fecRec, nacks := cliSess.MACCStats()
	t.Logf("MACC 2MB under 1.5%% loss PASSED | udpRx=%d B | dropped=%d | fecRecovered=%d | nacks=%d",
		udpRx, dropped.Load(), fecRec, nacks)
	if udpRx < 1500000 {
		t.Fatalf("expected bulk traffic over UDP, got udpRx=%d", udpRx)
	}
	if dropped.Load() > 5 && fecRec == 0 && nacks == 0 {
		t.Fatal("packets were dropped but neither FEC nor NACK triggered")
	}
}

func TestMACCAsymmetricUDPBlackholeFallback(t *testing.T) {
	cliTCP, srvTCP := net.Pipe()
	defer cliTCP.Close()
	defer srvTCP.Close()

	var connID [8]byte
	_, _ = rand.Read(connID[:])
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	keys, err := vesus.DeriveMACCKeys("test-secret-fb", seed, toshus.CipherChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}

	payload := make([]byte, 256*1024)
	_, _ = rand.Read(payload)

	srvSess := NewAsymmetricServerSession(srvTCP, nil, connID, keys, func(target string, st net.Conn) {
		defer st.Close()
		_, _ = st.Write(payload)
	})
	defer srvSess.Close()

	cliSess := NewAsymmetricClientSession(cliTCP, nil, connID, keys, nil)
	defer cliSess.Close()

	st, err := cliSess.Open("fallback.test:443")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(st)
	_ = st.Close()
	if err != nil {
		t.Fatalf("TCP fallback failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("TCP fallback data mismatch: got %d want %d", len(got), len(payload))
	}
}

func TestMACCBeaconReplayProtection(t *testing.T) {
	cliTCP, srvTCP := net.Pipe()
	defer cliTCP.Close()
	defer srvTCP.Close()

	var connID [8]byte
	_, _ = rand.Read(connID[:])
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	keys, err := vesus.DeriveMACCKeys("test-secret-replay", seed, toshus.CipherAES128GCM)
	if err != nil {
		t.Fatal(err)
	}

	hub := NewMACCHub()
	defer hub.Close()
	srvSess := NewAsymmetricServerSession(srvTCP, hub, connID, keys, nil)
	defer srvSess.Close()

	addr1 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 40001}
	addr2 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 2), Port: 40002}

	var buf [128]byte
	b5 := append([]byte(nil), cmSealBeacon(buf[:0], keys, connID, 5, time.Now().UnixNano())...)
	b4 := append([]byte(nil), cmSealBeacon(buf[:0], keys, connID, 4, time.Now().UnixNano())...)
	b6 := append([]byte(nil), cmSealBeacon(buf[:0], keys, connID, 6, time.Now().UnixNano())...)

	srvSess.maccSrv.onClientBeacon(nil, addr1, b5)
	srvSess.maccSrv.onClientBeacon(nil, addr2, b5) // exact replay
	srvSess.maccSrv.onClientBeacon(nil, addr2, b4) // older seq

	srvSess.maccSrv.peerMu.RLock()
	got := srvSess.maccSrv.peerAddr
	srvSess.maccSrv.peerMu.RUnlock()
	if got != addr1 {
		t.Fatalf("replay/stale beacon hijacked peerAddr: got %v, want %v", got, addr1)
	}

	srvSess.maccSrv.onClientBeacon(nil, addr2, b6) // newer seq must migrate NAT
	srvSess.maccSrv.peerMu.RLock()
	got = srvSess.maccSrv.peerAddr
	srvSess.maccSrv.peerMu.RUnlock()
	if got != addr2 {
		t.Fatalf("newer beacon failed to update peerAddr: got %v, want %v", got, addr2)
	}
}
