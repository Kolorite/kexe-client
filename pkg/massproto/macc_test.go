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

func startLossyUDPProxy(t *testing.T, serverAddr *net.UDPAddr, dropRate float64) (*net.UDPAddr, *atomic.Int64, *atomic.Int64, func()) {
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
	var nonQuicFirstBytes atomic.Int64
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
			if n > 0 && (buf[0]&0xC0) != 0x40 {
				nonQuicFirstBytes.Add(1)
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

	return cliSide.LocalAddr().(*net.UDPAddr), &dropped, &nonQuicFirstBytes, func() {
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

	proxyAddr, dropped, nonQuic, stopProxy := startLossyUDPProxy(t, srvUDPAddr, 0.015)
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

	payload := make([]byte, 2*1024*1024)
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

	deadline := time.Now().Add(time.Second)
	for !cliSess.IsMACCActive() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !cliSess.IsMACCActive() {
		t.Fatal("MACC UDP failed to activate")
	}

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
	udpFb := srvSess.maccSrv.udpFbRx.Load()
	t.Logf("MACC 2MB under 1.5%% loss PASSED | udpRx=%d B | udpFbRx=%d | nonQuic=%d | dropped=%d | fecRec=%d | nacks=%d",
		udpRx, udpFb, nonQuic.Load(), dropped.Load(), fecRec, nacks)
	if udpRx < 1500000 {
		t.Fatalf("expected bulk traffic over UDP, got udpRx=%d", udpRx)
	}
	if udpFb == 0 {
		t.Fatal("expected bidirectional UDP ACK/feedback packets on server, got 0")
	}
	if nonQuic.Load() == 0 {
		t.Fatal("S2C packets still look like fixed QUIC Short Header (0x40)")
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

	var buf [600]byte
	b5 := append([]byte(nil), cmSealBeaconRange(buf[:0], keys, 5, time.Now().UnixNano(), 24, 64)...)
	b4 := append([]byte(nil), cmSealBeaconRange(buf[:0], keys, 4, time.Now().UnixNano(), 24, 64)...)
	b6 := append([]byte(nil), cmSealBeaconRange(buf[:0], keys, 6, time.Now().UnixNano(), 24, 64)...)

	srvSess.maccSrv.onClientPacket(nil, addr1, b5)
	srvSess.maccSrv.onClientPacket(nil, addr2, b5)
	srvSess.maccSrv.onClientPacket(nil, addr2, b4)

	srvSess.maccSrv.peerMu.RLock()
	got := srvSess.maccSrv.peerAddr
	srvSess.maccSrv.peerMu.RUnlock()
	if got != addr1 {
		t.Fatalf("replay/stale beacon hijacked peerAddr: got %v, want %v", got, addr1)
	}

	srvSess.maccSrv.onClientPacket(nil, addr2, b6)
	srvSess.maccSrv.peerMu.RLock()
	got = srvSess.maccSrv.peerAddr
	srvSess.maccSrv.peerMu.RUnlock()
	if got != addr2 {
		t.Fatalf("newer beacon failed to update peerAddr: got %v, want %v", got, addr2)
	}
}

func TestMACCTokenRotationAcrossEpochs(t *testing.T) {
	cliTCP, srvTCP := net.Pipe()
	defer cliTCP.Close()
	defer srvTCP.Close()

	var connID [8]byte
	_, _ = rand.Read(connID[:])
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	keys, err := vesus.DeriveMACCKeys("test-secret-rot", seed, toshus.CipherAES128GCM)
	if err != nil {
		t.Fatal(err)
	}

	hub := NewMACCHub()
	defer hub.Close()
	if err := hub.ListenUDP("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	srvAddr := hub.conns[0].LocalAddr().(*net.UDPAddr)

	srvSess := NewAsymmetricServerSession(srvTCP, hub, connID, keys, nil)
	defer srvSess.Close()

	cliUDP, err := net.DialUDP("udp4", nil, srvAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer cliUDP.Close()

	var buf [600]byte
	seenTokens := make(map[[8]byte]bool)
	for seq := uint32(1); seq <= 150; seq++ {
		pkt := cmSealBeaconRange(buf[:0], keys, seq, time.Now().UnixNano(), 16, 48)
		var tok [8]byte
		copy(tok[:], pkt[0:8])
		seenTokens[tok] = true
		if _, err := cliUDP.Write(pkt); err != nil {
			t.Fatal(err)
		}
		if seq%32 == 0 {
			time.Sleep(15 * time.Millisecond)
		}
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		srvSess.maccSrv.peerMu.RLock()
		last := srvSess.maccSrv.lastPeerSeq
		srvSess.maccSrv.peerMu.RUnlock()
		if last >= 150 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if len(seenTokens) < 3 {
		t.Fatalf("expected >=3 rotated C2S tokens across 150 packets, got %d", len(seenTokens))
	}
	srvSess.maccSrv.peerMu.RLock()
	last := srvSess.maccSrv.lastPeerSeq
	srvSess.maccSrv.peerMu.RUnlock()
	if last < 150 {
		t.Fatalf("token rotation dropped packets: lastPeerSeq=%d, want 150", last)
	}
	tok0 := vesus.DeriveMACCToken(keys.TokenKey, 0)
	hub.mu.RLock()
	_, stillReg := hub.sessions[tok0]
	hub.mu.RUnlock()
	if stillReg {
		t.Fatal("stale epoch-0 routing token was not evicted from MACCHub")
	}
}

func TestMACCS2CReplayWindowBlocksPoisoning(t *testing.T) {
	var w ckReplayWindow
	if !w.CheckAndMark(10) {
		t.Fatal("first seq 10 must pass")
	}
	if w.CheckAndMark(10) {
		t.Fatal("duplicate seq 10 must be rejected")
	}
	if !w.CheckAndMark(5) {
		t.Fatal("in-window out-of-order seq 5 must pass")
	}
	if w.CheckAndMark(5) {
		t.Fatal("duplicate seq 5 must be rejected")
	}
	if !w.CheckAndMark(300) {
		t.Fatal("seq 300 must advance window")
	}
	if w.CheckAndMark(10) {
		t.Fatal("expired seq 10 (>256 behind) must be rejected")
	}
	if !w.CheckAndMark(100) {
		t.Fatal("in-window seq 100 must pass")
	}
	if w.CheckAndMark(100) {
		t.Fatal("duplicate seq 100 must be rejected")
	}
}

func TestCKRxTrackerIgnoresIdleGapBeforeBurst(t *testing.T) {
	tr := newCKRxTracker()
	t0 := time.Now()
	tr.OnWireSeq(1, 1200, t0)
	if _, ok := tr.BuildFeedback(t0.Add(10 * time.Millisecond)); !ok {
		t.Fatal("expected initial feedback")
	}
	t1 := t0.Add(2 * time.Second)
	for seq := uint32(2); seq <= 31; seq++ {
		tr.OnWireSeq(seq, 1200, t1.Add(time.Duration(seq-2)*500*time.Microsecond))
	}
	fb, ok := tr.BuildFeedback(t1.Add(20 * time.Millisecond))
	if !ok {
		t.Fatal("expected burst feedback")
	}
	if fb.IntervalUs > 100_000 {
		t.Fatalf("idle silence poisoned delivery interval: got %d us (want <= 100000 us)", fb.IntervalUs)
	}
}
