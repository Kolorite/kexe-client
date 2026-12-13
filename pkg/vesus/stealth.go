package vesus

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	randv2 "math/rand/v2"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/sys/cpu"
	"kexe-client/pkg/toshus"
)

const (
	Version       = "2.0.0-AEAD"
	frameTypeData = byte(0x01)
	frameTypeJunk = byte(0x02)
)

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 20480)
		return &b
	},
}

// HasHardwareAES reports whether the CPU supports hardware-accelerated AES-GCM.
func HasHardwareAES() bool {
	return (cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ) ||
		(cpu.ARM64.HasAES && cpu.ARM64.HasPMULL)
}

func deriveKey(secret string, sessionSeed []byte, label string) [32]byte {
	h := sha256.New()
	h.Write([]byte(secret))
	h.Write([]byte("::"))
	h.Write(sessionSeed)
	h.Write([]byte("::"))
	h.Write([]byte(label))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func RandInt(max int) int {
	if max <= 1 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0
	}
	return int(n.Int64())
}

func fastRandInt(max int) int {
	if max <= 1 {
		return 0
	}
	return randv2.IntN(max)
}

func pickHelloID(fingerprint string) utls.ClientHelloID {
	switch strings.ToLower(strings.TrimSpace(fingerprint)) {
	case "chrome":
		return utls.HelloChrome_Auto
	case "random":
		return utls.HelloRandomized
	default:
		return utls.HelloFirefox_Auto
	}
}

// DialMESSTLS performs a legacy MASS 1.1 TLS mirror dial.
func DialMESSTLS(dialer *net.Dialer, addr, sni, fingerprint, secret string) (net.Conn, []byte, error) {
	rawConn, err := dialer.Dial("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(45 * time.Second)
	}
	_ = rawConn.SetDeadline(time.Now().Add(5500 * time.Millisecond))

	if sni == "" {
		if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
			sni = host
		}
	}

	tap := toshus.NewRecordTapConn(rawConn)
	uConn := utls.UClient(tap, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: net.ParseIP(sni) != nil,
	}, pickHelloID(fingerprint))

	if err := uConn.Handshake(); err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}

	sr := tap.ServerRandom()
	tap.EnablePassthrough()

	sessionSeed, err := toshus.SendMESSAuthAndWaitACK(tap, secret, sr)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}

	_ = rawConn.SetDeadline(time.Time{})
	return tap, sessionSeed, nil
}

// DialMESSTLSv2 performs a MASS 2.0 TLS mirror dial with X25519 PFS and cipher negotiation.
func DialMESSTLSv2(dialer *net.Dialer, addr, sni, fingerprint, secret string) (net.Conn, *toshus.ClientHandshakeResult, error) {
	rawConn, err := dialer.Dial("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(45 * time.Second)
	}
	_ = rawConn.SetDeadline(time.Now().Add(6000 * time.Millisecond))

	if sni == "" {
		if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
			sni = host
		}
	}

	tap := toshus.NewRecordTapConn(rawConn)
	uConn := utls.UClient(tap, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: net.ParseIP(sni) != nil,
	}, pickHelloID(fingerprint))

	if err := uConn.Handshake(); err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}

	sr := tap.ServerRandom()
	tap.EnablePassthrough()

	caps := toshus.CapDuplex
	if HasHardwareAES() {
		caps |= toshus.CapAESGCM
	}

	res, err := toshus.SendMESS2AuthAndWaitACK(tap, secret, sr, caps)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}

	_ = rawConn.SetDeadline(time.Time{})
	return tap, res, nil
}

type StealthConn struct {
	raw        net.Conn
	protoVer   byte
	cipherID   byte
	wAEAD      cipher.AEAD
	rAEAD      cipher.AEAD
	wIV        [12]byte
	rIV        [12]byte
	wMu        sync.Mutex
	rMu        sync.Mutex
	wSeq       uint64
	rSeq       uint64
	rbuf       []byte
	rOff       int
	stopCh     chan struct{}
	closeOnce  sync.Once
	txBytes    atomic.Uint64
	rxBytes    atomic.Uint64
	pacing     atomic.Bool
	frameCount atomic.Uint64
	lastActive atomic.Int64
}

func makeAEAD(cipherID byte, key [32]byte) (cipher.AEAD, error) {
	if cipherID == toshus.CipherAES128GCM {
		blk, err := aes.NewCipher(key[:16])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(blk)
	}
	return chacha20poly1305.New(key[:])
}

// NewStealthConn creates a legacy MASS 1.1 StealthConn (ChaCha20-Poly1305, explicit nonce).
func NewStealthConn(conn net.Conn, secret string, sessionSeed []byte, isServer bool) (*StealthConn, error) {
	return NewStealthConnV2(conn, secret, sessionSeed, toshus.ProtoV1, toshus.CipherChaCha20Poly1305, isServer)
}

// NewStealthConnV2 creates a MASS 2.0 (or legacy v1.1) encrypted stream wrapper.
func NewStealthConnV2(conn net.Conn, secret string, sessionSeed []byte, protoVer, cipherID byte, isServer bool) (*StealthConn, error) {
	var c2sKey, s2cKey [32]byte
	var c2sIV, s2cIV [12]byte

	if protoVer == toshus.ProtoV2 {
		c2sKey = deriveKey(secret, sessionSeed, "VESUS-C2S-KEY-v2.0")
		s2cKey = deriveKey(secret, sessionSeed, "VESUS-S2C-KEY-v2.0")
		iv1 := deriveKey(secret, sessionSeed, "VESUS-C2S-IV-v2.0")
		iv2 := deriveKey(secret, sessionSeed, "VESUS-S2C-IV-v2.0")
		copy(c2sIV[:], iv1[:12])
		copy(s2cIV[:], iv2[:12])
	} else {
		protoVer = toshus.ProtoV1
		cipherID = toshus.CipherChaCha20Poly1305
		c2sKey = deriveKey(secret, sessionSeed, "VESUS-C2S-AEAD-v1.0.3")
		s2cKey = deriveKey(secret, sessionSeed, "VESUS-S2C-AEAD-v1.0.3")
	}

	c2sAEAD, err := makeAEAD(cipherID, c2sKey)
	if err != nil {
		return nil, err
	}
	s2cAEAD, err := makeAEAD(cipherID, s2cKey)
	if err != nil {
		return nil, err
	}

	sc := &StealthConn{
		raw:      conn,
		protoVer: protoVer,
		cipherID: cipherID,
		stopCh:   make(chan struct{}),
	}
	sc.lastActive.Store(time.Now().Unix())
	if isServer {
		sc.rAEAD = c2sAEAD
		sc.wAEAD = s2cAEAD
		sc.rIV = c2sIV
		sc.wIV = s2cIV
	} else {
		sc.wAEAD = c2sAEAD
		sc.rAEAD = s2cAEAD
		sc.wIV = c2sIV
		sc.rIV = s2cIV
	}
	return sc, nil
}

func (s *StealthConn) CipherName() string {
	return toshus.CipherName(s.cipherID)
}

func (s *StealthConn) ProtoVersion() byte {
	return s.protoVer
}

func (s *StealthConn) SetPacing(enabled bool) {
	s.pacing.Store(enabled)
}

func (s *StealthConn) BytesTransferred() uint64 {
	return s.txBytes.Load() + s.rxBytes.Load()
}

func makeCounterNonce(base [12]byte, seq uint64) [12]byte {
	n := base
	v := binary.BigEndian.Uint64(n[4:12]) ^ seq
	binary.BigEndian.PutUint64(n[4:12], v)
	return n
}

func (s *StealthConn) writeTLSRecordLocked(fType byte, chunk []byte, padLen int) error {
	if s.wSeq == ^uint64(0) {
		return errors.New("vesus: sequence counter exhausted")
	}

	plainLen := 3 + len(chunk) + padLen
	plainPtr := bufPool.Get().(*[]byte)
	defer bufPool.Put(plainPtr)
	plain := (*plainPtr)[:plainLen]
	plain[0] = fType
	binary.BigEndian.PutUint16(plain[1:3], uint16(len(chunk)))
	copy(plain[3:], chunk)
	if padLen > 0 {
		clear(plain[3+len(chunk):])
	}

	framePtr := bufPool.Get().(*[]byte)
	defer bufPool.Put(framePtr)

	var hdr [5]byte
	hdr[0] = 0x17
	hdr[1] = 0x03
	hdr[2] = 0x03

	var aad [13]byte
	var frame []byte

	if s.protoVer == toshus.ProtoV2 {
		// Implicit TLS 1.3-style counter nonce: 0 crypto/rand calls, -12B overhead per record.
		nonce := makeCounterNonce(s.wIV, s.wSeq)
		recLen := plainLen + s.wAEAD.Overhead()
		binary.BigEndian.PutUint16(hdr[3:5], uint16(recLen))
		copy(aad[0:5], hdr[:])
		binary.BigEndian.PutUint64(aad[5:13], s.wSeq)

		frame = (*framePtr)[:5]
		copy(frame, hdr[:])
		frame = s.wAEAD.Seal(frame, nonce[:], plain, aad[:])
	} else {
		var nonce [12]byte
		_, _ = rand.Read(nonce[:])
		recLen := len(nonce) + plainLen + s.wAEAD.Overhead()
		binary.BigEndian.PutUint16(hdr[3:5], uint16(recLen))
		copy(aad[0:5], hdr[:])
		binary.BigEndian.PutUint64(aad[5:13], s.wSeq)

		frame = (*framePtr)[:5+len(nonce)]
		copy(frame[0:5], hdr[:])
		copy(frame[5:5+len(nonce)], nonce[:])
		frame = s.wAEAD.Seal(frame, nonce[:], plain, aad[:])
	}
	s.wSeq++

	n, err := s.raw.Write(frame)
	if n > 0 {
		s.txBytes.Add(uint64(n))
	}
	return err
}

func (s *StealthConn) StartMutualCover() {
	go func() {
		for {
			idleSec := time.Now().Unix() - s.lastActive.Load()
			if idleSec > 50 {
				select {
				case <-s.stopCh:
					return
				case <-time.After(30 * time.Second):
					continue
				}
			}

			var wait time.Duration
			if s.protoVer == toshus.ProtoV2 {
				// Sparse, high-jitter keepalive cover in duplex mode (no 2-6s metronome signature).
				wait = time.Duration(18000+fastRandInt(28000)) * time.Millisecond
			} else if idleSec <= 15 {
				wait = time.Duration(3000+fastRandInt(5000)) * time.Millisecond
			} else {
				wait = time.Duration(18+fastRandInt(22)) * time.Second
			}

			select {
			case <-s.stopCh:
				return
			case <-time.After(wait):
				if time.Now().Unix()-s.lastActive.Load() > 50 {
					continue
				}
				sz := 48 + fastRandInt(180)
				var junkBuf [256]byte
				s.wMu.Lock()
				err := s.writeTLSRecordLocked(frameTypeJunk, junkBuf[:sz], 16+fastRandInt(64))
				s.wMu.Unlock()
				if err != nil {
					_ = s.Close()
					return
				}
			}
		}
	}()
}

func looksLikeInnerTLSHandshake(b []byte) bool {
	// Checks raw TLS handshake or massproto cmdData(9B header) + TLS handshake.
	if len(b) >= 5 && b[0] == 0x16 && b[1] == 0x03 {
		return true
	}
	if len(b) >= 14 && b[0] == 0x02 && b[9] == 0x16 && b[10] == 0x03 {
		return true
	}
	return false
}

func (s *StealthConn) Write(p []byte) (int, error) {
	total := 0
	doPace := s.pacing.Load()

	for len(p) > 0 {
		var maxChunk int
		if s.txBytes.Load() < 24576 {
			maxChunk = 1200 + fastRandInt(3200)
		} else {
			// Strictly keep TLS record ciphertext <= 16401B (RFC 8446 compliant).
			maxChunk = 14336 + fastRandInt(1660)
		}

		chunk := p
		if len(chunk) > maxChunk {
			chunk = p[:maxChunk]
		}
		p = p[len(chunk):]

		fc := s.frameCount.Add(1)

		var padLen int
		switch {
		case fc <= 8 || looksLikeInnerTLSHandshake(chunk):
			// Vision-like anti-TLS-in-TLS record size masking.
			padLen = 64 + fastRandInt(256)
		case len(chunk) < 256:
			padLen = 16 + fastRandInt(96)
		case len(chunk) < 4096:
			padLen = fastRandInt(64)
		default:
			padLen = fastRandInt(24)
		}

		// Gentle pacing only on the very first 4 frames, never stalling bulk traffic.
		if doPace && fc <= 4 {
			time.Sleep(time.Duration(1+fastRandInt(4)) * time.Millisecond)
		}

		s.wMu.Lock()
		s.lastActive.Store(time.Now().Unix())
		err := s.writeTLSRecordLocked(frameTypeData, chunk, padLen)
		s.wMu.Unlock()
		if err != nil {
			return total, err
		}
		total += len(chunk)
	}
	return total, nil
}

func (s *StealthConn) Read(p []byte) (int, error) {
	s.rMu.Lock()
	defer s.rMu.Unlock()

	if s.rOff < len(s.rbuf) {
		n := copy(p, s.rbuf[s.rOff:])
		s.rOff += n
		if s.rOff == len(s.rbuf) {
			s.rOff = 0
			if cap(s.rbuf) > 24576 {
				s.rbuf = nil
			} else {
				s.rbuf = s.rbuf[:0]
			}
		}
		return n, nil
	}

	bodyPtr := bufPool.Get().(*[]byte)
	defer bufPool.Put(bodyPtr)

	minRecLen := s.rAEAD.Overhead()
	if s.protoVer != toshus.ProtoV2 {
		minRecLen += s.rAEAD.NonceSize()
	}

	for {
		var hdr [5]byte
		if _, err := io.ReadFull(s.raw, hdr[:]); err != nil {
			return 0, err
		}
		if hdr[0] != 0x17 {
			return 0, errors.New("vesus: unexpected tls record type")
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen < minRecLen || recLen > 18432 {
			return 0, errors.New("vesus: invalid tls record length")
		}

		body := (*bodyPtr)[:recLen]
		if _, err := io.ReadFull(s.raw, body); err != nil {
			return 0, err
		}
		s.rxBytes.Add(uint64(5 + recLen))

		var aad [13]byte
		copy(aad[0:5], hdr[:])
		binary.BigEndian.PutUint64(aad[5:13], s.rSeq)

		var plain []byte
		var err error
		if s.protoVer == toshus.ProtoV2 {
			nonce := makeCounterNonce(s.rIV, s.rSeq)
			plain, err = s.rAEAD.Open(body[:0], nonce[:], body, aad[:])
		} else {
			ns := s.rAEAD.NonceSize()
			nonce := body[:ns]
			ciphertext := body[ns:]
			plain, err = s.rAEAD.Open(ciphertext[:0], nonce, ciphertext, aad[:])
		}
		if err != nil {
			return 0, err
		}
		s.rSeq++

		if len(plain) < 3 {
			return 0, errors.New("vesus: corrupted payload")
		}

		fType := plain[0]
		dataLen := int(binary.BigEndian.Uint16(plain[1:3]))
		if 3+dataLen > len(plain) {
			return 0, errors.New("vesus: length mismatch")
		}

		if fType == frameTypeJunk {
			continue
		}

		s.lastActive.Store(time.Now().Unix())
		data := plain[3 : 3+dataLen]
		n := copy(p, data)
		if n < len(data) {
			rem := data[n:]
			if cap(s.rbuf) < len(rem) {
				s.rbuf = make([]byte, len(rem))
			} else {
				s.rbuf = s.rbuf[:len(rem)]
			}
			copy(s.rbuf, rem)
			s.rOff = 0
		}
		return n, nil
	}
}

func (s *StealthConn) Close() error {
	s.closeOnce.Do(func() {
		close(s.stopCh)
	})
	return s.raw.Close()
}
