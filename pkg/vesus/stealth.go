package vesus

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/chacha20poly1305"
	"kexe-client/pkg/toshus"
)

const (
	Version       = "1.1.1-MC"
	frameTypeData = byte(0x01)
	frameTypeJunk = byte(0x02)
)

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

func DialMESSTLS(dialer *net.Dialer, addr, sni, fingerprint, secret string) (net.Conn, []byte, error) {
	rawConn, err := dialer.Dial("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}
	_ = rawConn.SetDeadline(time.Now().Add(3000 * time.Millisecond))

	if sni == "" {
		if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
			sni = host
		}
	}

	var helloID utls.ClientHelloID
	switch strings.ToLower(strings.TrimSpace(fingerprint)) {
	case "chrome":
		helloID = utls.HelloChrome_Auto
	case "random":
		helloID = utls.HelloRandomized
	default:
		helloID = utls.HelloFirefox_Auto
	}

	tap := toshus.NewRecordTapConn(rawConn)
	tap.EnableHelloSplit()

	uConn := utls.UClient(tap, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
	}, helloID)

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

type StealthConn struct {
	raw        net.Conn
	wAEAD      cipher.AEAD
	rAEAD      cipher.AEAD
	wMu        sync.Mutex
	rMu        sync.Mutex
	wSeq       uint64
	rSeq       uint64
	rbuf       []byte
	stopCh     chan struct{}
	closeOnce  sync.Once
	txBytes    atomic.Uint64
	rxBytes    atomic.Uint64
	pacing     atomic.Bool
	frameCount atomic.Uint64
	lastActive atomic.Int64
}

func NewStealthConn(conn net.Conn, secret string, sessionSeed []byte, isServer bool) (*StealthConn, error) {
	c2sKey := deriveKey(secret, sessionSeed, "VESUS-C2S-AEAD-v1.0.3")
	s2cKey := deriveKey(secret, sessionSeed, "VESUS-S2C-AEAD-v1.0.3")

	c2sAEAD, err := chacha20poly1305.New(c2sKey[:])
	if err != nil {
		return nil, err
	}
	s2cAEAD, err := chacha20poly1305.New(s2cKey[:])
	if err != nil {
		return nil, err
	}

	sc := &StealthConn{
		raw:    conn,
		stopCh: make(chan struct{}),
	}
	sc.lastActive.Store(time.Now().Unix())
	if isServer {
		sc.rAEAD = c2sAEAD
		sc.wAEAD = s2cAEAD
	} else {
		sc.wAEAD = c2sAEAD
		sc.rAEAD = s2cAEAD
	}
	return sc, nil
}

func (s *StealthConn) SetPacing(enabled bool) {
	s.pacing.Store(enabled)
}

func (s *StealthConn) BytesTransferred() uint64 {
	return s.txBytes.Load() + s.rxBytes.Load()
}

func (s *StealthConn) writeTLSRecordLocked(fType byte, chunk []byte, padLen int) error {
	plain := make([]byte, 3+len(chunk)+padLen)
	plain[0] = fType
	binary.BigEndian.PutUint16(plain[1:3], uint16(len(chunk)))
	copy(plain[3:], chunk)
	if padLen > 0 {
		_, _ = rand.Read(plain[3+len(chunk):])
	}

	nonce := make([]byte, s.wAEAD.NonceSize())
	_, _ = rand.Read(nonce)

	recLen := len(nonce) + len(plain) + s.wAEAD.Overhead()
	var hdr [5]byte
	hdr[0] = 0x17
	hdr[1] = 0x03
	hdr[2] = 0x03
	binary.BigEndian.PutUint16(hdr[3:5], uint16(recLen))

	var aad [13]byte
	copy(aad[0:5], hdr[:])
	binary.BigEndian.PutUint64(aad[5:13], s.wSeq)

	sealed := s.wAEAD.Seal(nil, nonce, plain, aad[:])
	s.wSeq++

	frame := make([]byte, 5+len(nonce)+len(sealed))
	copy(frame[0:5], hdr[:])
	copy(frame[5:], nonce)
	copy(frame[5+len(nonce):], sealed)

	n, err := s.raw.Write(frame)
	if n > 0 {
		s.txBytes.Add(uint64(n))
	}
	return err
}

func (s *StealthConn) StartMutualCover() {
	go func() {
		for {
			recentlyActive := time.Now().Unix()-s.lastActive.Load() <= 15
			var wait time.Duration
			if recentlyActive {
				wait = time.Duration(2000+RandInt(4000)) * time.Millisecond
			} else {
				wait = time.Duration(14+RandInt(20)) * time.Second
			}

			select {
			case <-s.stopCh:
				return
			case <-time.After(wait):
				sz := 64 + RandInt(240)
				junk := make([]byte, sz)
				_, _ = rand.Read(junk)
				s.wMu.Lock()
				err := s.writeTLSRecordLocked(frameTypeJunk, junk, 16+RandInt(80))
				s.wMu.Unlock()
				if err != nil {
					_ = s.Close()
					return
				}
			}
		}
	}()
}

func (s *StealthConn) Write(p []byte) (int, error) {
	total := 0
	doPace := s.pacing.Load()

	for len(p) > 0 {
		// Shape initial 32 KB with smaller randomized chunks, then switch to larger frames.
		var maxChunk int
		if s.txBytes.Load() < 32768 {
			maxChunk = 1200 + RandInt(3400)
		} else {
			maxChunk = 11000 + RandInt(4500)
		}

		chunk := p
		if len(chunk) > maxChunk {
			chunk = p[:maxChunk]
		}
		p = p[len(chunk):]

		var padLen int
		if len(chunk) < 256 {
			padLen = 64 + RandInt(300)
		} else {
			padLen = 16 + RandInt(220)
		}

		fc := s.frameCount.Add(1)
		if doPace {
			if fc <= 10 {
				time.Sleep(time.Duration(2+RandInt(10)) * time.Millisecond)
			} else if len(chunk) < 512 && RandInt(5) == 0 {
				time.Sleep(time.Duration(1+RandInt(4)) * time.Millisecond)
			}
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

	if len(s.rbuf) > 0 {
		n := copy(p, s.rbuf)
		s.rbuf = s.rbuf[n:]
		return n, nil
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
		if recLen < s.rAEAD.NonceSize()+s.rAEAD.Overhead() || recLen > 18432 {
			return 0, errors.New("vesus: invalid tls record length")
		}

		body := make([]byte, recLen)
		if _, err := io.ReadFull(s.raw, body); err != nil {
			return 0, err
		}
		s.rxBytes.Add(uint64(5 + recLen))

		var aad [13]byte
		copy(aad[0:5], hdr[:])
		binary.BigEndian.PutUint64(aad[5:13], s.rSeq)

		nonce := body[:s.rAEAD.NonceSize()]
		ciphertext := body[s.rAEAD.NonceSize():]
		plain, err := s.rAEAD.Open(nil, nonce, ciphertext, aad[:])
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
			s.rbuf = append([]byte(nil), data[n:]...)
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
