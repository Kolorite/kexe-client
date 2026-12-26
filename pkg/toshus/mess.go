package toshus

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	Version = "2.7.0-MESS"

	ProtoV2  = byte(2)
	ProtoV26 = byte(3)

	CipherChaCha20Poly1305 = byte(0x01)
	CipherAES128GCM        = byte(0x02)

	CapAESGCM = byte(1 << 0)
	CapDuplex = byte(1 << 1)

	maxUnauthProxyBytes = 4 * 1024 * 1024
	maxUnauthDuration   = 45 * time.Second
)

func CipherName(id byte) string {
	if id == CipherAES128GCM {
		return "AES-128-GCM"
	}
	return "ChaCha20-Poly1305"
}

type ClientHandshakeResult struct {
	SessionSeed []byte
	ProtoVer    byte
	Cipher      byte
	RTT         time.Duration
}

type ServerHandshakeResult struct {
	SessionSeed []byte
	Mirror      string
	ProtoVer    byte
	Cipher      byte
	Role        byte
	PairID      [16]byte
	HasMeta     bool
	OK          bool
}

var hrrMagic = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

func randInt(max int) int {
	if max <= 1 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0
	}
	return int(n.Int64())
}

func computeAuthTagV2(secret string, serverRandom []byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("MASS-MESS-TAG-v2.0::"))
	m.Write(serverRandom)
	return m.Sum(nil)[:8]
}

func computeAuthMACV2(secret string, serverRandom, authNonce, cliPub []byte, caps byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("MASS-MESS-MAC-v2.0::"))
	m.Write(serverRandom)
	m.Write(authNonce)
	m.Write(cliPub)
	m.Write([]byte{caps})
	return m.Sum(nil)
}

func computeAckTagV2(secret string, serverRandom []byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("MASS-MESS-ACKTAG-v2.0::"))
	m.Write(serverRandom)
	return m.Sum(nil)[:8]
}

func computeAckMACV2(secret string, serverRandom, authNonce, cliPub, srvPub []byte, cipherID byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("MASS-MESS-ACKMAC-v2.0::"))
	m.Write(serverRandom)
	m.Write(authNonce)
	m.Write(cliPub)
	m.Write(srvPub)
	m.Write([]byte{cipherID})
	return m.Sum(nil)
}

func deriveSessionSeedV2(shared, serverRandom, authNonce, cliPub, srvPub []byte, cipherID byte) []byte {
	h := sha256.New()
	h.Write([]byte("MASS-MESS-SEED-v2.0::"))
	h.Write(shared)
	h.Write(serverRandom)
	h.Write(authNonce)
	h.Write(cliPub)
	h.Write(srvPub)
	h.Write([]byte{cipherID})
	return h.Sum(nil)
}

func computeAuthTagV26(secret string, serverRandom []byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("MASS-MESS-TAG-v2.6::"))
	m.Write(serverRandom)
	return m.Sum(nil)[:8]
}

func computeMetaMaskV26(secret string, serverRandom, authNonce []byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("MASS-MESS-META-v2.6::"))
	m.Write(serverRandom)
	m.Write(authNonce)
	return m.Sum(nil)[:18]
}

func computeAuthMACV26(secret string, serverRandom, authNonce, cliPub, encMeta []byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("MASS-MESS-MAC-v2.6::"))
	m.Write(serverRandom)
	m.Write(authNonce)
	m.Write(cliPub)
	m.Write(encMeta)
	return m.Sum(nil)
}

func computeAckTagV26(secret string, serverRandom []byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("MASS-MESS-ACKTAG-v2.6::"))
	m.Write(serverRandom)
	return m.Sum(nil)[:8]
}

func computeAckMaskV26(secret string, serverRandom, authNonce, srvPub []byte) byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("MASS-MESS-ACKMETA-v2.6::"))
	m.Write(serverRandom)
	m.Write(authNonce)
	m.Write(srvPub)
	return m.Sum(nil)[0]
}

func computeAckMACV26(secret string, serverRandom, authNonce, cliPub, srvPub []byte, encCipher byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("MASS-MESS-ACKMAC-v2.6::"))
	m.Write(serverRandom)
	m.Write(authNonce)
	m.Write(cliPub)
	m.Write(srvPub)
	m.Write([]byte{encCipher})
	return m.Sum(nil)
}

func deriveSessionSeedV26(shared, serverRandom, authNonce, cliPub, srvPub []byte, cipherID, role byte, pairID [16]byte) []byte {
	h := sha256.New()
	h.Write([]byte("MASS-MESS-SEED-v2.6::"))
	h.Write(shared)
	h.Write(serverRandom)
	h.Write(authNonce)
	h.Write(cliPub)
	h.Write(srvPub)
	h.Write([]byte{cipherID, role})
	h.Write(pairID[:])
	return h.Sum(nil)
}

func ReadTLSRecord(r io.Reader) (recType byte, payload []byte, raw []byte, isTLS bool, err error) {
	var hdr [5]byte
	n, err := io.ReadFull(r, hdr[:])
	if err != nil {
		return 0, nil, hdr[:n], false, err
	}
	if hdr[0] < 0x14 || hdr[0] > 0x17 || hdr[1] != 0x03 {
		return hdr[0], nil, hdr[:], false, nil
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen > 18432 {
		return hdr[0], nil, hdr[:], false, errors.New("mess: tls record too large")
	}
	raw = make([]byte, 5+recLen)
	copy(raw[:5], hdr[:])
	if recLen > 0 {
		rn, rerr := io.ReadFull(r, raw[5:])
		if rerr != nil {
			return hdr[0], nil, raw[:5+rn], true, rerr
		}
	}
	return hdr[0], raw[5:], raw, true, nil
}

func ExtractServerRandom(recType byte, payload []byte) ([]byte, bool) {
	if recType != 0x16 || len(payload) < 38 || payload[0] != 0x02 {
		return nil, false
	}
	rnd := payload[6:38]
	if bytes.Equal(rnd, hrrMagic) {
		return nil, false
	}
	return append([]byte(nil), rnd...), true
}

func findClientHelloSNIRange(data []byte) (int, int, bool) {
	if len(data) < 44 || data[0] != 0x16 || data[5] != 0x01 {
		return 0, 0, false
	}
	pos := 43
	if pos >= len(data) {
		return 0, 0, false
	}
	sessIDLen := int(data[pos])
	pos += 1 + sessIDLen
	if pos+2 > len(data) {
		return 0, 0, false
	}
	cipherLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + cipherLen
	if pos+1 > len(data) {
		return 0, 0, false
	}
	compLen := int(data[pos])
	pos += 1 + compLen
	if pos+2 > len(data) {
		return 0, 0, false
	}
	extTotalLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	end := pos + extTotalLen
	if end > len(data) {
		end = len(data)
	}
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			break
		}
		if extType == 0x0000 && extLen >= 5 {
			listLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
			p := pos + 2
			listEnd := p + listLen
			if listEnd > pos+extLen {
				listEnd = pos + extLen
			}
			for p+3 <= listEnd {
				nameType := data[p]
				nameLen := int(binary.BigEndian.Uint16(data[p+1 : p+3]))
				p += 3
				if p+nameLen > listEnd {
					break
				}
				if nameType == 0 && nameLen > 0 {
					return p, p + nameLen, true
				}
				p += nameLen
			}
		}
		pos += extLen
	}
	return 0, 0, false
}

func BuildAuthSessionID(secret string) []byte {
	sid := make([]byte, 32)
	_, _ = rand.Read(sid[:24])
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("MASS-SID-v2.7::"))
	m.Write(sid[:24])
	copy(sid[24:32], m.Sum(nil)[:8])
	return sid
}

func VerifyClientHelloSessionID(data []byte, secret string) bool {
	if len(data) < 76 || data[0] != 0x16 || data[5] != 0x01 {
		return false
	}
	if data[43] != 32 {
		return false
	}
	sid := data[44:76]
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("MASS-SID-v2.7::"))
	m.Write(sid[:24])
	exp := m.Sum(nil)[:8]
	return subtle.ConstantTimeCompare(sid[24:32], exp) == 1
}

func ExtractClientHelloSNI(data []byte) string {
	start, end, ok := findClientHelloSNIRange(data)
	if !ok {
		return ""
	}
	host := string(bytes.ToLower(data[start:end]))
	if net.ParseIP(host) != nil {
		return ""
	}
	return host
}

func BuildMirrorMap(defaultFallback string, mirrors []string) map[string]string {
	m := make(map[string]string)
	addOne := func(entry string) {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "" {
			return
		}
		host, port, err := net.SplitHostPort(entry)
		if err != nil {
			host = entry
			port = "443"
		}
		host = strings.TrimSpace(host)
		if host == "" {
			return
		}
		m[host] = net.JoinHostPort(host, port)
	}
	addOne(defaultFallback)
	for _, item := range mirrors {
		addOne(item)
	}
	return m
}

type RecordTapConn struct {
	net.Conn
	mu           sync.Mutex
	passthrough  bool
	recBuf       []byte
	pendingErr   error
	serverRandom []byte
	helloSplit   bool
	helloDone    bool
}

func NewRecordTapConn(c net.Conn) *RecordTapConn {
	return &RecordTapConn{Conn: c}
}

func (t *RecordTapConn) EnableHelloSplit() {
	t.mu.Lock()
	t.helloSplit = true
	t.mu.Unlock()
}

func (t *RecordTapConn) Write(p []byte) (int, error) {
	t.mu.Lock()
	doSplit := t.helloSplit && !t.helloDone && len(p) > 64 && p[0] == 0x16 && p[1] == 0x03
	if doSplit {
		t.helloDone = true
	}
	t.mu.Unlock()

	if !doSplit {
		return t.Conn.Write(p)
	}

	var cuts []int
	if sniStart, sniEnd, ok := findClientHelloSNIRange(p); ok && sniEnd-sniStart >= 6 {
		sniLen := sniEnd - sniStart
		c1 := sniStart + 1 + randInt(sniLen/2)
		c2 := c1 + 1 + randInt(sniEnd-c1-1)
		if c1 >= 24 && c2 > c1 && c2 < len(p)-16 {
			cuts = append(cuts, c1, c2)
		}
		if sniEnd+24 < len(p)-16 {
			c3 := sniEnd + 8 + randInt(len(p)-sniEnd-24)
			if c3 > c2 && c3 < len(p)-8 {
				cuts = append(cuts, c3)
			}
		}
	} else if len(p) > 96 {
		cuts = append(cuts, len(p)/3, (2*len(p))/3)
	}
	if len(cuts) == 0 {
		return t.Conn.Write(p)
	}

	written := 0
	prev := 0
	for _, c := range cuts {
		n, err := t.Conn.Write(p[prev:c])
		written += n
		if err != nil {
			return written, err
		}
		prev = c
		time.Sleep(time.Duration(2+randInt(5)) * time.Millisecond)
	}
	nLast, err := t.Conn.Write(p[prev:])
	return written + nLast, err
}

func (t *RecordTapConn) Read(p []byte) (int, error) {
	t.mu.Lock()
	pass := t.passthrough
	if len(t.recBuf) > 0 {
		n := copy(p, t.recBuf)
		t.recBuf = t.recBuf[n:]
		var retErr error
		if len(t.recBuf) == 0 && t.pendingErr != nil {
			retErr = t.pendingErr
			t.pendingErr = nil
		}
		t.mu.Unlock()
		return n, retErr
	}
	if t.pendingErr != nil {
		retErr := t.pendingErr
		t.pendingErr = nil
		t.mu.Unlock()
		return 0, retErr
	}
	t.mu.Unlock()

	if pass {
		return t.Conn.Read(p)
	}

	recType, payload, raw, isTLS, err := ReadTLSRecord(t.Conn)
	if isTLS && err == nil {
		if rnd, ok := ExtractServerRandom(recType, payload); ok {
			t.mu.Lock()
			t.serverRandom = rnd
			t.mu.Unlock()
		}
	}
	if len(raw) == 0 {
		return 0, err
	}
	n := copy(p, raw)
	if n < len(raw) {
		t.mu.Lock()
		t.recBuf = append([]byte(nil), raw[n:]...)
		if err != nil {
			t.pendingErr = err
		}
		t.mu.Unlock()
		return n, nil
	}
	return n, err
}

func (t *RecordTapConn) EnablePassthrough() {
	t.mu.Lock()
	t.passthrough = true
	t.mu.Unlock()
}

func (t *RecordTapConn) ServerRandom() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]byte(nil), t.serverRandom...)
}

func SendMESS2AuthAndWaitACK(conn net.Conn, secret string, serverRandom []byte, clientCaps byte) (*ClientHandshakeResult, error) {
	if len(serverRandom) != 32 {
		return nil, errors.New("MESS2: missing ServerRandom from mirror")
	}

	cliPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	cliPub := cliPriv.PublicKey().Bytes()

	authNonce := make([]byte, 16)
	if _, err := rand.Read(authNonce); err != nil {
		return nil, err
	}
	padLen := randInt(208) + 32

	tag := computeAuthTagV2(secret, serverRandom)
	mac := computeAuthMACV2(secret, serverRandom, authNonce, cliPub, clientCaps)

	payloadLen := 8 + 16 + 32 + 1 + 32 + padLen
	rec := make([]byte, 5+payloadLen)
	rec[0] = 0x17
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(payloadLen))
	copy(rec[5:13], tag)
	copy(rec[13:29], authNonce)
	copy(rec[29:61], cliPub)
	rec[61] = clientCaps
	copy(rec[62:94], mac)
	_, _ = rand.Read(rec[94:])

	if _, err := conn.Write(rec); err != nil {
		return nil, err
	}

	expAckTag := computeAckTagV2(secret, serverRandom)

	_ = conn.SetReadDeadline(time.Now().Add(5000 * time.Millisecond))
	defer conn.SetReadDeadline(time.Time{})

	for i := 0; i < 24; i++ {
		recType, payload, _, isTLS, err := ReadTLSRecord(conn)
		if err != nil {
			if os.IsTimeout(err) {
				return nil, errors.New("таймаут ACK от зеркала MESS2 (ТСПУ или задержка зеркала)")
			}
			return nil, errors.New("invalid secret, legacy v1.1 server, or MESS mirror closed connection")
		}
		if !isTLS {
			return nil, errors.New("invalid server response (non-TLS)")
		}
		if recType == 0x17 && len(payload) >= 73 {
			if subtle.ConstantTimeCompare(payload[0:8], expAckTag) == 1 {
				srvPub := payload[8:40]
				chosenCipher := payload[40]
				expAckMAC := computeAckMACV2(secret, serverRandom, authNonce, cliPub, srvPub, chosenCipher)
				if subtle.ConstantTimeCompare(payload[41:73], expAckMAC) == 1 {
					remotePub, perr := ecdh.X25519().NewPublicKey(srvPub)
					if perr != nil {
						return nil, errors.New("MESS2: invalid server X25519 public key")
					}
					shared, eerr := cliPriv.ECDH(remotePub)
					if eerr != nil {
						return nil, errors.New("MESS2: X25519 key agreement failed")
					}
					if chosenCipher != CipherAES128GCM && chosenCipher != CipherChaCha20Poly1305 {
						return nil, errors.New("MESS2: unsupported cipher selected")
					}
					seed := deriveSessionSeedV2(shared, serverRandom, authNonce, cliPub, srvPub, chosenCipher)
					return &ClientHandshakeResult{
						SessionSeed: seed,
						ProtoVer:    ProtoV2,
						Cipher:      chosenCipher,
					}, nil
				}
			}
		}
	}
	return nil, errors.New("invalid secret key (MESS2 ACK not received)")
}

func SendMESS26AuthAndWaitACK(conn net.Conn, secret string, serverRandom []byte, clientCaps, role byte, pairID [16]byte) (*ClientHandshakeResult, error) {
	if len(serverRandom) != 32 {
		return nil, errors.New("MESS26: missing ServerRandom from mirror")
	}

	cliPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	cliPub := cliPriv.PublicKey().Bytes()

	authNonce := make([]byte, 16)
	if _, err := rand.Read(authNonce); err != nil {
		return nil, err
	}

	var plainMeta [18]byte
	plainMeta[0] = clientCaps
	plainMeta[1] = role
	copy(plainMeta[2:18], pairID[:])

	metaMask := computeMetaMaskV26(secret, serverRandom, authNonce)
	var encMeta [18]byte
	for i := 0; i < 18; i++ {
		encMeta[i] = plainMeta[i] ^ metaMask[i]
	}

	padLen := randInt(240) + 48
	tag := computeAuthTagV26(secret, serverRandom)
	mac := computeAuthMACV26(secret, serverRandom, authNonce, cliPub, encMeta[:])

	payloadLen := 8 + 16 + 32 + 18 + 32 + padLen
	rec := make([]byte, 5+payloadLen)
	rec[0] = 0x17
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(payloadLen))
	copy(rec[5:13], tag)
	copy(rec[13:29], authNonce)
	copy(rec[29:61], cliPub)
	copy(rec[61:79], encMeta[:])
	copy(rec[79:111], mac)
	_, _ = rand.Read(rec[111:])

	startAt := time.Now()
	if _, err := conn.Write(rec); err != nil {
		return nil, err
	}

	expAckTag := computeAckTagV26(secret, serverRandom)

	_ = conn.SetReadDeadline(time.Now().Add(5000 * time.Millisecond))
	defer conn.SetReadDeadline(time.Time{})

	for i := 0; i < 24; i++ {
		recType, payload, _, isTLS, err := ReadTLSRecord(conn)
		if err != nil {
			if os.IsTimeout(err) {
				return nil, errors.New("таймаут ACK от зеркала MESS 2.6 (ТСПУ или задержка зеркала)")
			}
			return nil, errors.New("invalid secret, outdated server (<v2.6), or MESS mirror closed connection")
		}
		if !isTLS {
			return nil, errors.New("invalid server response (non-TLS)")
		}
		if recType == 0x17 && len(payload) >= 73 {
			if subtle.ConstantTimeCompare(payload[0:8], expAckTag) == 1 {
				srvPub := payload[8:40]
				encCipher := payload[40]
				expAckMAC := computeAckMACV26(secret, serverRandom, authNonce, cliPub, srvPub, encCipher)
				if subtle.ConstantTimeCompare(payload[41:73], expAckMAC) == 1 {
					rtt := time.Since(startAt)
					chosenCipher := encCipher ^ computeAckMaskV26(secret, serverRandom, authNonce, srvPub)
					if chosenCipher != CipherAES128GCM && chosenCipher != CipherChaCha20Poly1305 {
						return nil, errors.New("MESS26: unsupported cipher selected")
					}
					remotePub, perr := ecdh.X25519().NewPublicKey(srvPub)
					if perr != nil {
						return nil, errors.New("MESS26: invalid server X25519 public key")
					}
					shared, eerr := cliPriv.ECDH(remotePub)
					if eerr != nil {
						return nil, errors.New("MESS26: X25519 key agreement failed")
					}
					seed := deriveSessionSeedV26(shared, serverRandom, authNonce, cliPub, srvPub, chosenCipher, role, pairID)
					return &ClientHandshakeResult{
						SessionSeed: seed,
						ProtoVer:    ProtoV26,
						Cipher:      chosenCipher,
						RTT:         rtt,
					}, nil
				}
			}
		}
	}
	return nil, errors.New("invalid secret key (MESS 2.6 ACK not received)")
}

func readFirstClientPacket(conn net.Conn, hardDeadline time.Time) (recType byte, payload []byte, raw []byte, isTLS bool, err error) {
	var peek [5]byte
	n, err := conn.Read(peek[:])
	if n == 0 {
		return 0, nil, nil, false, err
	}
	if peek[0] < 0x14 || peek[0] > 0x17 {
		return peek[0], nil, append([]byte(nil), peek[:n]...), false, nil
	}
	if n < 5 {
		shortDL := time.Now().Add(350 * time.Millisecond)
		if shortDL.After(hardDeadline) {
			shortDL = hardDeadline
		}
		_ = conn.SetReadDeadline(shortDL)
		m, rerr := io.ReadFull(conn, peek[n:5])
		_ = conn.SetReadDeadline(hardDeadline)
		n += m
		if rerr != nil {
			if os.IsTimeout(rerr) {
				return peek[0], nil, append([]byte(nil), peek[:n]...), false, nil
			}
			return peek[0], nil, append([]byte(nil), peek[:n]...), false, rerr
		}
	}
	if peek[1] != 0x03 {
		return peek[0], nil, append([]byte(nil), peek[:5]...), false, nil
	}
	recLen := int(binary.BigEndian.Uint16(peek[3:5]))
	if recLen > 18432 {
		return peek[0], nil, append([]byte(nil), peek[:5]...), false, errors.New("mess: tls record too large")
	}
	raw = make([]byte, 5+recLen)
	copy(raw[:5], peek[:5])
	if recLen > 0 {
		rn, rerr := io.ReadFull(conn, raw[5:])
		if rerr != nil {
			return peek[0], nil, raw[:5+rn], true, rerr
		}
	}
	return peek[0], raw[5:], raw, true, nil
}

func MESSServerHandshakeV2(
	client net.Conn,
	secret string,
	defaultFallback string,
	allowedMirrors map[string]string,
	dialFallback func(string) (net.Conn, error),
	serverSupportsAES bool,
) ServerHandshakeResult {
	hardDeadline := time.Now().Add(maxUnauthDuration)
	_ = client.SetDeadline(hardDeadline)
	_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))

	firstType, _, firstRaw, firstIsTLS, err := readFirstClientPacket(client, hardDeadline)
	if err != nil {
		if len(firstRaw) > 0 && err != io.EOF {
			log.Printf("[MESS] Обрыв %s на первом пакете: %v", client.RemoteAddr(), err)
		}
		return ServerHandshakeResult{}
	}
	_ = client.SetDeadline(hardDeadline)

	targetMirror := defaultFallback
	sni := ""
	if firstIsTLS && firstType == 0x16 {
		sni = ExtractClientHelloSNI(firstRaw)
		if sni != "" && len(allowedMirrors) > 0 {
			if mapped, ok := allowedMirrors[sni]; ok {
				targetMirror = mapped
			} else {
				_, _ = client.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70})
				return ServerHandshakeResult{}
			}
		}
	}

	decoy, err := dialFallback(targetMirror)
	if err != nil {
		log.Printf("[MESS] Ошибка подключения к зеркалу %s (SNI=%q) для %s: %v", targetMirror, sni, client.RemoteAddr(), err)
		return ServerHandshakeResult{}
	}
	_ = decoy.SetDeadline(hardDeadline)

	if _, werr := decoy.Write(firstRaw); werr != nil {
		_ = decoy.Close()
		return ServerHandshakeResult{}
	}

	hasSessionTag := firstIsTLS && firstType == 0x16 && VerifyClientHelloSessionID(firstRaw, secret)
	if !firstIsTLS || (firstType == 0x16 && len(firstRaw) >= 76 && !hasSessionTag) {
		done := make(chan struct{}, 1)
		go func() {
			_, _ = io.Copy(client, io.LimitReader(decoy, maxUnauthProxyBytes))
			done <- struct{}{}
		}()
		_, _ = io.Copy(decoy, io.LimitReader(client, maxUnauthProxyBytes))
		if cw, ok := decoy.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = decoy.Close()
		}
		<-done
		_ = decoy.Close()
		return ServerHandshakeResult{}
	}

	var srMu sync.Mutex
	var serverRandom []byte
	var cWriteMu sync.Mutex
	var proxiedBytes atomic.Int64
	proxiedBytes.Add(int64(len(firstRaw)))
	s2cStop := make(chan struct{})
	s2cDone := make(chan struct{})

	go func() {
		defer func() {
			close(s2cDone)
			cWriteMu.Lock()
			select {
			case <-s2cStop:
			default:
				_ = client.SetReadDeadline(time.Now())
			}
			cWriteMu.Unlock()
		}()
		for {
			recType, payload, raw, isTLS, err := ReadTLSRecord(decoy)
			if err != nil {
				cWriteMu.Lock()
				select {
				case <-s2cStop:
				default:
					if len(raw) > 0 {
						_, _ = client.Write(raw)
					}
				}
				cWriteMu.Unlock()
				return
			}
			if proxiedBytes.Add(int64(len(raw))) > maxUnauthProxyBytes {
				_ = decoy.Close()
				return
			}
			if !isTLS {
				cWriteMu.Lock()
				select {
				case <-s2cStop:
					cWriteMu.Unlock()
					return
				default:
					_, _ = client.Write(raw)
					cWriteMu.Unlock()
				}
				rem := maxUnauthProxyBytes - proxiedBytes.Load()
				if rem > 0 {
					_, _ = io.Copy(client, io.LimitReader(decoy, rem))
				}
				return
			}
			if rnd, ok := ExtractServerRandom(recType, payload); ok {
				srMu.Lock()
				serverRandom = rnd
				srMu.Unlock()
			}
			cWriteMu.Lock()
			select {
			case <-s2cStop:
				cWriteMu.Unlock()
				return
			default:
				_, werr := client.Write(raw)
				cWriteMu.Unlock()
				if werr != nil {
					return
				}
			}
		}
	}()

	stopDecoy := func() {
		cWriteMu.Lock()
		close(s2cStop)
		cWriteMu.Unlock()
		_ = decoy.Close()
		<-s2cDone
		_ = client.SetDeadline(time.Time{})
	}

	for {
		recType, payload, raw, isTLS, err := ReadTLSRecord(client)
		if err != nil {
			if len(raw) > 0 {
				_, _ = decoy.Write(raw)
			}
			if errors.Is(err, io.EOF) {
				if cw, ok := decoy.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
					<-s2cDone
					_ = decoy.Close()
					return ServerHandshakeResult{}
				}
			}
			_ = decoy.Close()
			<-s2cDone
			return ServerHandshakeResult{}
		}
		if !isTLS {
			_, _ = decoy.Write(raw)
			rem := maxUnauthProxyBytes - proxiedBytes.Load()
			if rem > 0 {
				_, _ = io.Copy(decoy, io.LimitReader(client, rem))
			}
			_ = decoy.Close()
			<-s2cDone
			return ServerHandshakeResult{}
		}

		if recType == 0x17 {
			srMu.Lock()
			sr := append([]byte(nil), serverRandom...)
			srMu.Unlock()

			if len(sr) == 32 {
				if len(payload) >= 106 {
					expTag26 := computeAuthTagV26(secret, sr)
					if subtle.ConstantTimeCompare(payload[0:8], expTag26) == 1 {
						authNonce := payload[8:24]
						cliPub := payload[24:56]
						encMeta := payload[56:74]
						expMAC26 := computeAuthMACV26(secret, sr, authNonce, cliPub, encMeta)
						if subtle.ConstantTimeCompare(payload[74:106], expMAC26) == 1 {
							metaMask := computeMetaMaskV26(secret, sr, authNonce)
							clientCaps := encMeta[0] ^ metaMask[0]
							role := encMeta[1] ^ metaMask[1]
							var pairID [16]byte
							for i := 0; i < 16; i++ {
								pairID[i] = encMeta[2+i] ^ metaMask[2+i]
							}
							remotePub, perr := ecdh.X25519().NewPublicKey(cliPub)
							srvPriv, kerr := ecdh.X25519().GenerateKey(rand.Reader)
							if perr == nil && kerr == nil {
								shared, eerr := srvPriv.ECDH(remotePub)
								if eerr == nil {
									stopDecoy()
									srvPub := srvPriv.PublicKey().Bytes()
									chosenCipher := CipherChaCha20Poly1305
									if (clientCaps&CapAESGCM) != 0 && serverSupportsAES {
										chosenCipher = CipherAES128GCM
									}
									encCipher := chosenCipher ^ computeAckMaskV26(secret, sr, authNonce, srvPub)

									padLen := randInt(220) + 48
									ackLen := 8 + 32 + 1 + 32 + padLen
									ackRec := make([]byte, 5+ackLen)
									ackRec[0] = 0x17
									ackRec[1] = 0x03
									ackRec[2] = 0x03
									binary.BigEndian.PutUint16(ackRec[3:5], uint16(ackLen))
									copy(ackRec[5:13], computeAckTagV26(secret, sr))
									copy(ackRec[13:45], srvPub)
									ackRec[45] = encCipher
									copy(ackRec[46:78], computeAckMACV26(secret, sr, authNonce, cliPub, srvPub, encCipher))
									_, _ = rand.Read(ackRec[78:])

									if _, werr := client.Write(ackRec); werr != nil {
										return ServerHandshakeResult{}
									}
									return ServerHandshakeResult{
										SessionSeed: deriveSessionSeedV26(shared, sr, authNonce, cliPub, srvPub, chosenCipher, role, pairID),
										Mirror:      targetMirror,
										ProtoVer:    ProtoV26,
										Cipher:      chosenCipher,
										Role:        role,
										PairID:      pairID,
										HasMeta:     true,
										OK:          true,
									}
								}
							}
						}
					}
				}

				if len(payload) >= 89 {
					expTag2 := computeAuthTagV2(secret, sr)
					if subtle.ConstantTimeCompare(payload[0:8], expTag2) == 1 {
						authNonce := payload[8:24]
						cliPub := payload[24:56]
						clientCaps := payload[56]
						expMAC2 := computeAuthMACV2(secret, sr, authNonce, cliPub, clientCaps)
						if subtle.ConstantTimeCompare(payload[57:89], expMAC2) == 1 {
							remotePub, perr := ecdh.X25519().NewPublicKey(cliPub)
							srvPriv, kerr := ecdh.X25519().GenerateKey(rand.Reader)
							if perr == nil && kerr == nil {
								shared, eerr := srvPriv.ECDH(remotePub)
								if eerr == nil {
									stopDecoy()
									srvPub := srvPriv.PublicKey().Bytes()
									chosenCipher := CipherChaCha20Poly1305
									if (clientCaps&CapAESGCM) != 0 && serverSupportsAES {
										chosenCipher = CipherAES128GCM
									}

									padLen := randInt(192) + 32
									ackLen := 8 + 32 + 1 + 32 + padLen
									ackRec := make([]byte, 5+ackLen)
									ackRec[0] = 0x17
									ackRec[1] = 0x03
									ackRec[2] = 0x03
									binary.BigEndian.PutUint16(ackRec[3:5], uint16(ackLen))
									copy(ackRec[5:13], computeAckTagV2(secret, sr))
									copy(ackRec[13:45], srvPub)
									ackRec[45] = chosenCipher
									copy(ackRec[46:78], computeAckMACV2(secret, sr, authNonce, cliPub, srvPub, chosenCipher))
									_, _ = rand.Read(ackRec[78:])

									if _, werr := client.Write(ackRec); werr != nil {
										return ServerHandshakeResult{}
									}
									return ServerHandshakeResult{
										SessionSeed: deriveSessionSeedV2(shared, sr, authNonce, cliPub, srvPub, chosenCipher),
										Mirror:      targetMirror,
										ProtoVer:    ProtoV2,
										Cipher:      chosenCipher,
										OK:          true,
									}
								}
							}
						}
					}
				}

			}
		}

		if proxiedBytes.Add(int64(len(raw))) > maxUnauthProxyBytes {
			_ = decoy.Close()
			<-s2cDone
			return ServerHandshakeResult{}
		}
		if _, werr := decoy.Write(raw); werr != nil {
			_ = decoy.Close()
			<-s2cDone
			return ServerHandshakeResult{}
		}
	}
}
