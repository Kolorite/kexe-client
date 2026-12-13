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
	Version = "2.0.0-MESS"

	ProtoV1 = byte(1)
	ProtoV2 = byte(2)

	CipherChaCha20Poly1305 = byte(0x01)
	CipherAES128GCM        = byte(0x02)

	CapAESGCM = byte(1 << 0)
	CapDuplex = byte(1 << 1)

	maxUnauthProxyBytes = 128 * 1024
	maxUnauthDuration   = 15 * time.Second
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
}

type ServerHandshakeResult struct {
	SessionSeed []byte
	Mirror      string
	ProtoVer    byte
	Cipher      byte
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

// --- Legacy v1.x HMAC helpers ---

func computeAuthTag(secret string, serverRandom []byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("MASS-MESS-TAG-v1.0::"))
	m.Write(serverRandom)
	return m.Sum(nil)[:8]
}

func computeAuthMAC(secret string, serverRandom, authNonce []byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("MASS-MESS-MAC-v1.0::"))
	m.Write(serverRandom)
	m.Write(authNonce)
	return m.Sum(nil)
}

func computeAckTag(secret string, serverRandom []byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("MASS-MESS-ACKTAG-v1.0::"))
	m.Write(serverRandom)
	return m.Sum(nil)[:8]
}

func computeAckMAC(secret string, serverRandom, authNonce []byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("MASS-MESS-ACKMAC-v1.0::"))
	m.Write(serverRandom)
	m.Write(authNonce)
	return m.Sum(nil)
}

func deriveSessionSeed(serverRandom, authNonce []byte) []byte {
	h := sha256.New()
	h.Write([]byte("MASS-MESS-SEED-v1.0::"))
	h.Write(serverRandom)
	h.Write(authNonce)
	return h.Sum(nil)
}

// --- MASS 2.0 (X25519 PFS + cipher negotiation) helpers ---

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

func ExtractClientHelloSNI(data []byte) string {
	if len(data) < 44 || data[0] != 0x16 || data[5] != 0x01 {
		return ""
	}
	pos := 43
	if pos >= len(data) {
		return ""
	}
	sessIDLen := int(data[pos])
	pos += 1 + sessIDLen
	if pos+2 > len(data) {
		return ""
	}
	cipherLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + cipherLen
	if pos+1 > len(data) {
		return ""
	}
	compLen := int(data[pos])
	pos += 1 + compLen
	if pos+2 > len(data) {
		return ""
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
				if nameType == 0 {
					host := string(bytes.ToLower(data[p : p+nameLen]))
					if net.ParseIP(host) == nil {
						return host
					}
				}
				p += nameLen
			}
		}
		pos += extLen
	}
	return ""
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

	// Single gentle split inside extensions (avoids 1-4B TLS header micro-fragmentation signature).
	split := 48 + randInt(32)
	if split >= len(p)-16 {
		return t.Conn.Write(p)
	}
	n1, err := t.Conn.Write(p[:split])
	if err != nil {
		return n1, err
	}
	time.Sleep(time.Duration(3+randInt(8)) * time.Millisecond)
	n2, err := t.Conn.Write(p[split:])
	return n1 + n2, err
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

// SendMESSAuthAndWaitACK performs legacy MASS 1.1 client authentication.
func SendMESSAuthAndWaitACK(conn net.Conn, secret string, serverRandom []byte) ([]byte, error) {
	if len(serverRandom) != 32 {
		return nil, errors.New("MESS: missing ServerRandom from mirror")
	}

	authNonce := make([]byte, 16)
	if _, err := rand.Read(authNonce); err != nil {
		return nil, err
	}
	padLen := randInt(240) + 32

	tag := computeAuthTag(secret, serverRandom)
	mac := computeAuthMAC(secret, serverRandom, authNonce)

	payloadLen := 8 + 16 + 32 + padLen
	rec := make([]byte, 5+payloadLen)
	rec[0] = 0x17
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(payloadLen))
	copy(rec[5:13], tag)
	copy(rec[13:29], authNonce)
	copy(rec[29:61], mac)
	_, _ = rand.Read(rec[61:])

	if _, err := conn.Write(rec); err != nil {
		return nil, err
	}

	expAckTag := computeAckTag(secret, serverRandom)
	expAckMAC := computeAckMAC(secret, serverRandom, authNonce)

	_ = conn.SetReadDeadline(time.Now().Add(4500 * time.Millisecond))
	defer conn.SetReadDeadline(time.Time{})

	for i := 0; i < 16; i++ {
		recType, payload, _, isTLS, err := ReadTLSRecord(conn)
		if err != nil {
			if os.IsTimeout(err) {
				return nil, errors.New("таймаут ACK от зеркала MESS (ТСПУ или задержка зеркала)")
			}
			return nil, errors.New("invalid secret or MESS mirror closed connection")
		}
		if !isTLS {
			return nil, errors.New("invalid server response (non-TLS)")
		}
		if recType == 0x17 && len(payload) >= 40 {
			if subtle.ConstantTimeCompare(payload[0:8], expAckTag) == 1 &&
				subtle.ConstantTimeCompare(payload[8:40], expAckMAC) == 1 {
				return deriveSessionSeed(serverRandom, authNonce), nil
			}
		}
	}
	return nil, errors.New("invalid secret key (ACK not received)")
}

// SendMESS2AuthAndWaitACK performs MASS 2.0 client auth with ephemeral X25519 PFS and cipher negotiation.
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

	// Layout: tag(8) | authNonce(16) | cliPub(32) | caps(1) | mac(32) | randomPad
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
		// Layout: ackTag(8) | srvPub(32) | chosenCipher(1) | ackMAC(32) | randomPad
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

// MESSServerHandshake preserves backward compatibility for callers expecting v1 signature.
func MESSServerHandshake(
	client net.Conn,
	secret string,
	defaultFallback string,
	allowedMirrors map[string]string,
	dialFallback func(string) (net.Conn, error),
) ([]byte, string, bool) {
	res := MESSServerHandshakeV2(client, secret, defaultFallback, allowedMirrors, dialFallback, false)
	return res.SessionSeed, res.Mirror, res.OK
}

// MESSServerHandshakeV2 accepts both MASS 2.0 (X25519 PFS) and legacy MASS 1.1 clients
// while strictly capping unauthenticated proxy traffic to decoy mirrors.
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

	firstType, _, firstRaw, firstIsTLS, err := ReadTLSRecord(client)
	if err != nil {
		if len(firstRaw) > 0 && err != io.EOF {
			log.Printf("[MESS] Обрыв %s на первом пакете: %v", client.RemoteAddr(), err)
		}
		return ServerHandshakeResult{}
	}

	targetMirror := defaultFallback
	sni := ""
	if firstIsTLS && firstType == 0x16 {
		sni = ExtractClientHelloSNI(firstRaw)
		if sni != "" && allowedMirrors != nil {
			if mapped, ok := allowedMirrors[sni]; ok {
				targetMirror = mapped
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

	if !firstIsTLS {
		done := make(chan struct{}, 1)
		go func() {
			_, _ = io.Copy(client, io.LimitReader(decoy, maxUnauthProxyBytes))
			done <- struct{}{}
		}()
		_, _ = io.Copy(decoy, io.LimitReader(client, maxUnauthProxyBytes))
		_ = decoy.Close()
		<-done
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
				// 1) Try MASS 2.0 (X25519 PFS)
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

				// 2) Fallback: legacy MASS 1.1
				if len(payload) >= 56 {
					expTag := computeAuthTag(secret, sr)
					if subtle.ConstantTimeCompare(payload[0:8], expTag) == 1 {
						authNonce := payload[8:24]
						expMAC := computeAuthMAC(secret, sr, authNonce)
						if subtle.ConstantTimeCompare(payload[24:56], expMAC) == 1 {
							stopDecoy()

							padLen := randInt(220) + 32
							ackLen := 8 + 32 + padLen
							ackRec := make([]byte, 5+ackLen)
							ackRec[0] = 0x17
							ackRec[1] = 0x03
							ackRec[2] = 0x03
							binary.BigEndian.PutUint16(ackRec[3:5], uint16(ackLen))
							copy(ackRec[5:13], computeAckTag(secret, sr))
							copy(ackRec[13:45], computeAckMAC(secret, sr, authNonce))
							_, _ = rand.Read(ackRec[45:])

							if _, werr := client.Write(ackRec); werr != nil {
								return ServerHandshakeResult{}
							}
							return ServerHandshakeResult{
								SessionSeed: deriveSessionSeed(sr, authNonce),
								Mirror:      targetMirror,
								ProtoVer:    ProtoV1,
								Cipher:      CipherChaCha20Poly1305,
								OK:          true,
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
