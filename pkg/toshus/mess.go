package toshus

import (
	"bytes"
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
	"time"
)

const Version = "1.1.0-MESS"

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

// Write applies a randomized 2-stage ClientHello split.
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

	// Stage 1: split inside the 5-byte TLS record header.
	split1 := 1 + randInt(4)
	n1, err := t.Conn.Write(p[:split1])
	if err != nil {
		return n1, err
	}
	time.Sleep(time.Duration(4+randInt(14)) * time.Millisecond)

	// Stage 2: split inside the extensions/SNI section.
	if len(p) > 100 {
		split2 := 40 + randInt(36)
		if split2 > split1 && split2 < len(p)-16 {
			n2, err := t.Conn.Write(p[split1:split2])
			if err != nil {
				return n1 + n2, err
			}
			time.Sleep(time.Duration(3+randInt(10)) * time.Millisecond)
			n3, err := t.Conn.Write(p[split2:])
			return n1 + n2 + n3, err
		}
	}

	n2, err := t.Conn.Write(p[split1:])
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

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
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

func MESSServerHandshake(
	client net.Conn,
	secret string,
	defaultFallback string,
	allowedMirrors map[string]string,
	dialFallback func(string) (net.Conn, error),
) ([]byte, string, bool) {
	_ = client.SetReadDeadline(time.Now().Add(12 * time.Second))
	firstType, _, firstRaw, firstIsTLS, err := ReadTLSRecord(client)
	if err != nil {
		if len(firstRaw) > 0 && err != io.EOF {
			log.Printf("[MESS] Обрыв %s на первом пакете: %v", client.RemoteAddr(), err)
		}
		return nil, "", false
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
		return nil, "", false
	}

	if _, werr := decoy.Write(firstRaw); werr != nil {
		_ = decoy.Close()
		return nil, "", false
	}

	if !firstIsTLS {
		_ = client.SetDeadline(time.Now().Add(30 * time.Second))
		_ = decoy.SetDeadline(time.Now().Add(30 * time.Second))
		done := make(chan struct{}, 1)
		go func() {
			_, _ = io.Copy(client, decoy)
			done <- struct{}{}
		}()
		_, _ = io.Copy(decoy, client)
		_ = decoy.Close()
		<-done
		return nil, "", false
	}

	var srMu sync.Mutex
	var serverRandom []byte
	var cWriteMu sync.Mutex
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
			_ = decoy.SetReadDeadline(time.Now().Add(45 * time.Second))
			recType, payload, raw, isTLS, err := ReadTLSRecord(decoy)
			if err != nil {
				cWriteMu.Lock()
				select {
				case <-s2cStop:
				default:
					if err != io.EOF {
						log.Printf("[MESS] Зеркало %s закрыло связь для %s: %v", targetMirror, client.RemoteAddr(), err)
					}
					if len(raw) > 0 {
						_, _ = client.Write(raw)
					}
				}
				cWriteMu.Unlock()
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
				_ = decoy.SetReadDeadline(time.Now().Add(45 * time.Second))
				_, _ = io.Copy(client, decoy)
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

	for {
		_ = client.SetReadDeadline(time.Now().Add(45 * time.Second))
		recType, payload, raw, isTLS, err := ReadTLSRecord(client)
		if err != nil {
			if err != io.EOF {
				log.Printf("[MESS] Обрыв клиента %s до авторизации (зеркало %s): %v", client.RemoteAddr(), targetMirror, err)
			}
			if len(raw) > 0 {
				_, _ = decoy.Write(raw)
			}
			_ = decoy.Close()
			<-s2cDone
			return nil, "", false
		}
		if !isTLS {
			_, _ = decoy.Write(raw)
			_, _ = io.Copy(decoy, client)
			_ = decoy.Close()
			<-s2cDone
			return nil, "", false
		}

		if recType == 0x17 && len(payload) >= 56 {
			srMu.Lock()
			sr := append([]byte(nil), serverRandom...)
			srMu.Unlock()

			if len(sr) == 32 {
				expTag := computeAuthTag(secret, sr)
				if subtle.ConstantTimeCompare(payload[0:8], expTag) == 1 {
					authNonce := payload[8:24]
					expMAC := computeAuthMAC(secret, sr, authNonce)
					if subtle.ConstantTimeCompare(payload[24:56], expMAC) == 1 {
						cWriteMu.Lock()
						close(s2cStop)
						cWriteMu.Unlock()
						_ = decoy.Close()
						<-s2cDone
						_ = client.SetReadDeadline(time.Time{})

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
							return nil, "", false
						}
						return deriveSessionSeed(sr, authNonce), targetMirror, true
					}
				}
			}
		}

		if _, werr := decoy.Write(raw); werr != nil {
			_ = decoy.Close()
			<-s2cDone
			return nil, "", false
		}
	}
}
