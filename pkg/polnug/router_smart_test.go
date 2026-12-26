package polnug

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func TestCIDRMatching(t *testing.T) {
	r := NewRouter(nil, []string{".ru", "10.20.0.0/16"}, []string{"149.154.160.0/20", "91.108.4.0/22", "t.me"}, true)
	direct, reason := r.Decide("149.154.167.151:443")
	if direct || reason != "POLNUG_VPN" {
		t.Fatalf("expected Telegram IP via POLNUG_VPN, got direct=%v reason=%s", direct, reason)
	}
	direct, reason = r.Decide("91.108.5.10:5222")
	if direct || reason != "POLNUG_VPN" {
		t.Fatalf("expected Telegram DC IP via POLNUG_VPN, got direct=%v reason=%s", direct, reason)
	}
	direct, reason = r.Decide("api.t.me:443")
	if direct || reason != "POLNUG_VPN" {
		t.Fatalf("expected t.me via POLNUG_VPN, got direct=%v reason=%s", direct, reason)
	}
}

func TestTimeoutTTLLadder(t *testing.T) {
	if timeoutTTLForStreak(1) != 3*time.Minute {
		t.Fatalf("expected 3m for streak 1")
	}
	if timeoutTTLForStreak(2) != 30*time.Minute {
		t.Fatalf("expected 30m for streak 2")
	}
	if timeoutTTLForStreak(3) != 4*time.Hour {
		t.Fatalf("expected 4h for streak 3")
	}
}

func TestProbeNegotiatesHTTP1OverH2Server(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	protoCh := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		tc := c.(*tls.Conn)
		if err := tc.Handshake(); err != nil {
			protoCh <- "err:" + err.Error()
			return
		}
		protoCh <- tc.ConnectionState().NegotiatedProtocol
	}()

	spec, _, err := probeSpecHTTP1("firefox")
	if err != nil {
		t.Fatalf("probeSpecHTTP1 failed: %v", err)
	}
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	uConn := utls.UClient(raw, &utls.Config{InsecureSkipVerify: true}, utls.HelloCustom)
	if err := uConn.ApplyPreset(&spec); err != nil {
		t.Fatalf("ApplyPreset failed: %v", err)
	}
	if err := uConn.Handshake(); err != nil {
		t.Fatalf("uTLS handshake failed: %v", err)
	}
	gotProto := <-protoCh
	if gotProto != "http/1.1" {
		t.Fatalf("expected negotiated ALPN http/1.1, got %q", gotProto)
	}
}
