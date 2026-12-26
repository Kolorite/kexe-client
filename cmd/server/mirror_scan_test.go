package main

import (
	"net"
	"testing"
)

func TestIsGoodMirrorDomain(t *testing.T) {
	good := []string{"example.de", "www.hetzner-site.org", "shop.my-brand.io"}
	for _, d := range good {
		if !isGoodMirrorDomain(d) {
			t.Fatalf("expected %q to be accepted as mirror domain", d)
		}
	}
	bad := []string{
		"*.example.de",
		"179.253.77.108",
		"localhost",
		"host.local",
		"srv.plesk.page",
		"cpanel.myhost.com",
		"panel.example.net",
		"example.com",
		"bad_domain.org",
	}
	for _, d := range bad {
		if isGoodMirrorDomain(d) {
			t.Fatalf("expected %q to be rejected as mirror domain", d)
		}
	}
}

func TestGenerateSpiralIPs(t *testing.T) {
	self := net.IPv4(179, 253, 77, 108)
	ips := generateSpiralIPs(self, 512)
	if len(ips) < 400 {
		t.Fatalf("expected >=400 spiral candidates, got %d", len(ips))
	}
	for i, ip := range ips {
		v4 := ip.To4()
		if v4.Equal(self) {
			t.Fatalf("self IP included at index %d", i)
		}
		if v4[3] == 0 || v4[3] == 255 {
			t.Fatalf("network/broadcast address %s included", v4)
		}
		if i < 200 && !sameSlash24(self, v4) {
			t.Fatalf("expected index %d (%s) to be in same /24 as %s", i, v4, self)
		}
	}
}
