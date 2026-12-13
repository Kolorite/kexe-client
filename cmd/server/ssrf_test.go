package main

import (
	"net"
	"testing"
)

func TestSSRFBlockedIPs(t *testing.T) {
	allowPrivateTargets = false

	blocked := []string{
		"127.0.0.1",
		"127.0.0.53",
		"10.0.0.1",
		"172.16.0.5",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"198.18.0.1",
		"0.0.0.0",
		"224.0.0.1",
		"::1",
		"fe80::1",
		"fc00::1",
		"fd12:3456::1",
		"::",
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if !isBlockedIP(ip) {
			t.Fatalf("expected %s to be blocked by SSRF policy", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"142.250.185.78",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		ip := net.ParseIP(s)
		if isBlockedIP(ip) {
			t.Fatalf("expected public IP %s to be allowed", s)
		}
	}
}

func TestSSRFBlockedHostnames(t *testing.T) {
	allowPrivateTargets = false
	for _, h := range []string{"localhost", "foo.localhost", "metadata.google.internal", "printer.local"} {
		if !isBlockedHostName(h) {
			t.Fatalf("expected hostname %q to be blocked", h)
		}
	}
	if isBlockedHostName("www.asus.com") {
		t.Fatal("expected public hostname to be allowed")
	}
}
