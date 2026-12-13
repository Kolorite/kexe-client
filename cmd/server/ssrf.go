package main

import (
	"errors"
	"net"
	"strings"
)

var (
	errBlockedTarget    = errors.New("server: target address is blocked by SSRF policy")
	allowPrivateTargets = false
	cgnatNet            = mustParseCIDR("100.64.0.0/10")
	benchmarkNet        = mustParseCIDR("198.18.0.0/15")
)

func mustParseCIDR(cidr string) *net.IPNet {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return n
}

func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if allowPrivateTargets {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return true
	}
	if cgnatNet.Contains(ip) || benchmarkNet.Contains(ip) {
		return true
	}
	return false
}

func isBlockedHostName(host string) bool {
	if allowPrivateTargets {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") {
		return true
	}
	return false
}
