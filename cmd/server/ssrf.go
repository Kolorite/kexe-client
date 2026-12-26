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
	reservedV4Net       = mustParseCIDR("240.0.0.0/4")
	ietfProtoNet        = mustParseCIDR("192.0.0.0/24")
	nat64WellKnownNet   = mustParseCIDR("64:ff9b::/96")
	nat64LocalNet       = mustParseCIDR("64:ff9b:1::/48")
	discardV6Net        = mustParseCIDR("100::/64")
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
	if cgnatNet.Contains(ip) ||
		benchmarkNet.Contains(ip) ||
		reservedV4Net.Contains(ip) ||
		ietfProtoNet.Contains(ip) ||
		nat64WellKnownNet.Contains(ip) ||
		nat64LocalNet.Contains(ip) ||
		discardV6Net.Contains(ip) {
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
