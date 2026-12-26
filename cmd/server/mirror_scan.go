package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type mirrorCandidate struct {
	domain      string
	sameSlash24 bool
	hasH2       bool
	rtt         time.Duration
}

func detectPublicIPv4(hintIP string) net.IP {
	if hintIP != "" {
		if ip := net.ParseIP(strings.TrimSpace(hintIP)); ip != nil {
			if v4 := ip.To4(); v4 != nil && !isBlockedIP(v4) {
				return v4
			}
		}
	}
	conn, err := net.DialTimeout("udp4", "1.1.1.1:53", 1500*time.Millisecond)
	if err != nil {
		return nil
	}
	defer conn.Close()
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		if v4 := ua.IP.To4(); v4 != nil && !isBlockedIP(v4) {
			return v4
		}
	}
	return nil
}

func isGoodMirrorDomain(dom string) bool {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dom), "."))
	if len(d) < 4 || len(d) > 64 {
		return false
	}
	if strings.Contains(d, "*") || !strings.Contains(d, ".") || net.ParseIP(d) != nil {
		return false
	}
	for _, r := range d {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-'
		if !ok {
			return false
		}
	}
	if strings.HasPrefix(d, "-") || strings.HasSuffix(d, "-") || strings.Contains(d, "..") {
		return false
	}
	badSuffixes := []string{
		".local", ".localhost", ".internal", ".arpa", ".lan", ".home",
		".example", ".invalid", ".test", "example.com", "example.org", "example.net",
	}
	for _, s := range badSuffixes {
		if d == s || strings.HasSuffix(d, s) {
			return false
		}
	}
	badSubstrs := []string{
		"plesk", "cpanel", "vesta", "ispmanager", "directadmin", "webmin",
		"traefik", "kubernetes", "localhost", "default", "ubuntu", "debian",
		"centos", "invalid", "unconfigured", "selfsigned", "panel.", "vps.", "server.",
	}
	for _, sub := range badSubstrs {
		if strings.Contains(d, sub) {
			return false
		}
	}
	parts := strings.Split(d, ".")
	if len(parts) < 2 || len(parts) > 4 || len(parts[len(parts)-1]) < 2 {
		return false
	}
	return true
}

func generateSpiralIPs(self net.IP, maxCount int) []net.IP {
	v4 := self.To4()
	if v4 == nil {
		return nil
	}
	selfU32 := binary.BigEndian.Uint32(v4)
	base24 := selfU32 &^ 0xFF
	base22 := selfU32 &^ 0x3FF

	seen := make(map[uint32]bool, maxCount+4)
	seen[selfU32] = true
	out := make([]net.IP, 0, maxCount)

	tryAdd := func(u uint32) bool {
		if len(out) >= maxCount {
			return false
		}
		lastOctet := u & 0xFF
		if lastOctet == 0 || lastOctet == 255 || seen[u] {
			return true
		}
		seen[u] = true
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], u)
		ip := net.IPv4(b[0], b[1], b[2], b[3])
		if isBlockedIP(ip) {
			return true
		}
		out = append(out, ip)
		return len(out) < maxCount
	}

	for delta := uint32(1); delta < 256 && len(out) < maxCount; delta++ {
		if selfU32+delta < base24+255 {
			if !tryAdd(selfU32 + delta) {
				break
			}
		}
		if selfU32 >= base24+delta {
			if !tryAdd(selfU32 - delta) {
				break
			}
		}
	}

	for delta := uint32(1); delta < 1024 && len(out) < maxCount; delta++ {
		if selfU32+delta < base22+1024 {
			if !tryAdd(selfU32 + delta) {
				break
			}
		}
		if selfU32 >= base22+delta {
			if !tryAdd(selfU32 - delta) {
				break
			}
		}
	}
	return out
}

func sameSlash16(a, b net.IP) bool {
	a4, b4 := a.To4(), b.To4()
	if a4 == nil || b4 == nil {
		return false
	}
	return a4[0] == b4[0] && a4[1] == b4[1]
}

func sameSlash24(a, b net.IP) bool {
	a4, b4 := a.To4(), b.To4()
	if a4 == nil || b4 == nil {
		return false
	}
	return a4[0] == b4[0] && a4[1] == b4[1] && a4[2] == b4[2]
}

func probeNeighborCandidate(ctx context.Context, selfIP, targetIP net.IP) (mirrorCandidate, bool) {
	dialer := &net.Dialer{Timeout: 450 * time.Millisecond}
	raw, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(targetIP.String(), "443"))
	if err != nil {
		return mirrorCandidate{}, false
	}
	_ = raw.SetDeadline(time.Now().Add(700 * time.Millisecond))

	probeTLS := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err := probeTLS.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return mirrorCandidate{}, false
	}
	cs := probeTLS.ConnectionState()
	_ = probeTLS.Close()
	if cs.Version != tls.VersionTLS13 || len(cs.PeerCertificates) == 0 {
		return mirrorCandidate{}, false
	}

	leaf := cs.PeerCertificates[0]
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return mirrorCandidate{}, false
	}

	var domain string
	for _, name := range leaf.DNSNames {
		if isGoodMirrorDomain(name) {
			domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
			break
		}
	}
	if domain == "" {
		return mirrorCandidate{}, false
	}

	dnsCtx, dnsCancel := context.WithTimeout(ctx, 900*time.Millisecond)
	ips, lerr := net.DefaultResolver.LookupIP(dnsCtx, "ip4", domain)
	dnsCancel()
	if lerr != nil || len(ips) == 0 {
		return mirrorCandidate{}, false
	}
	inSameNet := false
	for _, rip := range ips {
		if rip.Equal(targetIP) || sameSlash16(selfIP, rip) {
			inSameNet = true
			break
		}
	}
	if !inSameNet {
		return mirrorCandidate{}, false
	}

	start := time.Now()
	vRaw, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(domain, "443"))
	if err != nil {
		return mirrorCandidate{}, false
	}
	_ = vRaw.SetDeadline(time.Now().Add(1100 * time.Millisecond))
	vTLS := tls.Client(vRaw, &tls.Config{
		ServerName: domain,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
	})
	if err := vTLS.HandshakeContext(ctx); err != nil {
		_ = vRaw.Close()
		return mirrorCandidate{}, false
	}
	vcs := vTLS.ConnectionState()
	rtt := time.Since(start)
	_ = vTLS.Close()
	if vcs.Version != tls.VersionTLS13 {
		return mirrorCandidate{}, false
	}

	return mirrorCandidate{
		domain:      domain,
		sameSlash24: sameSlash24(selfIP, targetIP),
		hasH2:       vcs.NegotiatedProtocol == "h2",
		rtt:         rtt,
	}, true
}

func findNeighborMirrors(hintIP string, maxRes int) []string {
	if maxRes <= 0 {
		maxRes = 10
	}
	selfIP := detectPublicIPv4(hintIP)
	if selfIP == nil {
		return nil
	}
	targets := generateSpiralIPs(selfIP, 1020)
	if len(targets) == 0 {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 7500*time.Millisecond)
	defer cancel()

	jobs := make(chan net.IP, 256)
	var mu sync.Mutex
	var found []mirrorCandidate
	seenDom := make(map[string]bool)
	var goodCnt atomic.Int32
	limit := int32(maxRes)

	const workers = 96
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil || goodCnt.Load() >= limit {
					return
				}
				cand, ok := probeNeighborCandidate(ctx, selfIP, ip)
				if !ok {
					continue
				}
				mu.Lock()
				if !seenDom[cand.domain] {
					seenDom[cand.domain] = true
					found = append(found, cand)
					if goodCnt.Add(1) >= limit {
						cancel()
					}
				}
				mu.Unlock()
			}
		}()
	}

	for _, ip := range targets {
		select {
		case <-ctx.Done():
			break
		case jobs <- ip:
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(jobs)
	wg.Wait()

	if len(found) == 0 {
		return nil
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].sameSlash24 != found[j].sameSlash24 {
			return found[i].sameSlash24
		}
		if found[i].hasH2 != found[j].hasH2 {
			return found[i].hasH2
		}
		return found[i].rtt < found[j].rtt
	})
	if len(found) > maxRes {
		found = found[:maxRes]
	}
	out := make([]string, 0, len(found))
	for _, c := range found {
		out = append(out, c.domain)
	}
	return out
}
