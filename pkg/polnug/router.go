package polnug

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"kexe-client/pkg/lves"
)

const Version = "1.1.0"

var sharedCDNDomains = map[string]bool{
	"cloudfront.net":        true,
	"akamaized.net":         true,
	"akamaihd.net":          true,
	"fastly.net":            true,
	"cloudflare.net":        true,
	"amazonaws.com":         true,
	"googleapis.com":        true,
	"googleusercontent.com": true,
	"azureedge.net":         true,
	"edgesuite.net":         true,
	"github.io":             true,
	"githubusercontent.com": true,
	"pages.dev":             true,
	"workers.dev":           true,
	"vercel.app":            true,
	"netlify.app":           true,
}

type cacheEntry struct {
	direct    bool
	expiresAt time.Time
}

type inflightCall struct {
	done   chan struct{}
	direct bool
}

type probeOutcome int

const (
	probeOK probeOutcome = iota
	probeBlocked
	probeHTTP403
	probeTimeout
)

type ruleSet struct {
	domains []string
	cidrs   []*net.IPNet
	ips     map[string]bool
}

func compileRuleSet(list []string) ruleSet {
	rs := ruleSet{
		ips: make(map[string]bool),
	}
	for _, raw := range list {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if _, ipNet, err := net.ParseCIDR(s); err == nil {
				rs.cidrs = append(rs.cidrs, ipNet)
				continue
			}
		}
		if ip := net.ParseIP(s); ip != nil {
			rs.ips[ip.String()] = true
			continue
		}
		rs.domains = append(rs.domains, s)
	}
	return rs
}

func (rs *ruleSet) match(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		if rs.ips[ip.String()] {
			return true
		}
		for _, ipNet := range rs.cidrs {
			if ipNet.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, s := range rs.domains {
		if strings.HasPrefix(s, ".") {
			if strings.HasSuffix(host, s) {
				return true
			}
		} else {
			if host == s || strings.HasSuffix(host, "."+s) {
				return true
			}
		}
	}
	return false
}

type LogCallback func(target, reason string, direct bool)

type Router struct {
	dns           *lves.Resolver
	directDialer  *net.Dialer
	forceDirect   []string
	forceVPN      []string
	directRules   ruleSet
	vpnRules      ruleSet
	lvesPlus      bool
	fingerprint   string
	onLog         LogCallback
	mu            sync.RWMutex
	cache         map[string]cacheEntry
	timeoutStreak map[string]int
	zoneBlocks    map[string]int
	zoneCache     map[string]time.Time
	inflight      map[string]*inflightCall
	lastDirectOK  atomic.Int64
	netGraceUntil atomic.Int64
}

func NewRouter(dns *lves.Resolver, forceDirect, forceVPN []string, lvesPlus bool) *Router {
	return &Router{
		dns:           dns,
		directDialer:  &net.Dialer{Timeout: 1500 * time.Millisecond},
		forceDirect:   forceDirect,
		forceVPN:      forceVPN,
		directRules:   compileRuleSet(forceDirect),
		vpnRules:      compileRuleSet(forceVPN),
		lvesPlus:      lvesPlus,
		cache:         make(map[string]cacheEntry),
		timeoutStreak: make(map[string]int),
		zoneBlocks:    make(map[string]int),
		zoneCache:     make(map[string]time.Time),
		inflight:      make(map[string]*inflightCall),
	}
}

func (r *Router) MarkDirectOK() {
	r.lastDirectOK.Store(time.Now().Unix())
}

func (r *Router) NotifyNetworkChange(grace time.Duration) {
	r.netGraceUntil.Store(time.Now().Add(grace).Unix())
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func timeoutTTLForStreak(streak int) time.Duration {
	switch {
	case streak <= 1:
		return 3 * time.Minute
	case streak == 2:
		return 30 * time.Minute
	default:
		return 4 * time.Hour
	}
}

func (r *Router) SetDirectDialer(d *net.Dialer) {
	r.mu.Lock()
	if d != nil {
		r.directDialer = d
	} else {
		r.directDialer = &net.Dialer{Timeout: 1500 * time.Millisecond}
	}
	r.mu.Unlock()
}

func (r *Router) SetLogger(fn LogCallback) {
	r.mu.Lock()
	r.onLog = fn
	r.mu.Unlock()
}

func (r *Router) SetFingerprint(fp string) {
	r.mu.Lock()
	r.fingerprint = strings.ToLower(strings.TrimSpace(fp))
	r.mu.Unlock()
}

func probeSpecHTTP1(fp string) (utls.ClientHelloSpec, string, error) {
	id := utls.HelloFirefox_Auto
	ua := "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:136.0) Gecko/20100101 Firefox/136.0"
	if fp == "chrome" {
		id = utls.HelloChrome_Auto
		ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
	}
	spec, err := utls.UTLSIdToSpec(id)
	if err != nil {
		spec, err = utls.UTLSIdToSpec(utls.HelloChrome_Auto)
		if err != nil {
			return spec, ua, err
		}
	}
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
		}
	}
	return spec, ua, nil
}

func (r *Router) UpdateRules(forceDirect, forceVPN []string, lvesPlus bool) {
	r.mu.Lock()
	r.forceDirect = forceDirect
	r.forceVPN = forceVPN
	r.directRules = compileRuleSet(forceDirect)
	r.vpnRules = compileRuleSet(forceVPN)
	r.lvesPlus = lvesPlus
	r.cache = make(map[string]cacheEntry)
	r.timeoutStreak = make(map[string]int)
	r.zoneBlocks = make(map[string]int)
	r.zoneCache = make(map[string]time.Time)
	r.mu.Unlock()
}

func (r *Router) ClearCache() {
	r.mu.Lock()
	r.cache = make(map[string]cacheEntry)
	r.timeoutStreak = make(map[string]int)
	r.zoneBlocks = make(map[string]int)
	r.zoneCache = make(map[string]time.Time)
	r.mu.Unlock()
	if r.dns != nil {
		r.dns.ClearCache()
	}
}

func extractZoneBase(host string) string {
	if net.ParseIP(host) != nil {
		return ""
	}
	parts := strings.Split(host, ".")
	if len(parts) < 3 {
		return ""
	}
	tld := parts[len(parts)-1]
	sld := parts[len(parts)-2]
	var base string
	if len(tld) == 2 && len(sld) <= 3 {
		if len(parts) < 4 {
			return ""
		}
		base = parts[len(parts)-3] + "." + sld + "." + tld
	} else {
		base = sld + "." + tld
	}
	if sharedCDNDomains[base] {
		return ""
	}
	return base
}

func (r *Router) emit(target, reason string, direct bool) {
	r.mu.RLock()
	fn := r.onLog
	r.mu.RUnlock()
	if fn != nil {
		fn(target, reason, direct)
	}
}

func (r *Router) normalizeHost(host string) (string, bool) {
	host = strings.ToLower(strings.TrimSpace(host))
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() {
			return host, true
		}
		if r.dns != nil {
			if mapped := r.dns.LookupHostByIP(host); mapped != "" {
				return mapped, false
			}
		}
	}
	return host, false
}

func (r *Router) DecideUDP(target string) (bool, string) {
	rawHost, port, err := net.SplitHostPort(target)
	if err != nil {
		rawHost = target
		port = ""
	}
	if port == "3544" {
		return true, "TEREDO_DIRECT"
	}

	rawLow := strings.ToLower(strings.TrimSpace(rawHost))
	host, isLocal := r.normalizeHost(rawHost)
	if isLocal {
		return true, "LOCAL"
	}
	label := host + ":" + port

	r.mu.RLock()
	vpnMatch := r.vpnRules.match(host) || (rawLow != host && r.vpnRules.match(rawLow))
	dirMatch := r.directRules.match(host) || (rawLow != host && r.directRules.match(rawLow))
	ent443, hasCache := r.cache[host+":443"]
	r.mu.RUnlock()

	if vpnMatch {
		r.emit(label, "POLNUG_UDP_VPN", false)
		return false, "POLNUG_UDP_VPN"
	}
	if dirMatch {
		r.emit(label, "POLNUG_UDP_DIR", true)
		return true, "POLNUG_UDP_DIR"
	}
	if hasCache && time.Now().Before(ent443.expiresAt) {
		if ent443.direct {
			r.emit(label, "LVES+ UDP_DIR", true)
			return true, "LVES+ UDP_DIR"
		}
		r.emit(label, "LVES+ UDP_VPN", false)
		return false, "LVES+ UDP_VPN"
	}

	r.emit(label, "UDP_MASS", false)
	return false, "UDP_MASS"
}

func (r *Router) Decide(target string) (bool, string) {
	rawHost, port, err := net.SplitHostPort(target)
	if err != nil {
		rawHost = target
		port = "443"
	}

	rawLow := strings.ToLower(strings.TrimSpace(rawHost))
	host, isLocal := r.normalizeHost(rawHost)
	if isLocal {
		return true, "LOCAL"
	}
	cacheKey := host + ":" + port

	r.mu.RLock()
	vpnMatch := r.vpnRules.match(host) || (rawLow != host && r.vpnRules.match(rawLow))
	dirMatch := r.directRules.match(host) || (rawLow != host && r.directRules.match(rawLow))
	lp := r.lvesPlus
	r.mu.RUnlock()

	if vpnMatch {
		r.emit(cacheKey, "POLNUG_VPN", false)
		return false, "POLNUG_VPN"
	}
	if dirMatch {
		r.emit(cacheKey, "POLNUG_DIRECT", true)
		return true, "POLNUG_DIRECT"
	}
	if !lp {
		r.emit(cacheKey, "DEFAULT_MASS", false)
		return false, "DEFAULT_MASS"
	}

	zoneBase := ""
	if port == "443" {
		zoneBase = extractZoneBase(host)
	}

	now := time.Now()
	r.mu.RLock()
	ent, ok := r.cache[cacheKey]
	zoneExp, hasZone := time.Time{}, false
	if zoneBase != "" {
		zoneExp, hasZone = r.zoneCache[zoneBase]
	}
	r.mu.RUnlock()
	if ok && now.Before(ent.expiresAt) {
		if ent.direct {
			r.emit(cacheKey, "LVES+ CACHE", true)
			return true, "LVES+ CACHE"
		}
		r.emit(cacheKey, "LVES+ CACHE", false)
		return false, "LVES+ CACHE"
	}
	if hasZone && now.Before(zoneExp) {
		r.emit(cacheKey, "LVES+ ZONE", false)
		return false, "LVES+ ZONE"
	}

	r.mu.Lock()
	if ent, ok := r.cache[cacheKey]; ok && time.Now().Before(ent.expiresAt) {
		r.mu.Unlock()
		if ent.direct {
			r.emit(cacheKey, "LVES+ CACHE", true)
			return true, "LVES+ CACHE"
		}
		r.emit(cacheKey, "LVES+ CACHE", false)
		return false, "LVES+ CACHE"
	}
	if zoneBase != "" {
		if zexp, ok := r.zoneCache[zoneBase]; ok && time.Now().Before(zexp) {
			r.mu.Unlock()
			r.emit(cacheKey, "LVES+ ZONE", false)
			return false, "LVES+ ZONE"
		}
	}
	if call, waiting := r.inflight[cacheKey]; waiting {
		r.mu.Unlock()
		<-call.done
		if call.direct {
			r.emit(cacheKey, "LVES+ CACHE", true)
			return true, "LVES+ CACHE"
		}
		r.emit(cacheKey, "LVES+ CACHE", false)
		return false, "LVES+ CACHE"
	}
	call := &inflightCall{done: make(chan struct{})}
	r.inflight[cacheKey] = call
	r.mu.Unlock()

	outcome := r.probeTargetDeep(host, port)

	now = time.Now()
	inGrace := now.Unix() < r.netGraceUntil.Load()
	direct := outcome == probeOK
	var cacheTTL time.Duration
	countZone := false
	reason := "LVES+ BLOCK"

	r.mu.Lock()
	switch outcome {
	case probeOK:
		r.MarkDirectOK()
		delete(r.timeoutStreak, cacheKey)
		cacheTTL = 4 * time.Hour
		reason = "LVES+ PROBE"
	case probeBlocked:
		delete(r.timeoutStreak, cacheKey)
		reason = "LVES+ BLOCK"
		if !inGrace {
			cacheTTL = 4 * time.Hour
			countZone = true
		}
	case probeHTTP403:
		delete(r.timeoutStreak, cacheKey)
		reason = "LVES+ 403"
		if !inGrace {
			cacheTTL = 1 * time.Hour
		}
	case probeTimeout:
		reason = "LVES+ TIMEOUT"
		if !inGrace {
			if len(r.timeoutStreak) >= 4096 {
				r.timeoutStreak = make(map[string]int)
			}
			r.timeoutStreak[cacheKey]++
			streak := r.timeoutStreak[cacheKey]
			cacheTTL = timeoutTTLForStreak(streak)
			if streak >= 2 {
				countZone = true
			}
		}
	}

	if cacheTTL > 0 {
		if len(r.cache) >= 4096 {
			for k, v := range r.cache {
				if now.After(v.expiresAt) {
					delete(r.cache, k)
				}
			}
			if len(r.cache) >= 4096 {
				r.cache = make(map[string]cacheEntry)
			}
		}
		r.cache[cacheKey] = cacheEntry{
			direct:    direct,
			expiresAt: now.Add(cacheTTL),
		}
	}
	if countZone && zoneBase != "" {
		if len(r.zoneBlocks) >= 4096 {
			r.zoneBlocks = make(map[string]int)
		}
		if len(r.zoneCache) >= 4096 {
			r.zoneCache = make(map[string]time.Time)
		}
		r.zoneBlocks[zoneBase]++
		if r.zoneBlocks[zoneBase] >= 2 {
			r.zoneCache[zoneBase] = now.Add(4 * time.Hour)
		}
	}
	call.direct = direct
	delete(r.inflight, cacheKey)
	close(call.done)
	r.mu.Unlock()

	r.emit(cacheKey, reason, direct)
	return direct, reason
}

func parseHTTPMeta(headerBlock []byte) (statusCode int, contentLen int, hasContentLen bool, isChunked bool) {
	lines := strings.Split(string(headerBlock), "\r\n")
	if len(lines) > 0 {
		parts := strings.SplitN(lines[0], " ", 3)
		if len(parts) >= 2 {
			statusCode, _ = strconv.Atoi(parts[1])
		}
	}
	for _, line := range lines[1:] {
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:idx]))
		v := strings.ToLower(strings.TrimSpace(line[idx+1:]))
		switch k {
		case "content-length":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				contentLen = n
				hasContentLen = true
			}
		case "transfer-encoding":
			if strings.Contains(v, "chunked") {
				isChunked = true
			}
		}
	}
	return
}

func (r *Router) probeTargetDeep(host, port string) probeOutcome {
	dialHost := host
	isDomain := net.ParseIP(host) == nil
	if isDomain && r.dns != nil {
		if resolved := r.dns.ResolveDirectIP(host); resolved != "" {
			if rip := net.ParseIP(resolved); rip != nil && (rip.IsLoopback() || rip.IsPrivate() || rip.IsUnspecified()) {
				return probeBlocked
			}
			dialHost = resolved
		}
	}

	r.mu.RLock()
	dialer := r.directDialer
	fp := r.fingerprint
	r.mu.RUnlock()

	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()

	rawConn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(dialHost, port))
	if err != nil {
		if isTimeoutErr(err) {
			return probeTimeout
		}
		return probeBlocked
	}
	defer rawConn.Close()

	if port != "443" && port != "80" {
		return probeOK
	}

	ua := "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:136.0) Gecko/20100101 Firefox/136.0"
	var probeConn net.Conn = rawConn
	if port == "443" {
		_ = rawConn.SetDeadline(time.Now().Add(1400 * time.Millisecond))
		spec, pickedUA, specErr := probeSpecHTTP1(fp)
		ua = pickedUA
		var uConn *utls.UConn
		if specErr == nil {
			uConn = utls.UClient(rawConn, &utls.Config{
				ServerName:         host,
				InsecureSkipVerify: !isDomain,
			}, utls.HelloCustom)
			if err := uConn.ApplyPreset(&spec); err != nil {
				return probeBlocked
			}
		} else {
			uConn = utls.UClient(rawConn, &utls.Config{
				ServerName:         host,
				InsecureSkipVerify: !isDomain,
				NextProtos:         []string{"http/1.1"},
			}, utls.HelloGolang)
		}
		if err := uConn.Handshake(); err != nil {
			if isTimeoutErr(err) {
				return probeTimeout
			}
			return probeBlocked
		}
		probeConn = uConn
	}

	_ = rawConn.SetDeadline(time.Now().Add(2000 * time.Millisecond))

	req := fmt.Sprintf(
		"GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: text/html,application/xhtml+xml,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
		host, ua,
	)
	if _, err := probeConn.Write([]byte(req)); err != nil {
		if isTimeoutErr(err) {
			return probeTimeout
		}
		return probeBlocked
	}

	buf := make([]byte, 4096)
	acc := make([]byte, 0, 24576)
	parsedHdr := false
	hdrEnd := -1
	statusCode := 0
	contentLen := 0
	hasContentLen := false
	isChunked := false

	for len(acc) < 20480 {
		n, readErr := probeConn.Read(buf)
		if n > 0 {
			acc = append(acc, buf[:n]...)
			if !parsedHdr {
				if idx := bytes.Index(acc, []byte("\r\n\r\n")); idx != -1 {
					if !bytes.HasPrefix(acc, []byte("HTTP/")) {
						return probeBlocked
					}
					hdrEnd = idx + 4
					statusCode, contentLen, hasContentLen, isChunked = parseHTTPMeta(acc[:idx])
					parsedHdr = true
				}
			}
			if parsedHdr {
				bodyLen := len(acc) - hdrEnd
				if statusCode == 451 {
					return probeBlocked
				}
				if statusCode == 403 {
					return probeHTTP403
				}
				if statusCode == 204 || statusCode == 304 {
					return probeOK
				}
				if hasContentLen && contentLen <= 20480 && bodyLen >= contentLen {
					return probeOK
				}
				if isChunked && bytes.HasSuffix(acc, []byte("0\r\n\r\n")) {
					return probeOK
				}
				if len(acc) >= 20480 {
					return probeOK
				}
			}
		}
		if readErr == io.EOF {
			if parsedHdr && len(acc) > 32 {
				return probeOK
			}
			return probeBlocked
		}
		if readErr != nil {
			if len(acc) >= 8192 {
				return probeBlocked
			}
			if isTimeoutErr(readErr) {
				return probeTimeout
			}
			return probeBlocked
		}
	}
	if parsedHdr {
		return probeOK
	}
	return probeBlocked
}

func (r *Router) IsForceDirect(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	r.mu.RLock()
	matched := r.directRules.match(host)
	r.mu.RUnlock()
	return matched
}
