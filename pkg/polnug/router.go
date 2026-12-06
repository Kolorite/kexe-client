package polnug

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"kexe-client/pkg/lves"
)

const Version = "1.0.6"

// Shared multi-tenant CDNs must never be zone-collapsed by LVES+.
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

type LogCallback func(target, reason string, direct bool)

type Router struct {
	dns          *lves.Resolver
	directDialer *net.Dialer
	forceDirect  []string
	forceVPN     []string
	lvesPlus     bool
	onLog        LogCallback
	mu           sync.RWMutex
	cache        map[string]cacheEntry
	zoneBlocks   map[string]int
	zoneCache    map[string]time.Time
	inflight     map[string]*inflightCall
}

func NewRouter(dns *lves.Resolver, forceDirect, forceVPN []string, lvesPlus bool) *Router {
	return &Router{
		dns:          dns,
		directDialer: &net.Dialer{Timeout: 1500 * time.Millisecond},
		forceDirect:  forceDirect,
		forceVPN:     forceVPN,
		lvesPlus:     lvesPlus,
		cache:        make(map[string]cacheEntry),
		zoneBlocks:   make(map[string]int),
		zoneCache:    make(map[string]time.Time),
		inflight:     make(map[string]*inflightCall),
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

func (r *Router) UpdateRules(forceDirect, forceVPN []string, lvesPlus bool) {
	r.mu.Lock()
	r.forceDirect = forceDirect
	r.forceVPN = forceVPN
	r.lvesPlus = lvesPlus
	r.cache = make(map[string]cacheEntry)
	r.zoneBlocks = make(map[string]int)
	r.zoneCache = make(map[string]time.Time)
	r.mu.Unlock()
}

func (r *Router) ClearCache() {
	r.mu.Lock()
	r.cache = make(map[string]cacheEntry)
	r.zoneBlocks = make(map[string]int)
	r.zoneCache = make(map[string]time.Time)
	r.mu.Unlock()
	if r.dns != nil {
		r.dns.ClearCache()
	}
}

func matchList(host string, list []string) bool {
	for _, s := range list {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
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

// DecideUDP routes UDP flows without TCP probing and bypasses Windows Teredo (3544).
func (r *Router) DecideUDP(target string) (bool, string) {
	rawHost, port, err := net.SplitHostPort(target)
	if err != nil {
		rawHost = target
		port = ""
	}
	if port == "3544" {
		return true, "TEREDO_DIRECT"
	}

	host, isLocal := r.normalizeHost(rawHost)
	if isLocal {
		return true, "LOCAL"
	}
	label := host + ":" + port

	r.mu.RLock()
	fd, fv := r.forceDirect, r.forceVPN
	ent443, hasCache := r.cache[host+":443"]
	r.mu.RUnlock()

	if matchList(host, fv) {
		r.emit(label, "POLNUG_UDP_VPN", false)
		return false, "POLNUG_UDP_VPN"
	}
	if matchList(host, fd) {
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

	host, isLocal := r.normalizeHost(rawHost)
	if isLocal {
		return true, "LOCAL"
	}
	cacheKey := host + ":" + port

	r.mu.RLock()
	fd, fv, lp := r.forceDirect, r.forceVPN, r.lvesPlus
	r.mu.RUnlock()

	if matchList(host, fv) {
		r.emit(cacheKey, "POLNUG_VPN", false)
		return false, "POLNUG_VPN"
	}
	if matchList(host, fd) {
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

	// Fast-path cache and zone-block lookup.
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

	// Coalesce concurrent probes for the same target.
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

	direct := r.probeTargetDeep(host, port)

	r.mu.Lock()
	if len(r.cache) >= 4096 {
		now := time.Now()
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
		expiresAt: time.Now().Add(4 * time.Hour),
	}
	if !direct && zoneBase != "" {
		r.zoneBlocks[zoneBase]++
		if r.zoneBlocks[zoneBase] >= 2 {
			r.zoneCache[zoneBase] = time.Now().Add(4 * time.Hour)
		}
	}
	call.direct = direct
	delete(r.inflight, cacheKey)
	close(call.done)
	r.mu.Unlock()

	if direct {
		r.emit(cacheKey, "LVES+ PROBE", true)
		return true, "LVES+ PROBE"
	}
	r.emit(cacheKey, "LVES+ BLOCK", false)
	return false, "LVES+ BLOCK"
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

// probeTargetDeep checks for >20 KB transfer or a complete short HTTP response.
func (r *Router) probeTargetDeep(host, port string) bool {
	dialHost := host
	if r.dns != nil {
		if resolved := r.dns.ResolveIP(host); resolved != "" {
			dialHost = resolved
		}
	}

	r.mu.RLock()
	dialer := r.directDialer
	r.mu.RUnlock()

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	if port != "443" {
		conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(dialHost, port))
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}

	// Skip certificate verification so custom/local CA sites are not misclassified as blocked.
	tlsDialer := &tls.Dialer{
		NetDialer: dialer,
		Config: &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true,
		},
	}
	conn, err := tlsDialer.DialContext(ctx, "tcp4", net.JoinHostPort(dialHost, port))
	if err != nil {
		return false
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(2200 * time.Millisecond))

	req := fmt.Sprintf(
		"GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
		host,
	)
	if _, err := conn.Write([]byte(req)); err != nil {
		return false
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
		n, readErr := conn.Read(buf)
		if n > 0 {
			acc = append(acc, buf[:n]...)
			if !parsedHdr {
				if idx := bytes.Index(acc, []byte("\r\n\r\n")); idx != -1 {
					if !bytes.HasPrefix(acc, []byte("HTTP/")) {
						return false
					}
					hdrEnd = idx + 4
					statusCode, contentLen, hasContentLen, isChunked = parseHTTPMeta(acc[:idx])
					parsedHdr = true
				}
			}
			if parsedHdr {
				bodyLen := len(acc) - hdrEnd
				if statusCode == 403 || statusCode == 451 {
					return false
				}
				if statusCode == 204 || statusCode == 304 {
					return true
				}
				if hasContentLen && contentLen <= 20480 && bodyLen >= contentLen {
					return true
				}
				if isChunked && bytes.HasSuffix(acc, []byte("0\r\n\r\n")) {
					return true
				}
				if len(acc) >= 20480 {
					return true
				}
			}
		}
		if readErr == io.EOF {
			return parsedHdr && len(acc) > 32
		}
		if readErr != nil {
			return false
		}
	}
	return parsedHdr
}

func (r *Router) IsForceDirect(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	r.mu.RLock()
	fd := r.forceDirect
	r.mu.RUnlock()
	return matchList(host, fd)
}