package lves

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	Version     = "1.2.0-SK"
	maxDNSCache = 4096
	maxIPMap    = 8192

	dnsTypeA     = 1
	dnsTypeAAAA  = 28
	dnsTypeHTTPS = 65
)

var ErrVPNInactive = errors.New("vpn inactive")

var DefaultDoH = []string{
	"https://dns.google/resolve",
	"https://cloudflare-dns.com/dns-query",
	"https://dns.quad9.net:5053/dns-query",
}

var bootstrapDoH = map[string]string{
	"dns.google":         "8.8.8.8",
	"cloudflare-dns.com": "1.1.1.1",
	"dns.quad9.net":      "9.9.9.9",
}

var directRUDNS = []string{"77.88.8.8:53", "77.88.8.1:53", "1.1.1.1:53"}

type dnsCacheEntry struct {
	ip        string
	expiresAt time.Time
}

type Resolver struct {
	urls          []string
	client        *http.Client
	udpDialer     *net.Dialer
	isDirectHost  func(host string) bool
	dialTunnelUDP func(target string) (net.Conn, error)
	bypassHost    string
	mu            sync.RWMutex
	cache         map[string]dnsCacheEntry
	ipToHost      map[string]string

	dnsMuxMu   sync.Mutex
	dnsWriteMu sync.Mutex
	dnsMuxConn net.Conn
	dnsNextID  uint16
	dnsWaiters map[uint16]chan []byte
}

func NewResolver(urls []string) *Resolver {
	clean := cleanURLs(urls)
	if len(clean) == 0 {
		clean = DefaultDoH
	}
	r := &Resolver{
		urls:      clean,
		udpDialer: &net.Dialer{Timeout: 2 * time.Second},
		cache:     make(map[string]dnsCacheEntry),
		ipToHost:  make(map[string]string),
	}
	r.SetDirectDialer(&net.Dialer{Timeout: 2 * time.Second})
	return r
}

func (r *Resolver) SetSplitHooks(isDirect func(host string) bool, dialTunnelUDP func(target string) (net.Conn, error)) {
	r.mu.Lock()
	r.isDirectHost = isDirect
	r.dialTunnelUDP = dialTunnelUDP
	r.mu.Unlock()
	r.CloseTunnel()
}

func (r *Resolver) CloseTunnel() {
	r.dnsMuxMu.Lock()
	c := r.dnsMuxConn
	r.dnsMuxConn = nil
	waiters := r.dnsWaiters
	r.dnsWaiters = nil
	r.dnsMuxMu.Unlock()

	if c != nil {
		_ = c.Close()
	}
	for _, ch := range waiters {
		close(ch)
	}
}

func (r *Resolver) SetBypassHost(host string) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	r.mu.Lock()
	r.bypassHost = h
	r.mu.Unlock()
}

func (r *Resolver) SetDirectUDPDialer(d *net.Dialer) {
	r.mu.Lock()
	if d != nil {
		r.udpDialer = d
	} else {
		r.udpDialer = &net.Dialer{Timeout: 2 * time.Second}
	}
	r.mu.Unlock()
}

func (r *Resolver) SetDirectDialer(d *net.Dialer) {
	if d == nil {
		d = &net.Dialer{Timeout: 2 * time.Second}
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err == nil {
				if ip, ok := bootstrapDoH[strings.ToLower(host)]; ok {
					return d.DialContext(ctx, "tcp4", net.JoinHostPort(ip, port))
				}
			}
			return d.DialContext(ctx, "tcp4", addr)
		},
	}
	r.mu.Lock()
	r.client = &http.Client{
		Timeout:   2000 * time.Millisecond,
		Transport: tr,
	}
	r.mu.Unlock()
}

func cleanURLs(in []string) []string {
	var out []string
	for _, u := range in {
		if t := strings.TrimSpace(u); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (r *Resolver) UpdateURLs(urls []string) {
	clean := cleanURLs(urls)
	if len(clean) == 0 {
		clean = DefaultDoH
	}
	r.mu.Lock()
	r.urls = clean
	r.cache = make(map[string]dnsCacheEntry)
	r.mu.Unlock()
}

func (r *Resolver) ClearCache() {
	r.mu.Lock()
	r.cache = make(map[string]dnsCacheEntry)
	r.ipToHost = make(map[string]string)
	r.mu.Unlock()
	r.CloseTunnel()
}

func (r *Resolver) LookupHostByIP(ip string) string {
	r.mu.RLock()
	h := r.ipToHost[ip]
	r.mu.RUnlock()
	return h
}

func (r *Resolver) remember(host string, ips []string) {
	if len(ips) == 0 {
		return
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	now := time.Now()
	r.mu.Lock()
	if len(r.cache) >= maxDNSCache {
		for k, v := range r.cache {
			if now.After(v.expiresAt) {
				delete(r.cache, k)
			}
		}
		if len(r.cache) >= maxDNSCache {
			r.cache = make(map[string]dnsCacheEntry)
		}
	}
	if len(r.ipToHost) >= maxIPMap {
		r.ipToHost = make(map[string]string)
	}
	r.cache[host] = dnsCacheEntry{
		ip:        ips[0],
		expiresAt: now.Add(15 * time.Minute),
	}
	for _, ip := range ips {
		r.ipToHost[ip] = host
	}
	r.mu.Unlock()
}

func isVPNInactiveErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrVPNInactive) || strings.Contains(strings.ToLower(err.Error()), "vpn inactive")
}

func (r *Resolver) dropDNSTunnel(c net.Conn) {
	r.dnsMuxMu.Lock()
	if r.dnsMuxConn != c {
		r.dnsMuxMu.Unlock()
		return
	}
	r.dnsMuxConn = nil
	waiters := r.dnsWaiters
	r.dnsWaiters = nil
	r.dnsMuxMu.Unlock()

	if c != nil {
		_ = c.Close()
	}
	for _, ch := range waiters {
		close(ch)
	}
}

func (r *Resolver) dnsReadLoop(c net.Conn) {
	defer r.dropDNSTunnel(c)
	var lenBuf [2]byte
	for {
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			return
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if respLen < 12 || respLen > 4096 {
			return
		}
		resp := make([]byte, respLen)
		if _, err := io.ReadFull(c, resp); err != nil {
			return
		}
		txID := binary.BigEndian.Uint16(resp[0:2])
		r.dnsMuxMu.Lock()
		var ch chan []byte
		if r.dnsMuxConn == c && r.dnsWaiters != nil {
			ch = r.dnsWaiters[txID]
			delete(r.dnsWaiters, txID)
		}
		r.dnsMuxMu.Unlock()
		if ch != nil {
			select {
			case ch <- resp:
			default:
			}
		}
	}
}

func (r *Resolver) getOrDialDNSTunnel(dialFn func(string) (net.Conn, error), resolverAddr string) (conn net.Conn, reused bool, tunnelActive bool) {
	r.dnsMuxMu.Lock()
	if r.dnsMuxConn != nil {
		c := r.dnsMuxConn
		r.dnsMuxMu.Unlock()
		return c, true, true
	}
	r.dnsMuxMu.Unlock()

	c, err := dialFn(resolverAddr)
	if err != nil {
		if isVPNInactiveErr(err) {
			return nil, false, false
		}
		return nil, false, true
	}

	r.dnsMuxMu.Lock()
	if r.dnsMuxConn != nil {
		existing := r.dnsMuxConn
		r.dnsMuxMu.Unlock()
		_ = c.Close()
		return existing, true, true
	}
	r.dnsMuxConn = c
	r.dnsWaiters = make(map[uint16]chan []byte, 32)
	r.dnsMuxMu.Unlock()

	go r.dnsReadLoop(c)
	return c, false, true
}

func (r *Resolver) queryTunnelDNSRaw(query []byte) ([]byte, bool) {
	if len(query) < 12 {
		return nil, false
	}
	r.mu.RLock()
	dialFn := r.dialTunnelUDP
	r.mu.RUnlock()
	if dialFn == nil {
		return nil, false
	}

	tunnelActive := false
	resolvers := []string{"udp://1.1.1.1:53", "udp://8.8.8.8:53"}
	for attempt := 0; attempt < 2; attempt++ {
		resolverAddr := resolvers[attempt%len(resolvers)]
		conn, _, active := r.getOrDialDNSTunnel(dialFn, resolverAddr)
		if !active {
			return nil, false
		}
		tunnelActive = true
		if conn == nil {
			continue
		}

		ch := make(chan []byte, 1)
		var txID uint16
		r.dnsMuxMu.Lock()
		if r.dnsMuxConn != conn || r.dnsWaiters == nil {
			r.dnsMuxMu.Unlock()
			continue
		}
		for i := 0; i < 65535; i++ {
			r.dnsNextID++
			if r.dnsNextID == 0 {
				r.dnsNextID = 1
			}
			if _, used := r.dnsWaiters[r.dnsNextID]; !used {
				txID = r.dnsNextID
				r.dnsWaiters[txID] = ch
				break
			}
		}
		r.dnsMuxMu.Unlock()
		if txID == 0 {
			return nil, true
		}

		pkt := make([]byte, 2+len(query))
		binary.BigEndian.PutUint16(pkt[:2], uint16(len(query)))
		copy(pkt[2:], query)
		binary.BigEndian.PutUint16(pkt[2:4], txID)

		r.dnsWriteMu.Lock()
		_, werr := conn.Write(pkt)
		r.dnsWriteMu.Unlock()
		if werr != nil {
			r.dropDNSTunnel(conn)
			continue
		}

		timer := time.NewTimer(2500 * time.Millisecond)
		select {
		case resp, ok := <-ch:
			timer.Stop()
			if ok && len(resp) >= 12 {
				resp[0] = query[0]
				resp[1] = query[1]
				return resp, true
			}
		case <-timer.C:
			r.dnsMuxMu.Lock()
			if r.dnsMuxConn == conn && r.dnsWaiters != nil {
				delete(r.dnsWaiters, txID)
			}
			r.dnsMuxMu.Unlock()
			r.dropDNSTunnel(conn)
		}
	}
	return nil, tunnelActive
}

func (r *Resolver) queryDirectUDPRaw(query []byte) []byte {
	r.mu.RLock()
	ud := r.udpDialer
	r.mu.RUnlock()
	if ud == nil {
		return nil
	}
	for _, srv := range directRUDNS {
		conn, err := ud.Dial("udp4", srv)
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		if _, err := conn.Write(query); err != nil {
			_ = conn.Close()
			continue
		}
		buf := make([]byte, 1500)
		n, err := conn.Read(buf)
		_ = conn.Close()
		if err == nil && n >= 12 && (len(query) < 2 || (buf[0] == query[0] && buf[1] == query[1])) {
			return buf[:n]
		}
	}
	return nil
}

func (r *Resolver) resolveViaDoH(host string, storeCache bool) string {
	r.mu.RLock()
	endpoints := append([]string(nil), r.urls...)
	cl := r.client
	r.mu.RUnlock()

	for _, ep := range endpoints {
		if ip := r.queryOneDoH(cl, ep, host); ip != "" {
			if storeCache {
				r.remember(host, []string{ip})
			}
			return ip
		}
	}
	return ""
}

func (r *Resolver) ResolveDirectIP(host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if ip, ok := bootstrapDoH[host]; ok {
		return ip
	}

	q := buildSimpleAQuery(host)
	if resp := r.queryDirectUDPRaw(q); len(resp) >= 12 {
		if ips := extractARecords(resp); len(ips) > 0 {
			return ips[0]
		}
	}
	return r.resolveViaDoH(host, false)
}

func (r *Resolver) ResolveIP(host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if ip, ok := bootstrapDoH[host]; ok {
		return ip
	}

	r.mu.RLock()
	ent, ok := r.cache[host]
	isDirFn := r.isDirectHost
	bypassH := r.bypassHost
	r.mu.RUnlock()
	if ok && time.Now().Before(ent.expiresAt) {
		return ent.ip
	}

	isDirect := (bypassH != "" && host == bypassH) || (isDirFn != nil && isDirFn(host))

	if isDirect {
		q := buildSimpleAQuery(host)
		if resp := r.queryDirectUDPRaw(q); len(resp) >= 12 {
			if ips := extractARecords(resp); len(ips) > 0 {
				r.remember(host, ips)
				return ips[0]
			}
		}
		return r.resolveViaDoH(host, true)
	}

	q := buildSimpleAQuery(host)
	resp, tunnelActive := r.queryTunnelDNSRaw(q)
	if len(resp) >= 12 {
		if ips := extractARecords(resp); len(ips) > 0 {
			r.remember(host, ips)
			return ips[0]
		}
	}
	if tunnelActive {
		return ""
	}
	return r.resolveViaDoH(host, true)
}

func (r *Resolver) queryOneDoH(cl *http.Client, endpoint, host string) string {
	reqURL := endpoint + "?name=" + url.QueryEscape(host) + "&type=A"
	req, err := http.NewRequest("GET", reqURL, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Accept", "application/dns-json")

	resp, err := cl.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()

	var parsed struct {
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return ""
	}

	for _, ans := range parsed.Answer {
		if ans.Type == dnsTypeA && net.ParseIP(ans.Data) != nil {
			return ans.Data
		}
	}
	return ""
}

func buildAReply(query []byte, endIdx int, ip net.IP) []byte {
	resp := make([]byte, 0, endIdx+16)
	resp = append(resp, query[:2]...)
	resp = append(resp, 0x81, 0x80)
	resp = append(resp, 0x00, 0x01)
	resp = append(resp, 0x00, 0x01)
	resp = append(resp, 0x00, 0x00, 0x00, 0x00)
	resp = append(resp, query[12:endIdx]...)
	resp = append(resp, 0xC0, 0x0C)
	resp = append(resp, 0x00, 0x01, 0x00, 0x01)
	resp = append(resp, 0x00, 0x00, 0x00, 0x3C)
	resp = append(resp, 0x00, 0x04)
	resp = append(resp, ip[0], ip[1], ip[2], ip[3])
	return resp
}

func (r *Resolver) HandleRawDNS(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	qName, qType, endIdx := parseDNSQuestion(query)
	if qName == "" {
		return buildEmptyDNSReply(query, 12, 3)
	}
	if qType == dnsTypeAAAA || qType == dnsTypeHTTPS {
		return buildEmptyDNSReply(query, endIdx, 0)
	}

	qNameLow := strings.ToLower(strings.TrimSuffix(qName, "."))

	r.mu.RLock()
	ent, hasCached := r.cache[qNameLow]
	isDirFn := r.isDirectHost
	bypassH := r.bypassHost
	r.mu.RUnlock()

	if qType == dnsTypeA && hasCached && time.Now().Before(ent.expiresAt) {
		if ip := net.ParseIP(ent.ip).To4(); ip != nil {
			return buildAReply(query, endIdx, ip)
		}
	}

	isDirect := (bypassH != "" && qNameLow == bypassH) || (isDirFn != nil && isDirFn(qNameLow))

	if isDirect {
		if resp := r.queryDirectUDPRaw(query); len(resp) >= 12 {
			if qType == dnsTypeA {
				if ips := extractARecords(resp); len(ips) > 0 {
					r.remember(qNameLow, ips)
				}
			}
			return resp
		}
		if qType == dnsTypeA {
			if ip := net.ParseIP(r.resolveViaDoH(qNameLow, true)).To4(); ip != nil {
				return buildAReply(query, endIdx, ip)
			}
		}
		return buildEmptyDNSReply(query, endIdx, 2)
	}

	resp, tunnelActive := r.queryTunnelDNSRaw(query)
	if len(resp) >= 12 {
		if qType == dnsTypeA {
			if ips := extractARecords(resp); len(ips) > 0 {
				r.remember(qNameLow, ips)
			}
		}
		return resp
	}

	if tunnelActive {
		return buildEmptyDNSReply(query, endIdx, 2)
	}

	if qType == dnsTypeA {
		if ip := net.ParseIP(r.resolveViaDoH(qNameLow, true)).To4(); ip != nil {
			return buildAReply(query, endIdx, ip)
		}
	} else if directResp := r.queryDirectUDPRaw(query); len(directResp) >= 12 {
		return directResp
	}
	return buildEmptyDNSReply(query, endIdx, 2)
}

func buildSimpleAQuery(host string) []byte {
	return buildSimpleQuery(host, dnsTypeA)
}

func buildSimpleQuery(host string, qType uint16) []byte {
	var id [2]byte
	_, _ = rand.Read(id[:])
	q := []byte{id[0], id[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	for _, part := range strings.Split(host, ".") {
		if len(part) == 0 || len(part) > 63 {
			continue
		}
		q = append(q, byte(len(part)))
		q = append(q, []byte(part)...)
	}
	q = append(q, 0x00, byte(qType>>8), byte(qType), 0x00, 0x01)
	return q
}

func skipDNSName(pkt []byte, off int) (int, bool) {
	for steps := 0; steps < 64 && off < len(pkt); steps++ {
		l := int(pkt[off])
		if l == 0 {
			return off + 1, true
		}
		if l&0xC0 == 0xC0 {
			if off+2 > len(pkt) {
				return 0, false
			}
			return off + 2, true
		}
		off += 1 + l
	}
	return 0, false
}

func extractARecords(pkt []byte) []string {
	if len(pkt) < 12 {
		return nil
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	off := 12

	for i := 0; i < qdCount; i++ {
		var ok bool
		off, ok = skipDNSName(pkt, off)
		if !ok || off+4 > len(pkt) {
			return nil
		}
		off += 4
	}

	var ips []string
	for i := 0; i < anCount; i++ {
		var ok bool
		off, ok = skipDNSName(pkt, off)
		if !ok || off+10 > len(pkt) {
			break
		}
		rType := binary.BigEndian.Uint16(pkt[off : off+2])
		rClass := binary.BigEndian.Uint16(pkt[off+2 : off+4])
		rdLen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10
		if off+rdLen > len(pkt) {
			break
		}
		if rType == dnsTypeA && rClass == 1 && rdLen == 4 {
			ips = append(ips, net.IP(pkt[off:off+4]).String())
		}
		off += rdLen
	}
	return ips
}

func parseDNSQuestion(pkt []byte) (string, uint16, int) {
	idx := 12
	var parts []string
	for idx < len(pkt) {
		l := int(pkt[idx])
		if l == 0 {
			idx++
			break
		}
		if l&0xC0 != 0 || idx+1+l > len(pkt) {
			return "", 0, 0
		}
		parts = append(parts, string(pkt[idx+1:idx+1+l]))
		idx += 1 + l
	}
	if idx+4 > len(pkt) {
		return "", 0, 0
	}
	qType := binary.BigEndian.Uint16(pkt[idx : idx+2])
	return strings.Join(parts, "."), qType, idx + 4
}

func buildEmptyDNSReply(query []byte, endIdx int, rcode byte) []byte {
	if endIdx < 12 || endIdx > len(query) {
		endIdx = len(query)
	}
	resp := make([]byte, endIdx)
	copy(resp, query[:endIdx])
	resp[2] = 0x81
	resp[3] = 0x80 | (rcode & 0x0F)
	if endIdx == 12 {
		resp[4], resp[5] = 0, 0
	}
	resp[6], resp[7] = 0, 0
	resp[8], resp[9] = 0, 0
	resp[10], resp[11] = 0, 0
	return resp
}
