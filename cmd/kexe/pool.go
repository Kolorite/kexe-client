package main

import (
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kexe-client/pkg/massproto"
	"kexe-client/pkg/tunengine"
	"kexe-client/pkg/vesus"
)

type managedSplitPair struct {
	id        int
	upSC      *vesus.StealthConn
	downSC    *vesus.StealthConn
	sess      *massproto.SplitSession
	createdAt time.Time
	maxAge    time.Duration
	maxBytes  uint64
	active    atomic.Int64
}

func (mp *managedSplitPair) shouldRotate() bool {
	if mp.sess == nil || mp.sess.IsClosed() {
		return true
	}
	if time.Since(mp.createdAt) >= mp.maxAge {
		return true
	}
	if mp.upSC.BytesTransferred()+mp.downSC.BytesTransferred() >= mp.maxBytes {
		return true
	}
	return false
}

func (mp *managedSplitPair) closeAll() {
	if mp.sess != nil {
		_ = mp.sess.Close()
	}
	if mp.upSC != nil {
		_ = mp.upSC.Close()
	}
	if mp.downSC != nil {
		_ = mp.downSC.Close()
	}
}

type trackedStream struct {
	net.Conn
	mp   *managedSplitPair
	once sync.Once
}

func (ts *trackedStream) Close() error {
	ts.once.Do(func() {
		ts.mp.active.Add(-1)
	})
	return ts.Conn.Close()
}

var (
	vpnActive     atomic.Bool
	toggleMu      sync.Mutex
	tunneledCount uint64
	bypassedCount uint64
	rotationsCnt  uint64
	lastPingMs    int64

	poolMu          sync.Mutex
	slotMu          [PoolSize]sync.Mutex
	dialMu          sync.Mutex
	backoffMu       sync.Mutex
	failStreak      int
	backoffUntil    time.Time
	pool            [PoolSize]*managedSplitPair
	sessionGen      atomic.Uint64
	activeMirrorIdx atomic.Int64
	activePortIdx   atomic.Int64
	currentMirror   string
	currentEndpoint string
	rotatorStop     chan struct{}

	tunEng          *tunengine.Engine
	directDialer    *net.Dialer
	directUDPDialer *net.Dialer
)

func getOutboundDialer(targetAddr string) *net.Dialer {
	host, _, _ := net.SplitHostPort(targetAddr)
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return &net.Dialer{Timeout: 4 * time.Second}
	}
	poolMu.Lock()
	d := directDialer
	poolMu.Unlock()
	if d != nil {
		return d
	}
	return &net.Dialer{Timeout: 4 * time.Second}
}

func getOutboundUDPDialer(targetAddr string) *net.Dialer {
	host, _, _ := net.SplitHostPort(targetAddr)
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return &net.Dialer{Timeout: 4 * time.Second}
	}
	poolMu.Lock()
	d := directUDPDialer
	poolMu.Unlock()
	if d != nil {
		return d
	}
	return &net.Dialer{Timeout: 4 * time.Second}
}

func dialHalfChannel(prof Profile, role byte, pairID [16]byte) (*vesus.StealthConn, error) {
	d := getOutboundDialer(prof.Server)
	tlsConn, sessionSeed, err := vesus.DialMESSTLS(d, prof.Server, prof.SNI, prof.Fingerprint, prof.Secret)
	if err != nil {
		return nil, err
	}
	sc, err := vesus.NewStealthConn(tlsConn, prof.Secret, sessionSeed, false)
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	sc.SetPacing(prof.Pacing)
	if err := massproto.WritePairHeader(sc, role, pairID); err != nil {
		_ = sc.Close()
		return nil, err
	}
	return sc, nil
}

func parseMirrors(sni string) []string {
	parts := strings.Split(sni, ",")
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return []string{"www.asus.com", "www.amd.com", "www.yahoo.com", "www.nvidia.com", "www.samsung.com", "www.logitech.com", "www.sony.com", "www.dell.com", "www.hp.com", "www.intel.com"}
	}
	return out
}

func buildEndpoints(serverAddr, extraPorts string) []string {
	serverAddr = strings.TrimSpace(serverAddr)
	if serverAddr == "" {
		return nil
	}
	host, mainPort, err := net.SplitHostPort(serverAddr)
	if err != nil {
		return []string{serverAddr}
	}
	out := []string{net.JoinHostPort(host, mainPort)}
	seen := map[string]bool{mainPort: true}
	for _, raw := range strings.Split(extraPorts, ",") {
		p := strings.TrimSpace(raw)
		if p == "" || seen[p] {
			continue
		}
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n <= 65535 {
			seen[p] = true
			out = append(out, net.JoinHostPort(host, p))
		}
	}
	return out
}

func isTCPDialErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "dial tcp")
}

func checkBackoff() error {
	backoffMu.Lock()
	until := backoffUntil
	backoffMu.Unlock()
	if rem := time.Until(until); rem > 0 {
		sec := int(rem.Seconds()) + 1
		if getLang() == "ru" {
			return fmt.Errorf("буфер переподключения (%d с)", sec)
		}
		return fmt.Errorf("reconnect backoff (%ds)", sec)
	}
	return nil
}

func recordDialOK() {
	backoffMu.Lock()
	failStreak = 0
	backoffUntil = time.Time{}
	backoffMu.Unlock()
}

func recordDialFail() time.Duration {
	backoffMu.Lock()
	failStreak++
	var base time.Duration
	switch failStreak {
	case 1:
		base = 2 * time.Second
	case 2:
		base = 5 * time.Second
	default:
		base = 10 * time.Second
	}
	jitter := time.Duration(vesus.RandInt(1500)) * time.Millisecond
	wait := base + jitter
	backoffUntil = time.Now().Add(wait)
	backoffMu.Unlock()
	return wait
}

func dialOneSplitPairExact(slot int, prof Profile, endpoint, mirror string) (*managedSplitPair, error) {
	tryProf := prof
	tryProf.Server = endpoint
	tryProf.SNI = mirror

	var pairID [16]byte
	_, _ = rand.Read(pairID[:])

	var upSC, downSC *vesus.StealthConn
	var upErr, downErr error

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		upSC, upErr = dialHalfChannel(tryProf, massproto.RoleUplink, pairID)
	}()
	go func() {
		defer wg.Done()
		if slot > 0 {
			time.Sleep(60 * time.Millisecond)
		}
		downSC, downErr = dialHalfChannel(tryProf, massproto.RoleDownlink, pairID)
	}()
	wg.Wait()

	if upErr != nil || downErr != nil {
		if upSC != nil {
			_ = upSC.Close()
		}
		if downSC != nil {
			_ = downSC.Close()
		}
		if upErr != nil {
			return nil, upErr
		}
		return nil, downErr
	}

	upSC.StartMutualCover()
	downSC.StartMutualCover()
	sess := massproto.NewSplitSession(upSC, downSC, nil)

	if slot == 0 {
		go func(s *massproto.SplitSession) {
			if rtt, err := s.Ping(3 * time.Second); err == nil {
				atomic.StoreInt64(&lastPingMs, rtt.Milliseconds())
			}
		}(sess)
	}

	ageSec := 240 + vesus.RandInt(180)
	limitMB := uint64(45 + vesus.RandInt(35))

	return &managedSplitPair{
		id:        slot,
		upSC:      upSC,
		downSC:    downSC,
		sess:      sess,
		createdAt: time.Now(),
		maxAge:    time.Duration(ageSec) * time.Second,
		maxBytes:  limitMB * 1024 * 1024,
	}, nil
}

// dialOneSplitPair serializes dials, rotates ports/mirrors on failure, and enforces backoff.
func dialOneSplitPair(slot int, prof Profile, isInitial bool) (*managedSplitPair, string, string, error) {
	if !isInitial {
		if bErr := checkBackoff(); bErr != nil {
			return nil, "", "", bErr
		}
	}

	dialMu.Lock()
	defer dialMu.Unlock()

	if !vpnActive.Load() {
		return nil, "", "", io.ErrClosedPipe
	}
	if isInitial {
		recordDialOK()
	} else if bErr := checkBackoff(); bErr != nil {
		return nil, "", "", bErr
	}

	endpoints := buildEndpoints(prof.Server, prof.ExtraPorts)
	if len(endpoints) == 0 {
		return nil, "", "", fmt.Errorf("%s", tr("не указан адрес сервера", "server address is empty"))
	}
	mirrors := parseMirrors(prof.SNI)

	pIdx := int(activePortIdx.Load()) % len(endpoints)
	if pIdx < 0 {
		pIdx = 0
	}
	mIdx := int(activeMirrorIdx.Load()) % len(mirrors)
	if mIdx < 0 {
		mIdx = 0
	}

	maxAttempts := 4
	if total := len(endpoints) + len(mirrors); total < maxAttempts {
		maxAttempts = total
	}
	if maxAttempts < 1 {
		maxAttempts = 1
	}

	triedPortsTCPFail := make(map[int]bool)
	var lastErr error

	for attempt := 0; attempt < maxAttempts; attempt++ {
		if !vpnActive.Load() {
			return nil, "", "", io.ErrClosedPipe
		}
		endpoint := endpoints[pIdx]
		mirror := mirrors[mIdx]

		mp, err := dialOneSplitPairExact(slot, prof, endpoint, mirror)
		if err == nil {
			recordDialOK()
			activePortIdx.Store(int64(pIdx))
			activeMirrorIdx.Store(int64(mIdx))
			poolMu.Lock()
			currentEndpoint = endpoint
			currentMirror = mirror
			poolMu.Unlock()
			if attempt > 0 {
				addLog("MESS", fmt.Sprintf("Автопереключение -> %s (%s)", endpoint, mirror), "sys", false)
			}
			return mp, endpoint, mirror, nil
		}

		lastErr = err
		if isTCPDialErr(err) {
			triedPortsTCPFail[pIdx] = true
			if len(triedPortsTCPFail) < len(endpoints) && attempt+1 < maxAttempts && vpnActive.Load() {
				nextP := (pIdx + 1) % len(endpoints)
				addLog("MASS", fmt.Sprintf("Порт %s не отвечает -> пробую %s", endpoint, endpoints[nextP]), "err", false)
				pIdx = nextP
				activePortIdx.Store(int64(pIdx))
				continue
			}
			wait := recordDialFail()
			addLog("MASS", fmt.Sprintf("TCP до %s не отвечает -> пауза %.0f с", endpoint, wait.Seconds()), "err", false)
			return nil, "", "", lastErr
		}

		if attempt+1 < maxAttempts && vpnActive.Load() {
			nextM := (mIdx + 1) % len(mirrors)
			nextP := pIdx
			if len(endpoints) > 1 && attempt%2 == 1 {
				nextP = (pIdx + 1) % len(endpoints)
			}
			addLog("MESS", fmt.Sprintf("%s (%s) не ответило -> пробую %s (%s)", endpoint, mirror, endpoints[nextP], mirrors[nextM]), "err", false)
			mIdx = nextM
			pIdx = nextP
			activeMirrorIdx.Store(int64(mIdx))
			activePortIdx.Store(int64(pIdx))
		}
	}

	wait := recordDialFail()
	addLog("MASS", fmt.Sprintf("Не удалось поднять пару -> пауза %.0f с", wait.Seconds()), "err", false)
	return nil, "", "", lastErr
}

func toggleVPN() error {
	toggleMu.Lock()
	defer toggleMu.Unlock()

	if vpnActive.Load() {
		disconnectMASS()
		setErr("")
		return nil
	}
	vpnActive.Store(true)
	if err := connectMASS(); err != nil {
		vpnActive.Store(false)
		setErr(err.Error())
		return err
	}
	return nil
}

func resolveServerIPv4(serverAddr string) net.IP {
	host, _, err := net.SplitHostPort(serverAddr)
	if err != nil {
		host = serverAddr
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.To4()
	}
	if ips, err := net.LookupIP(host); err == nil {
		for _, ip := range ips {
			if v4 := ip.To4(); v4 != nil {
				return v4
			}
		}
	}
	return nil
}

func connectMASS() error {
	myGen := sessionGen.Add(1)
	prof, ok := getActiveProfile()
	if !ok || strings.TrimSpace(prof.Server) == "" {
		return fmt.Errorf("%s", tr("Нет активного сервера. Импортируй ключ mass:// или разверни сервер во вкладке Деплой.", "No active server. Import a mass:// key or deploy a VPS in the Deploy tab."))
	}
	cfgMu.RLock()
	mode := cfg.Mode
	socks := cfg.SocksAddr
	cfgMu.RUnlock()

	var physIdx uint32
	var physIP net.IP
	var physGW net.IP
	var serverIP net.IP
	var serverIPStr string

	if mode == "tun" {
		var err error
		physIdx, physIP, err = tunengine.FindPhysicalInterface()
		if err != nil {
			return err
		}
		serverIP = resolveServerIPv4(prof.Server)
		if serverIP != nil {
			serverIPStr = serverIP.String()
		}
		if gw, _, gwErr := tunengine.FindPhysicalGateway(serverIP); gwErr == nil {
			physGW = gw
		}

		bd := tunengine.NewBoundDialer(physIdx, physIP, 4*time.Second)
		bud := tunengine.NewBoundUDPDialer(physIdx, physIP, 4*time.Second)
		poolMu.Lock()
		directDialer = bd
		directUDPDialer = bud
		poolMu.Unlock()
		router.SetDirectDialer(bd)
		dnsRes.SetDirectDialer(bd)
		dnsRes.SetDirectUDPDialer(bud)
	}

	mp0, usedEndpoint, usedMirror, err := dialOneSplitPair(0, prof, true)
	if err != nil {
		cleanupTun()
		return err
	}

	poolMu.Lock()
	if pool[0] != nil {
		pool[0].closeAll()
	}
	pool[0] = mp0
	poolMu.Unlock()

	if mode == "tun" {
		eng, err := tunengine.StartWithInterface(
			physIdx, physIP, physGW, serverIP,
			func(routeTarget, rawTarget string) (net.Conn, bool, error) {
				if serverIPStr != "" {
					if h, _, _ := net.SplitHostPort(rawTarget); h == serverIPStr {
						atomic.AddUint64(&bypassedCount, 1)
						c, err := getOutboundDialer(rawTarget).Dial("tcp4", rawTarget)
						return c, true, err
					}
				}
				if !vpnActive.Load() {
					atomic.AddUint64(&bypassedCount, 1)
					c, err := getOutboundDialer(rawTarget).Dial("tcp4", rawTarget)
					return c, true, err
				}
				if h, p, err := net.SplitHostPort(rawTarget); err == nil && p == "53" {
					dnsTarget := rawTarget
					if h == tunengine.TunGateway {
						dnsTarget = "1.1.1.1:53"
					}
					atomic.AddUint64(&tunneledCount, 1)
					addLog("SK_DNS_TCP", dnsTarget, "mass", false)
					c, err := getStream(dnsTarget)
					return c, false, err
				}
				isDirect, _ := router.Decide(routeTarget)
				if isDirect || !vpnActive.Load() {
					atomic.AddUint64(&bypassedCount, 1)
					c, err := getOutboundDialer(rawTarget).Dial("tcp4", rawTarget)
					return c, true, err
				}
				atomic.AddUint64(&tunneledCount, 1)
				c, err := getStream(routeTarget)
				return c, false, err
			},
			func(dstAddr string) (net.Conn, bool, error) {
				if serverIPStr != "" {
					if h, _, _ := net.SplitHostPort(dstAddr); h == serverIPStr {
						atomic.AddUint64(&bypassedCount, 1)
						c, err := getOutboundUDPDialer(dstAddr).Dial("udp4", dstAddr)
						return c, true, err
					}
				}
				if !vpnActive.Load() {
					atomic.AddUint64(&bypassedCount, 1)
					c, err := getOutboundUDPDialer(dstAddr).Dial("udp4", dstAddr)
					return c, true, err
				}
				isDirect, _ := router.DecideUDP(dstAddr)
				if isDirect || !vpnActive.Load() {
					atomic.AddUint64(&bypassedCount, 1)
					c, err := getOutboundUDPDialer(dstAddr).Dial("udp4", dstAddr)
					return c, true, err
				}
				atomic.AddUint64(&tunneledCount, 1)
				c, err := getStream("udp://" + dstAddr)
				return c, false, err
			},
			func(query []byte) []byte {
				return dnsRes.HandleRawDNS(query)
			},
		)
		if err != nil {
			mp0.closeAll()
			poolMu.Lock()
			pool[0] = nil
			poolMu.Unlock()
			cleanupTun()
			return err
		}
		poolMu.Lock()
		tunEng = eng
		poolMu.Unlock()
		gwStr := "none"
		if physGW != nil {
			gwStr = physGW.String()
		}
		addLog("WINTUN", fmt.Sprintf("Адаптер %s поднят (NIC #%d, bypass %s -> %s)", tunengine.AdapterName, physIdx, serverIPStr, gwStr), "sys", false)
	}

	stopCh := make(chan struct{})
	poolMu.Lock()
	rotatorStop = stopCh
	poolMu.Unlock()

	// Defer secondary pair creation to avoid handshake bursts on connect.
	for i := 1; i < PoolSize; i++ {
		go func(slot int) {
			lazyDelay := time.Duration(30+vesus.RandInt(15)) * time.Second
			deadline := time.Now().Add(lazyDelay)
			tick := time.NewTicker(2 * time.Second)
			defer tick.Stop()
			minWarmup := time.Now().Add(10 * time.Second)

			for time.Now().Before(deadline) {
				select {
				case <-stopCh:
					return
				case <-tick.C:
					if !vpnActive.Load() || sessionGen.Load() != myGen {
						return
					}
					if time.Now().After(minWarmup) {
						poolMu.Lock()
						p0 := pool[0]
						poolMu.Unlock()
						if p0 != nil && p0.active.Load() >= 8 {
							deadline = time.Now()
						}
					}
				}
			}

			slotMu[slot].Lock()
			defer slotMu[slot].Unlock()

			if !vpnActive.Load() || sessionGen.Load() != myGen {
				return
			}
			poolMu.Lock()
			alreadyAlive := pool[slot] != nil && pool[slot].sess != nil && !pool[slot].sess.IsClosed()
			poolMu.Unlock()
			if alreadyAlive {
				return
			}

			mp, ep, mName, err := dialOneSplitPair(slot, prof, false)
			if err != nil {
				return
			}
			poolMu.Lock()
			if vpnActive.Load() && sessionGen.Load() == myGen {
				if pool[slot] != nil {
					go retirePair(pool[slot], stopCh)
				}
				pool[slot] = mp
				addLog("MASS", fmt.Sprintf("Split-пара #%d подключена: %s (%s)", slot+1, ep, mName), "sys", false)
			} else {
				mp.closeAll()
			}
			poolMu.Unlock()
		}(i)
	}

	go runSessionRotator(stopCh, myGen)

	if mode == "socks" {
		setWindowsProxy(true, socks)
	}

	setErr("")
	addLog("MASS", fmt.Sprintf("v%s %s (%s) soft start 1x2 -> 2x2", ProtocolVersion, usedEndpoint, usedMirror), "sys", false)
	cfgMu.RLock()
	notify := cfg.Notifications
	cfgMu.RUnlock()
	if notify && !allowQuit.Load() {
		if getLang() == "ru" {
			showTrayNotification("KEXE", fmt.Sprintf("Подключено: %s (%s)", prof.Name, usedEndpoint))
		} else {
			showTrayNotification("KEXE", fmt.Sprintf("Connected: %s (%s)", prof.Name, usedEndpoint))
		}
	}
	return nil
}

func runSessionRotator(stopCh chan struct{}, myGen uint64) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			if !vpnActive.Load() || sessionGen.Load() != myGen {
				return
			}

			for i := 0; i < PoolSize; i++ {
				if !vpnActive.Load() || sessionGen.Load() != myGen {
					return
				}
				poolMu.Lock()
				p := pool[i]
				poolMu.Unlock()
				if p == nil || p.sess == nil || p.sess.IsClosed() {
					continue
				}
				if rtt, err := p.sess.Ping(3 * time.Second); err != nil {
					addLog("MASS", fmt.Sprintf("Split-пара #%d не отвечает на PING -> перескок и сброс", i+1), "err", false)
					activeMirrorIdx.Add(1)
					activePortIdx.Add(1)
					_ = p.sess.Close()
				} else if i == 0 {
					atomic.StoreInt64(&lastPingMs, rtt.Milliseconds())
				}
			}

			if checkBackoff() != nil {
				continue
			}

			prof, ok := getActiveProfile()
			if !ok {
				continue
			}
			for i := 0; i < PoolSize; i++ {
				if !vpnActive.Load() || sessionGen.Load() != myGen {
					return
				}
				poolMu.Lock()
				old := pool[i]
				p0 := pool[0]
				poolMu.Unlock()

				if i > 0 && old == nil && p0 != nil && time.Since(p0.createdAt) < 35*time.Second && p0.active.Load() < 8 {
					continue
				}
				if old != nil && !old.shouldRotate() {
					continue
				}

				slotMu[i].Lock()
				if !vpnActive.Load() || sessionGen.Load() != myGen {
					slotMu[i].Unlock()
					return
				}
				poolMu.Lock()
				old = pool[i]
				poolMu.Unlock()
				if old != nil && !old.shouldRotate() {
					slotMu[i].Unlock()
					continue
				}

				fresh, usedEndpoint, usedMirror, err := dialOneSplitPair(i, prof, false)
				if err != nil {
					slotMu[i].Unlock()
					break
				}
				poolMu.Lock()
				if !vpnActive.Load() || sessionGen.Load() != myGen {
					poolMu.Unlock()
					slotMu[i].Unlock()
					fresh.closeAll()
					return
				}
				prev := pool[i]
				pool[i] = fresh
				poolMu.Unlock()
				slotMu[i].Unlock()

				if prev != nil {
					atomic.AddUint64(&rotationsCnt, 1)
					addLog("ROTATE", fmt.Sprintf("Split-пара #%d обновлена: %s (%s)", i+1, usedEndpoint, usedMirror), "sys", false)
					go retirePair(prev, stopCh)
				}
			}
		}
	}
}

func retirePair(mp *managedSplitPair, stopCh <-chan struct{}) {
	timer := time.NewTimer(45 * time.Second)
	defer timer.Stop()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()

	for {
		if mp.active.Load() <= 0 {
			break
		}
		select {
		case <-stopCh:
			mp.closeAll()
			return
		case <-timer.C:
			mp.closeAll()
			return
		case <-tick.C:
		}
	}
	mp.closeAll()
}

func cleanupTun() {
	poolMu.Lock()
	eng := tunEng
	tunEng = nil
	directDialer = nil
	directUDPDialer = nil
	poolMu.Unlock()
	if eng != nil {
		eng.Stop()
	}
	router.SetDirectDialer(nil)
	dnsRes.SetDirectDialer(nil)
	dnsRes.SetDirectUDPDialer(nil)
}

func disconnectMASS() {
	sessionGen.Add(1)
	wasActive := vpnActive.Swap(false)
	recordDialOK()
	cfgMu.RLock()
	socks := cfg.SocksAddr
	cfgMu.RUnlock()
	setWindowsProxy(false, socks)

	poolMu.Lock()
	currentMirror = ""
	currentEndpoint = ""
	if rotatorStop != nil {
		close(rotatorStop)
		rotatorStop = nil
	}
	for i := 0; i < PoolSize; i++ {
		if pool[i] != nil {
			pool[i].closeAll()
			pool[i] = nil
		}
	}
	poolMu.Unlock()

	cleanupTun()
	atomic.StoreInt64(&lastPingMs, -1)
	if wasActive {
		addLog("MASS", "Tunnel stopped", "sys", false)
		cfgMu.RLock()
		notify := cfg.Notifications
		cfgMu.RUnlock()
		if notify && !allowQuit.Load() {
			showTrayNotification("KEXE", tr("Туннель отключён", "Tunnel disconnected"))
		}
	}
}

func pickPair() (*managedSplitPair, error) {
	myGen := sessionGen.Load()
	poolMu.Lock()
	var best *managedSplitPair
	bestLoad := int64(1 << 60)
	emptySlot := -1

	for i := 0; i < PoolSize; i++ {
		mp := pool[i]
		if mp == nil || mp.sess == nil || mp.sess.IsClosed() {
			if emptySlot == -1 {
				emptySlot = i
			}
			continue
		}
		load := mp.active.Load()
		if load < bestLoad {
			bestLoad = load
			best = mp
		}
	}
	poolMu.Unlock()

	if best != nil {
		return best, nil
	}
	if !vpnActive.Load() {
		return nil, io.ErrClosedPipe
	}
	if bErr := checkBackoff(); bErr != nil {
		return nil, bErr
	}
	if emptySlot == -1 {
		emptySlot = 0
	}

	slotMu[emptySlot].Lock()
	defer slotMu[emptySlot].Unlock()

	poolMu.Lock()
	if cur := pool[emptySlot]; cur != nil && cur.sess != nil && !cur.sess.IsClosed() {
		poolMu.Unlock()
		return cur, nil
	}
	poolMu.Unlock()

	if !vpnActive.Load() || sessionGen.Load() != myGen {
		return nil, io.ErrClosedPipe
	}

	prof, ok := getActiveProfile()
	if !ok {
		return nil, io.ErrClosedPipe
	}
	fresh, _, _, err := dialOneSplitPair(emptySlot, prof, false)
	if err != nil {
		return nil, err
	}
	poolMu.Lock()
	if !vpnActive.Load() || sessionGen.Load() != myGen {
		poolMu.Unlock()
		fresh.closeAll()
		return nil, io.ErrClosedPipe
	}
	if old := pool[emptySlot]; old != nil {
		old.closeAll()
	}
	pool[emptySlot] = fresh
	poolMu.Unlock()
	return fresh, nil
}

func getStream(target string) (net.Conn, error) {
	mp, err := pickPair()
	if err != nil {
		return nil, err
	}
	mp.active.Add(1)
	stream, err := mp.sess.Open(target)
	if err != nil {
		mp.active.Add(-1)
		_ = mp.sess.Close()
		mp, err = pickPair()
		if err != nil {
			return nil, err
		}
		mp.active.Add(1)
		stream, err = mp.sess.Open(target)
		if err != nil {
			mp.active.Add(-1)
			return nil, err
		}
	}
	return &trackedStream{Conn: stream, mp: mp}, nil
}
