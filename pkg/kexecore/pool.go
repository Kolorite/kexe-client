package kexecore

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

func (a *App) getOutboundDialer(targetAddr string) *net.Dialer {
	host, _, _ := net.SplitHostPort(targetAddr)
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return &net.Dialer{Timeout: 4 * time.Second}
	}
	a.poolMu.Lock()
	d := a.directDialer
	a.poolMu.Unlock()
	if d != nil {
		return d
	}
	return &net.Dialer{Timeout: 4 * time.Second}
}

func (a *App) getOutboundUDPDialer(targetAddr string) *net.Dialer {
	host, _, _ := net.SplitHostPort(targetAddr)
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return &net.Dialer{Timeout: 4 * time.Second}
	}
	a.poolMu.Lock()
	d := a.directUDPDialer
	a.poolMu.Unlock()
	if d != nil {
		return d
	}
	return &net.Dialer{Timeout: 4 * time.Second}
}

func (a *App) dialHalfChannel(prof Profile, role byte, pairID [16]byte) (*vesus.StealthConn, error) {
	d := a.getOutboundDialer(prof.Server)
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

func (a *App) checkBackoff() error {
	a.backoffMu.Lock()
	until := a.backoffUntil
	a.backoffMu.Unlock()
	if rem := time.Until(until); rem > 0 {
		sec := int(rem.Seconds()) + 1
		if a.GetLang() == "ru" {
			return fmt.Errorf("буфер переподключения (%d с)", sec)
		}
		return fmt.Errorf("reconnect backoff (%ds)", sec)
	}
	return nil
}

func (a *App) recordDialOK() {
	a.backoffMu.Lock()
	a.failStreak = 0
	a.backoffUntil = time.Time{}
	a.backoffMu.Unlock()
}

func (a *App) recordDialFail() time.Duration {
	a.backoffMu.Lock()
	a.failStreak++
	var base time.Duration
	switch a.failStreak {
	case 1:
		base = 3 * time.Second
	case 2:
		base = 10 * time.Second
	case 3:
		base = 30 * time.Second
	case 4:
		base = 60 * time.Second
	default:
		base = 120 * time.Second
	}
	jitter := time.Duration(vesus.RandInt(1500)) * time.Millisecond
	wait := base + jitter
	a.backoffUntil = time.Now().Add(wait)
	a.backoffMu.Unlock()
	return wait
}

func (a *App) dialOneSplitPairExact(slot int, prof Profile, endpoint, mirror string) (*managedSplitPair, error) {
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
		upSC, upErr = a.dialHalfChannel(tryProf, massproto.RoleUplink, pairID)
	}()
	go func() {
		defer wg.Done()
		if slot > 0 {
			time.Sleep(60 * time.Millisecond)
		}
		downSC, downErr = a.dialHalfChannel(tryProf, massproto.RoleDownlink, pairID)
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
				a.lastPingMs.Store(rtt.Milliseconds())
			}
		}(sess)
	}

	ageSec := 900 + vesus.RandInt(600)
	limitMB := uint64(300 + vesus.RandInt(200))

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

func (a *App) dialOneSplitPair(slot int, prof Profile, isInitial bool) (*managedSplitPair, string, string, error) {
	if !isInitial {
		if bErr := a.checkBackoff(); bErr != nil {
			return nil, "", "", bErr
		}
	}

	a.dialMu.Lock()
	defer a.dialMu.Unlock()

	if !a.vpnActive.Load() {
		return nil, "", "", io.ErrClosedPipe
	}
	if isInitial {
		a.recordDialOK()
	} else if bErr := a.checkBackoff(); bErr != nil {
		return nil, "", "", bErr
	}

	endpoints := buildEndpoints(prof.Server, prof.ExtraPorts)
	if len(endpoints) == 0 {
		return nil, "", "", fmt.Errorf("%s", a.Tr("не указан адрес сервера", "server address is empty"))
	}
	mirrors := parseMirrors(prof.SNI)

	pIdx := int(a.activePortIdx.Load()) % len(endpoints)
	if pIdx < 0 {
		pIdx = 0
	}
	mIdx := int(a.activeMirrorIdx.Load()) % len(mirrors)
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
		if !a.vpnActive.Load() {
			return nil, "", "", io.ErrClosedPipe
		}
		endpoint := endpoints[pIdx]
		mirror := mirrors[mIdx]

		mp, err := a.dialOneSplitPairExact(slot, prof, endpoint, mirror)
		if err == nil {
			a.recordDialOK()
			a.activePortIdx.Store(int64(pIdx))
			a.activeMirrorIdx.Store(int64(mIdx))
			a.poolMu.Lock()
			a.currentEndpoint = endpoint
			a.currentMirror = mirror
			a.poolMu.Unlock()
			if attempt > 0 {
				a.addLog("MESS", fmt.Sprintf("Автопереключение -> %s (%s)", endpoint, mirror), "sys", false)
			}
			return mp, endpoint, mirror, nil
		}

		lastErr = err
		if isTCPDialErr(err) {
			triedPortsTCPFail[pIdx] = true
			if len(triedPortsTCPFail) < len(endpoints) && attempt+1 < maxAttempts && a.vpnActive.Load() {
				nextP := (pIdx + 1) % len(endpoints)
				a.addLog("MASS", fmt.Sprintf("Порт %s не отвечает -> пробую %s", endpoint, endpoints[nextP]), "err", false)
				pIdx = nextP
				a.activePortIdx.Store(int64(pIdx))
				continue
			}
			wait := a.recordDialFail()
			a.addLog("MASS", fmt.Sprintf("TCP до %s не отвечает -> пауза %.0f с", endpoint, wait.Seconds()), "err", false)
			return nil, "", "", lastErr
		}

		if attempt+1 < maxAttempts && a.vpnActive.Load() {
			nextM := (mIdx + 1) % len(mirrors)
			nextP := pIdx
			if len(endpoints) > 1 && attempt%2 == 1 {
				nextP = (pIdx + 1) % len(endpoints)
			}
			a.addLog("MESS", fmt.Sprintf("%s (%s) не ответило -> пробую %s (%s)", endpoint, mirror, endpoints[nextP], mirrors[nextM]), "err", false)
			mIdx = nextM
			pIdx = nextP
			a.activeMirrorIdx.Store(int64(mIdx))
			a.activePortIdx.Store(int64(pIdx))
		}
	}

	wait := a.recordDialFail()
	a.addLog("MASS", fmt.Sprintf("Не удалось поднять пару -> пауза %.0f с", wait.Seconds()), "err", false)
	return nil, "", "", lastErr
}

func (a *App) toggleVPN() error {
	a.toggleMu.Lock()
	defer a.toggleMu.Unlock()

	if a.vpnActive.Load() {
		a.disconnectMASS()
		a.setErr("")
		return nil
	}
	a.vpnActive.Store(true)
	if err := a.connectMASS(); err != nil {
		a.vpnActive.Store(false)
		a.setErr(err.Error())
		return err
	}
	return nil
}

func (a *App) connectMASS() error {
	myGen := a.sessionGen.Add(1)
	prof, ok := a.getActiveProfile()
	if !ok || strings.TrimSpace(prof.Server) == "" {
		return fmt.Errorf("%s", a.Tr("Нет активного сервера. Импортируй ключ mass:// или разверни сервер во вкладке Деплой.", "No active server. Import a mass:// key or deploy a VPS in the Deploy tab."))
	}
	a.cfgMu.RLock()
	mode := a.cfg.Mode
	socks := a.cfg.SocksAddr
	a.cfgMu.RUnlock()
	if a.plat.OS() == "android" {
		mode = "tun"
	}

	var serverIPStr string

	if mode == "tun" {
		bd, bud, serverIP, err := a.plat.PrepareTUN(prof.Server)
		if err != nil {
			return err
		}
		if serverIP != nil {
			serverIPStr = serverIP.String()
		}

		a.poolMu.Lock()
		a.directDialer = bd
		a.directUDPDialer = bud
		a.poolMu.Unlock()
		a.router.SetDirectDialer(bd)
		a.dnsRes.SetDirectDialer(bd)
		a.dnsRes.SetDirectUDPDialer(bud)
	}

	mp0, usedEndpoint, usedMirror, err := a.dialOneSplitPair(0, prof, true)
	if err != nil {
		a.cleanupTun()
		return err
	}

	a.poolMu.Lock()
	if a.pool[0] != nil {
		a.pool[0].closeAll()
	}
	a.pool[0] = mp0
	a.poolMu.Unlock()

	if mode == "tun" {
		eng, tunLog, err := a.plat.StartTUN(TunCallbacks{
			OnTCP: func(routeTarget, rawTarget string) (net.Conn, bool, error) {
				if serverIPStr != "" {
					if h, _, _ := net.SplitHostPort(rawTarget); h == serverIPStr {
						a.bypassedCount.Add(1)
						c, err := a.getOutboundDialer(rawTarget).Dial("tcp4", rawTarget)
						return c, true, err
					}
				}
				if !a.vpnActive.Load() {
					a.bypassedCount.Add(1)
					c, err := a.getOutboundDialer(rawTarget).Dial("tcp4", rawTarget)
					return c, true, err
				}
				if h, p, err := net.SplitHostPort(rawTarget); err == nil && p == "53" {
					dnsTarget := rawTarget
					if h == tunengine.TunGateway {
						dnsTarget = "1.1.1.1:53"
					}
					a.tunneledCount.Add(1)
					a.addLog("SK_DNS_TCP", dnsTarget, "mass", false)
					c, err := a.getStream(dnsTarget)
					return c, false, err
				}
				isDirect, _ := a.router.Decide(routeTarget)
				if isDirect || !a.vpnActive.Load() {
					a.bypassedCount.Add(1)
					c, err := a.getOutboundDialer(rawTarget).Dial("tcp4", rawTarget)
					return c, true, err
				}
				a.tunneledCount.Add(1)
				c, err := a.getStream(routeTarget)
				return c, false, err
			},
			OnUDP: func(dstAddr string) (net.Conn, bool, error) {
				if serverIPStr != "" {
					if h, _, _ := net.SplitHostPort(dstAddr); h == serverIPStr {
						a.bypassedCount.Add(1)
						c, err := a.getOutboundUDPDialer(dstAddr).Dial("udp4", dstAddr)
						return c, true, err
					}
				}
				if !a.vpnActive.Load() {
					a.bypassedCount.Add(1)
					c, err := a.getOutboundUDPDialer(dstAddr).Dial("udp4", dstAddr)
					return c, true, err
				}
				isDirect, _ := a.router.DecideUDP(dstAddr)
				if isDirect || !a.vpnActive.Load() {
					a.bypassedCount.Add(1)
					c, err := a.getOutboundUDPDialer(dstAddr).Dial("udp4", dstAddr)
					return c, true, err
				}
				a.tunneledCount.Add(1)
				c, err := a.getStream("udp://" + dstAddr)
				return c, false, err
			},
			OnDNS: func(query []byte) []byte {
				return a.dnsRes.HandleRawDNS(query)
			},
		})
		if err != nil {
			mp0.closeAll()
			a.poolMu.Lock()
			a.pool[0] = nil
			a.poolMu.Unlock()
			a.cleanupTun()
			return err
		}
		a.poolMu.Lock()
		a.tunEng = eng
		a.poolMu.Unlock()
		if tunLog != "" {
			a.addLog("TUN", tunLog, "sys", false)
		}
	}

	stopCh := make(chan struct{})
	a.poolMu.Lock()
	a.rotatorStop = stopCh
	a.poolMu.Unlock()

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
					if !a.vpnActive.Load() || a.sessionGen.Load() != myGen {
						return
					}
					if time.Now().After(minWarmup) {
						a.poolMu.Lock()
						p0 := a.pool[0]
						a.poolMu.Unlock()
						if p0 != nil && p0.active.Load() >= 8 {
							deadline = time.Now()
						}
					}
				}
			}

			a.slotMu[slot].Lock()
			defer a.slotMu[slot].Unlock()

			if !a.vpnActive.Load() || a.sessionGen.Load() != myGen {
				return
			}
			a.poolMu.Lock()
			alreadyAlive := a.pool[slot] != nil && a.pool[slot].sess != nil && !a.pool[slot].sess.IsClosed()
			a.poolMu.Unlock()
			if alreadyAlive {
				return
			}

			mp, ep, mName, err := a.dialOneSplitPair(slot, prof, false)
			if err != nil {
				return
			}
			a.poolMu.Lock()
			if a.vpnActive.Load() && a.sessionGen.Load() == myGen {
				if a.pool[slot] != nil {
					go retirePair(a.pool[slot], stopCh)
				}
				a.pool[slot] = mp
				a.addLog("MASS", fmt.Sprintf("Split-пара #%d подключена: %s (%s)", slot+1, ep, mName), "sys", false)
			} else {
				mp.closeAll()
			}
			a.poolMu.Unlock()
		}(i)
	}

	go a.runSessionRotator(stopCh, myGen)

	if mode == "socks" {
		a.plat.SetSystemProxy(true, socks)
	}

	a.setErr("")
	a.addLog("MASS", fmt.Sprintf("v%s %s (%s) soft start 1x2 -> 2x2", ProtocolVersion, usedEndpoint, usedMirror), "sys", false)
	a.plat.OnVPNStateChanged(true)

	a.cfgMu.RLock()
	notify := a.cfg.Notifications
	a.cfgMu.RUnlock()
	if notify && a.plat.AllowNotifications() {
		if a.GetLang() == "ru" {
			a.plat.ShowNotification("KEXE", fmt.Sprintf("Подключено: %s (%s)", prof.Name, usedEndpoint))
		} else {
			a.plat.ShowNotification("KEXE", fmt.Sprintf("Connected: %s (%s)", prof.Name, usedEndpoint))
		}
	}
	return nil
}

func (a *App) runSessionRotator(stopCh chan struct{}, myGen uint64) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			if !a.vpnActive.Load() || a.sessionGen.Load() != myGen {
				return
			}

			for i := 0; i < PoolSize; i++ {
				if !a.vpnActive.Load() || a.sessionGen.Load() != myGen {
					return
				}
				a.poolMu.Lock()
				p := a.pool[i]
				a.poolMu.Unlock()
				if p == nil || p.sess == nil || p.sess.IsClosed() {
					continue
				}
				if rtt, err := p.sess.Ping(3 * time.Second); err != nil {
					a.addLog("MASS", fmt.Sprintf("Split-пара #%d не отвечает на PING -> перескок и сброс", i+1), "err", false)
					a.activeMirrorIdx.Add(1)
					a.activePortIdx.Add(1)
					_ = p.sess.Close()
				} else if i == 0 {
					a.lastPingMs.Store(rtt.Milliseconds())
				}
			}

			if a.checkBackoff() != nil {
				continue
			}

			prof, ok := a.getActiveProfile()
			if !ok {
				continue
			}
			for i := 0; i < PoolSize; i++ {
				if !a.vpnActive.Load() || a.sessionGen.Load() != myGen {
					return
				}
				a.poolMu.Lock()
				old := a.pool[i]
				p0 := a.pool[0]
				a.poolMu.Unlock()

				if i > 0 && old == nil && p0 != nil && time.Since(p0.createdAt) < 35*time.Second && p0.active.Load() < 8 {
					continue
				}
				if old != nil && !old.shouldRotate() {
					continue
				}

				a.slotMu[i].Lock()
				if !a.vpnActive.Load() || a.sessionGen.Load() != myGen {
					a.slotMu[i].Unlock()
					return
				}
				a.poolMu.Lock()
				old = a.pool[i]
				a.poolMu.Unlock()
				if old != nil && !old.shouldRotate() {
					a.slotMu[i].Unlock()
					continue
				}

				fresh, usedEndpoint, usedMirror, err := a.dialOneSplitPair(i, prof, false)
				if err != nil {
					a.slotMu[i].Unlock()
					break
				}
				a.poolMu.Lock()
				if !a.vpnActive.Load() || a.sessionGen.Load() != myGen {
					a.poolMu.Unlock()
					a.slotMu[i].Unlock()
					fresh.closeAll()
					return
				}
				prev := a.pool[i]
				a.pool[i] = fresh
				a.poolMu.Unlock()
				a.slotMu[i].Unlock()

				if prev != nil {
					a.rotationsCnt.Add(1)
					a.addLog("ROTATE", fmt.Sprintf("Split-пара #%d обновлена: %s (%s)", i+1, usedEndpoint, usedMirror), "sys", false)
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

func (a *App) cleanupTun() {
	a.poolMu.Lock()
	eng := a.tunEng
	a.tunEng = nil
	a.directDialer = nil
	a.directUDPDialer = nil
	a.poolMu.Unlock()
	if eng != nil {
		eng.Stop()
	}
	a.plat.CleanupTUN()
	a.router.SetDirectDialer(nil)
	a.dnsRes.SetDirectDialer(nil)
	a.dnsRes.SetDirectUDPDialer(nil)
}

func (a *App) disconnectMASS() {
	a.sessionGen.Add(1)
	wasActive := a.vpnActive.Swap(false)
	a.recordDialOK()
	a.cfgMu.RLock()
	socks := a.cfg.SocksAddr
	a.cfgMu.RUnlock()
	a.plat.SetSystemProxy(false, socks)

	a.poolMu.Lock()
	a.currentMirror = ""
	a.currentEndpoint = ""
	if a.rotatorStop != nil {
		close(a.rotatorStop)
		a.rotatorStop = nil
	}
	for i := 0; i < PoolSize; i++ {
		if a.pool[i] != nil {
			a.pool[i].closeAll()
			a.pool[i] = nil
		}
	}
	a.poolMu.Unlock()

	a.cleanupTun()
	a.lastPingMs.Store(-1)
	if wasActive {
		a.addLog("MASS", "Tunnel stopped", "sys", false)
		a.plat.OnVPNStateChanged(false)
		a.cfgMu.RLock()
		notify := a.cfg.Notifications
		a.cfgMu.RUnlock()
		if notify && a.plat.AllowNotifications() {
			a.plat.ShowNotification("KEXE", a.Tr("Туннель отключён", "Tunnel disconnected"))
		}
	}
}

func (a *App) pickPair() (*managedSplitPair, error) {
	myGen := a.sessionGen.Load()
	a.poolMu.Lock()
	var best *managedSplitPair
	bestLoad := int64(1 << 60)
	emptySlot := -1

	for i := 0; i < PoolSize; i++ {
		mp := a.pool[i]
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
	a.poolMu.Unlock()

	if best != nil {
		return best, nil
	}
	if !a.vpnActive.Load() {
		return nil, io.ErrClosedPipe
	}
	if bErr := a.checkBackoff(); bErr != nil {
		return nil, bErr
	}
	if emptySlot == -1 {
		emptySlot = 0
	}

	a.slotMu[emptySlot].Lock()
	defer a.slotMu[emptySlot].Unlock()

	a.poolMu.Lock()
	if cur := a.pool[emptySlot]; cur != nil && cur.sess != nil && !cur.sess.IsClosed() {
		a.poolMu.Unlock()
		return cur, nil
	}
	a.poolMu.Unlock()

	if !a.vpnActive.Load() || a.sessionGen.Load() != myGen {
		return nil, io.ErrClosedPipe
	}

	prof, ok := a.getActiveProfile()
	if !ok {
		return nil, io.ErrClosedPipe
	}
	fresh, _, _, err := a.dialOneSplitPair(emptySlot, prof, false)
	if err != nil {
		return nil, err
	}
	a.poolMu.Lock()
	if !a.vpnActive.Load() || a.sessionGen.Load() != myGen {
		a.poolMu.Unlock()
		fresh.closeAll()
		return nil, io.ErrClosedPipe
	}
	if old := a.pool[emptySlot]; old != nil {
		old.closeAll()
	}
	a.pool[emptySlot] = fresh
	a.poolMu.Unlock()
	return fresh, nil
}

func (a *App) getStream(target string) (net.Conn, error) {
	mp, err := a.pickPair()
	if err != nil {
		return nil, err
	}
	mp.active.Add(1)
	stream, err := mp.sess.Open(target)
	if err != nil {
		mp.active.Add(-1)
		_ = mp.sess.Close()
		mp, err = a.pickPair()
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