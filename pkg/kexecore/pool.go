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
	id            int
	upSC          *vesus.StealthConn
	downSC        *vesus.StealthConn
	sess          *massproto.SplitSession
	cipher        string
	useMACC       bool
	createdAt     time.Time
	minAge        time.Duration
	maxAge        time.Duration
	maxBytes      uint64
	nextPingAt    atomic.Int64
	pingFails     atomic.Int32
	active        atomic.Int64
	sampleAt      time.Time
	sampleBytes   uint64
	txBytesPerSec int64
}

func (mp *managedSplitPair) totalBytes() uint64 {
	var total uint64
	if mp.upSC != nil {
		total += mp.upSC.BytesTransferred()
	}
	if mp.downSC != nil {
		total += mp.downSC.BytesTransferred()
	}
	if mp.sess != nil {
		udpRx, _, _ := mp.sess.MACCStats()
		total += udpRx
	}
	return total
}

func (mp *managedSplitPair) isIdle() bool {
	if mp.active.Load() > 0 {
		return false
	}
	if mp.sess == nil {
		return true
	}
	return time.Since(mp.sess.LastTraffic()) > 60*time.Second
}

func (mp *managedSplitPair) shouldRotate() bool {
	if mp.sess == nil || mp.sess.IsClosed() {
		return true
	}
	if mp.isIdle() {
		return false
	}
	age := time.Since(mp.createdAt)
	if age >= mp.maxAge {
		return true
	}
	if age >= mp.minAge && mp.totalBytes() >= mp.maxBytes {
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

func (ts *trackedStream) CloseWrite() error {
	if cw, ok := ts.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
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

func parseMirrors(sni string) []string {
	for _, p := range strings.Split(sni, ",") {
		if t := strings.TrimSpace(p); t != "" {
			return []string{t}
		}
	}
	return []string{"www.asus.com"}
}

func buildEndpoints(serverAddr, _ string) []string {
	serverAddr = strings.TrimSpace(serverAddr)
	if serverAddr == "" {
		return nil
	}
	return []string{serverAddr}
}

func (a *App) checkBackoff() error {
	a.backoffMu.Lock()
	until := a.backoffUntil
	a.backoffMu.Unlock()
	if rem := time.Until(until); rem > 0 {
		sec := int(rem.Seconds()) + 1
		if a.GetLang() == "ru" {
			return fmt.Errorf("пауза переподключения (%d с)", sec)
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
		base = 10 * time.Second
	case 2:
		base = 30 * time.Second
	case 3:
		base = 60 * time.Second
	case 4:
		base = 180 * time.Second
	default:
		base = 300 * time.Second
	}
	jitter := time.Duration(vesus.RandInt(5000)) * time.Millisecond
	wait := base + jitter
	a.backoffUntil = time.Now().Add(wait)
	a.backoffMu.Unlock()
	return wait
}

func (a *App) dialOneMACCChannelExact(slot int, prof Profile, endpoint, mirror string, waitUDP bool) (*managedSplitPair, error) {
	var pairID [16]byte
	_, _ = rand.Read(pairID[:])

	useMACC := strings.EqualFold(strings.TrimSpace(prof.Transport), "macc")
	role := massproto.RoleDuplex
	if useMACC {
		role = massproto.RoleAsymmetric
	}

	d := a.getOutboundDialer(endpoint)
	tlsConn, hsRes, err := vesus.DialMESSTLSv26(d, endpoint, mirror, prof.Fingerprint, prof.Secret, role, pairID)
	if err != nil {
		return nil, err
	}
	sc, err := vesus.NewStealthConnV2(tlsConn, prof.Secret, hsRes.SessionSeed, hsRes.ProtoVer, hsRes.Cipher, false)
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	sc.SetPacing(prof.Pacing)

	if hsRes.RTT > 0 {
		a.lastPingMs.Store(hsRes.RTT.Milliseconds())
	} else {
		a.lastPingMs.Store(1)
	}

	var sess *massproto.SplitSession
	if useMACC {
		var connID [8]byte
		copy(connID[:], pairID[:8])

		maccKeys, err := vesus.DeriveMACCKeys(prof.Secret, hsRes.SessionSeed, hsRes.Cipher)
		if err != nil {
			_ = sc.Close()
			return nil, err
		}
		udpEndpoint := endpoint
		if prof.UDPPort > 0 && prof.UDPPort <= 65535 {
			if epHost, _, splitErr := net.SplitHostPort(endpoint); splitErr == nil && epHost != "" {
				udpEndpoint = net.JoinHostPort(epHost, strconv.Itoa(prof.UDPPort))
			}
		}
		ud := a.getOutboundUDPDialer(udpEndpoint)
		udpConn, uerr := ud.Dial("udp4", udpEndpoint)
		if uerr != nil {
			udpConn, _ = ud.Dial("udp", udpEndpoint)
		}
		sc.StartMutualCover()
		sess = massproto.NewAsymmetricClientSession(sc, udpConn, connID, maccKeys, nil)

		if waitUDP && udpConn != nil {
			deadline := time.Now().Add(500 * time.Millisecond)
			for !sess.IsMACCActive() && !sess.IsClosed() && time.Now().Before(deadline) {
				time.Sleep(15 * time.Millisecond)
			}
		}
	} else {
		sc.StartMutualCover()
		sess = massproto.NewDuplexSession(sc, nil)
	}

	minAgeSec := 1800 + vesus.RandInt(900)
	ageSec := 7200 + vesus.RandInt(7200)
	limitMB := uint64(4096 + vesus.RandInt(2048))

	mp := &managedSplitPair{
		id:        slot,
		upSC:      sc,
		downSC:    nil,
		sess:      sess,
		cipher:    sc.CipherName(),
		useMACC:   useMACC,
		createdAt: time.Now(),
		minAge:    time.Duration(minAgeSec) * time.Second,
		maxAge:    time.Duration(ageSec) * time.Second,
		maxBytes:  limitMB * 1024 * 1024,
	}
	mp.nextPingAt.Store(time.Now().Unix() + int64(35+vesus.RandInt(35)))
	return mp, nil
}

func selectSessionMirrors(all []string) []string {
	if len(all) == 0 {
		return []string{"www.asus.com"}
	}
	return []string{all[0]}
}

func (a *App) dialOneMACCChannel(slot int, prof Profile, isInitial bool) (*managedSplitPair, string, string, error) {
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
	if !isInitial {
		if bErr := a.checkBackoff(); bErr != nil {
			return nil, "", "", bErr
		}
	}

	endpoints := buildEndpoints(prof.Server, prof.ExtraPorts)
	if len(endpoints) == 0 {
		return nil, "", "", fmt.Errorf("%s", a.Tr("не указан адрес сервера", "server address is empty"))
	}
	mirrors := parseMirrors(prof.SNI)
	endpoint := endpoints[0]
	mirror := mirrors[0]

	mp, err := a.dialOneMACCChannelExact(slot, prof, endpoint, mirror, isInitial)
	if err == nil {
		a.recordDialOK()
		a.activePortIdx.Store(0)
		a.activeMirrorIdx.Store(0)
		a.poolMu.Lock()
		a.sessionMirrors = []string{mirror}
		a.currentEndpoint = endpoint
		a.currentMirror = mirror
		a.currentCipher = mp.cipher
		a.poolMu.Unlock()
		return mp, endpoint, mirror, nil
	}

	wait := a.recordDialFail()
	a.addLog("MASS", fmt.Sprintf("Не удалось подключиться к %s (%s) -> пауза %.0f с", endpoint, mirror, wait.Seconds()), "err", false)
	return nil, "", "", err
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
	excludedApps := append([]string(nil), a.cfg.ExcludedApps...)
	appSplitMode := a.cfg.AppSplitMode
	a.cfgMu.RUnlock()
	if a.plat.OS() == "android" {
		mode = "tun"
	}

	var serverIPStr string
	a.router.SetFingerprint(prof.Fingerprint)
	if h, _, splitErr := net.SplitHostPort(prof.Server); splitErr == nil && net.ParseIP(h) == nil {
		a.dnsRes.SetBypassHost(h)
	} else {
		a.dnsRes.SetBypassHost("")
	}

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

	a.poolMu.Lock()
	a.sessionMirrors = selectSessionMirrors(parseMirrors(prof.SNI))
	a.poolMu.Unlock()
	a.activeMirrorIdx.Store(0)

	tunCB := TunCallbacks{
		OnTCP: func(routeTarget, rawTarget string) (net.Conn, bool, error) {
			if serverIPStr != "" {
				if h, _, _ := net.SplitHostPort(rawTarget); h == serverIPStr {
					a.bypassedCount.Add(1)
					c, err := a.getOutboundDialer(rawTarget).Dial("tcp4", rawTarget)
					return c, true, err
				}
			}
			if !a.vpnActive.Load() {
				return nil, false, io.ErrClosedPipe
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
			if !a.vpnActive.Load() {
				return nil, false, io.ErrClosedPipe
			}
			if isDirect {
				a.bypassedCount.Add(1)
				c, err := a.getOutboundDialer(rawTarget).Dial("tcp4", rawTarget)
				if err == nil {
					a.router.MarkDirectOK()
				}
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
				return nil, false, io.ErrClosedPipe
			}
			isDirect, _ := a.router.DecideUDP(dstAddr)
			if !a.vpnActive.Load() {
				return nil, false, io.ErrClosedPipe
			}
			if isDirect {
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
		ExcludedApps: excludedApps,
		AppSplitMode: appSplitMode,
	}

	tunStartedEarly := false
	if mode == "tun" && a.plat.OS() == "android" {
		a.slotMu[0].Lock()
		eng, tunLog, err := a.plat.StartTUN(tunCB)
		if err != nil {
			a.slotMu[0].Unlock()
			a.cleanupTun()
			return err
		}
		a.poolMu.Lock()
		a.tunEng = eng
		a.poolMu.Unlock()
		if tunLog != "" {
			a.addLog("TUN", tunLog, "sys", false)
		}
		tunStartedEarly = true
	} else {
		a.slotMu[0].Lock()
	}

	mp0, usedEndpoint, usedMirror, err := a.dialOneMACCChannel(0, prof, true)
	if err != nil {
		a.vpnActive.Store(false)
		a.slotMu[0].Unlock()
		a.cleanupTun()
		return err
	}

	a.poolMu.Lock()
	if a.pool[0] != nil {
		a.pool[0].closeAll()
	}
	a.pool[0] = mp0
	a.poolMu.Unlock()
	a.slotMu[0].Unlock()

	if mode == "tun" && !tunStartedEarly {
		eng, tunLog, err := a.plat.StartTUN(tunCB)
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

	go a.runSessionRotator(stopCh, myGen)

	if mode == "socks" {
		a.plat.SetSystemProxy(true, socks)
	}

	a.setErr("")
	if mp0.useMACC {
		maccTag := "TCP Active (UDP upgrading...)"
		if mp0.sess.IsMACCActive() {
			maccTag = "UDP+CK-FEC+TYAZH ACTIVE"
		}
		a.addLog("MACC", fmt.Sprintf("MASS %s Asymmetric %s [%s] (%s · %s · X25519 PFS)", ProtocolVersion, usedEndpoint, maccTag, usedMirror, mp0.cipher), "sys", false)
	} else {
		a.addLog("MASS", fmt.Sprintf("MASS %s TCP-Only %s [STEALTH] (%s · %s · X25519 PFS)", ProtocolVersion, usedEndpoint, usedMirror, mp0.cipher), "sys", false)
	}
	a.plat.OnVPNStateChanged(true)

	a.cfgMu.RLock()
	notify := a.cfg.Notifications
	a.cfgMu.RUnlock()
	if notify && a.plat.AllowNotifications() {
		if a.GetLang() == "ru" {
			a.plat.ShowNotification("KEXE", fmt.Sprintf("Подключено: %s (%s · %s)", prof.Name, usedEndpoint, mp0.cipher))
		} else {
			a.plat.ShowNotification("KEXE", fmt.Sprintf("Connected: %s (%s · %s)", prof.Name, usedEndpoint, mp0.cipher))
		}
	}
	return nil
}

func (a *App) runSessionRotator(stopCh chan struct{}, myGen uint64) {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			if !a.vpnActive.Load() || a.sessionGen.Load() != myGen {
				return
			}

			primaryAlive := false
			a.poolMu.Lock()
			if a.pool[0] != nil && a.pool[0].sess != nil && !a.pool[0].sess.IsClosed() {
				primaryAlive = true
			}
			a.poolMu.Unlock()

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
				nowSec := time.Now().Unix()
				if nowSec < p.nextPingAt.Load() {
					continue
				}
				nextWait := int64(35 + vesus.RandInt(35))
				if p.isIdle() {
					nextWait = int64(75 + vesus.RandInt(60))
				}
				needUIUpdate := (i == 0 || !primaryAlive) && a.lastPingMs.Load() < 0
				if time.Since(p.sess.LastRx()) < 25*time.Second && !needUIUpdate {
					p.pingFails.Store(0)
					p.nextPingAt.Store(nowSec + nextWait)
					continue
				}
				p.nextPingAt.Store(nowSec + nextWait)
				if rtt, err := p.sess.Ping(6 * time.Second); err != nil {
					if p.pingFails.Add(1) < 2 {
						p.nextPingAt.Store(nowSec + int64(5+vesus.RandInt(5)))
						continue
					}
					a.addLog("MASS", fmt.Sprintf("Канал #%d не отвечает на PING -> сброс", i+1), "err", false)
					_ = p.sess.Close()
				} else {
					p.pingFails.Store(0)
					if i == 0 || !primaryAlive {
						a.lastPingMs.Store(rtt.Milliseconds())
					}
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
				a.poolMu.Unlock()

				if i > 0 {
					if old == nil {
						continue
					}
					if old.sess == nil || old.sess.IsClosed() {
						a.poolMu.Lock()
						if a.pool[i] == old {
							a.pool[i] = nil
						}
						a.poolMu.Unlock()
						old.closeAll()
						continue
					}
					if primaryAlive && old.active.Load() <= 0 && time.Since(old.sess.LastTraffic()) > 3*time.Minute {
						a.slotMu[i].Lock()
						a.poolMu.Lock()
						cur := a.pool[i]
						if cur == old && cur.active.Load() <= 0 && time.Since(cur.sess.LastTraffic()) > 3*time.Minute {
							a.pool[i] = nil
							a.poolMu.Unlock()
							a.slotMu[i].Unlock()
							a.addLog("MASS", fmt.Sprintf("Канал #%d ушёл в сон (простой)", i+1), "sys", false)
							go retirePair(cur, stopCh)
							continue
						}
						a.poolMu.Unlock()
						a.slotMu[i].Unlock()
					}
					if !primaryAlive || !old.shouldRotate() {
						continue
					}
				} else if old != nil && !old.shouldRotate() {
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
				if (i > 0 && old == nil) || (old != nil && !old.shouldRotate()) {
					a.slotMu[i].Unlock()
					continue
				}

				fresh, usedEndpoint, usedMirror, err := a.dialOneMACCChannel(i, prof, false)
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
					a.addLog("ROTATE", fmt.Sprintf("MACC-канал #%d обновлён: %s (%s · %s)", i+1, usedEndpoint, usedMirror, fresh.cipher), "sys", false)
					go retirePair(prev, stopCh)
				}
			}
		}
	}
}

func retirePair(mp *managedSplitPair, stopCh <-chan struct{}) {
	timer := time.NewTimer(30 * time.Minute)
	defer timer.Stop()
	tick := time.NewTicker(1 * time.Second)
	defer tick.Stop()

	for {
		if mp.active.Load() <= 0 || (mp.sess != nil && mp.sess.IsClosed()) {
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
	a.currentCipher = ""
	a.sessionMirrors = nil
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

	a.dnsRes.CloseTunnel()
	a.cleanupTun()
	a.dnsRes.SetBypassHost("")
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

func (a *App) OnNetworkChanged() {
	if !a.vpnActive.Load() {
		return
	}
	a.router.NotifyNetworkChange(8 * time.Second)
	a.backoffMu.Lock()
	if a.failStreak > 1 {
		a.failStreak = 1
	}
	a.backoffUntil = time.Time{}
	a.backoffMu.Unlock()

	a.cfgMu.RLock()
	mode := a.cfg.Mode
	a.cfgMu.RUnlock()

	if a.plat.OS() == "windows" && mode == "tun" {
		a.addLog("NET", a.Tr("Смена сети Windows -> пересборка TUN и маршрута", "Windows network changed -> rebuilding TUN & route"), "sys", false)
		go func() {
			a.toggleMu.Lock()
			defer a.toggleMu.Unlock()
			if !a.vpnActive.Load() {
				return
			}
			a.disconnectMASS()
			a.vpnActive.Store(true)
			if err := a.connectMASS(); err != nil {
				a.vpnActive.Store(false)
				a.setErr(err.Error())
			}
		}()
		return
	}

	a.poolMu.Lock()
	var toClose []*managedSplitPair
	for i := 0; i < PoolSize; i++ {
		if a.pool[i] != nil {
			toClose = append(toClose, a.pool[i])
			a.pool[i] = nil
		}
	}
	a.poolMu.Unlock()

	a.dnsRes.CloseTunnel()
	for _, mp := range toClose {
		mp.closeAll()
	}
	a.addLog("NET", a.Tr("Смена сети -> мгновенный сброс пула", "Network changed -> instant pool reset"), "sys", false)
	go func() {
		_, _ = a.pickPair()
	}()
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
		now := time.Now()
		if mp.upSC != nil {
			curB := mp.upSC.BytesTransferred()
			if mp.sampleAt.IsZero() {
				mp.sampleAt = now
				mp.sampleBytes = curB
			} else if dt := now.Sub(mp.sampleAt); dt >= 150*time.Millisecond {
				if curB >= mp.sampleBytes {
					mp.txBytesPerSec = int64(float64(curB-mp.sampleBytes) / dt.Seconds())
				} else {
					mp.txBytesPerSec = 0
				}
				mp.sampleAt = now
				mp.sampleBytes = curB
			}
		}
		load := mp.active.Load() + (mp.txBytesPerSec / 65536)
		if !mp.sess.IsMACCActive() {
			load += 100000
		}
		if load < bestLoad {
			bestLoad = load
			best = mp
		}
	}
	needLazyBoost := false
	if best != nil && PoolSize > 1 {
		p0 := a.pool[0]
		p1 := a.pool[1]
		p0Alive := p0 != nil && p0.sess != nil && !p0.sess.IsClosed()
		p1Down := p1 == nil || p1.sess == nil || p1.sess.IsClosed()
		if p0Alive && p1Down && (p0.active.Load() >= 12 || p0.txBytesPerSec >= 256*1024) {
			needLazyBoost = true
		}
	}
	a.poolMu.Unlock()

	if best != nil {
		if needLazyBoost && a.vpnActive.Load() && a.checkBackoff() == nil {
			a.maybeSpawnLazyChannel(myGen)
		}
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
	fresh, _, _, err := a.dialOneMACCChannel(emptySlot, prof, false)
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

func (a *App) maybeSpawnLazyChannel(myGen uint64) {
	if PoolSize <= 1 {
		return
	}
	if !a.slotMu[1].TryLock() {
		return
	}
	go func() {
		defer a.slotMu[1].Unlock()

		if !a.vpnActive.Load() || a.sessionGen.Load() != myGen {
			return
		}
		if a.checkBackoff() != nil {
			return
		}

		a.poolMu.Lock()
		p0 := a.pool[0]
		p1 := a.pool[1]
		stopCh := a.rotatorStop
		p0Alive := p0 != nil && p0.sess != nil && !p0.sess.IsClosed()
		p1Alive := p1 != nil && p1.sess != nil && !p1.sess.IsClosed()
		a.poolMu.Unlock()
		if !p0Alive || p1Alive {
			return
		}

		prof, ok := a.getActiveProfile()
		if !ok {
			return
		}
		mp, ep, mName, err := a.dialOneMACCChannel(1, prof, false)
		if err != nil {
			return
		}

		a.poolMu.Lock()
		if a.vpnActive.Load() && a.sessionGen.Load() == myGen {
			if a.pool[1] != nil {
				go retirePair(a.pool[1], stopCh)
			}
			a.pool[1] = mp
			a.addLog("MASS", fmt.Sprintf("Канал #2 проснулся под нагрузкой: %s (%s · %s)", ep, mName, mp.cipher), "sys", false)
		} else {
			mp.closeAll()
		}
		a.poolMu.Unlock()
	}()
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
