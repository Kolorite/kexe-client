//go:build windows

package main

import (
	"fmt"
	"net"
	"sync"
	"time"

	"kexe-client/pkg/kexecore"
	"kexe-client/pkg/tunengine"
)

type winPlatform struct {
	dataDir string
	onQuit  func()

	mu       sync.Mutex
	physIdx  uint32
	physIP   net.IP
	physGW   net.IP
	serverIP net.IP
}

func (p *winPlatform) OS() string                              { return "windows" }
func (p *winPlatform) DataDir() string                         { return p.dataDir }
func (p *winPlatform) DetectSystemLang() string                { return detectSystemLang() }
func (p *winPlatform) IsAdmin() bool                           { return isRunningAsAdmin() }
func (p *winPlatform) IsAutoStartEnabled() bool                { return isAutoStartEnabled() }
func (p *winPlatform) SetAutoStart(enable bool) error          { return setAutoStart(enable) }
func (p *winPlatform) SetSystemProxy(enable bool, addr string) { setWindowsProxy(enable, addr) }
func (p *winPlatform) CopyToClipboard(text string) error       { return copyToClipboard(text) }
func (p *winPlatform) OnThemeChanged(dark bool)                { setTitleBarTheme(trayHwnd, dark) }
func (p *winPlatform) ShowNotification(title, msg string)      { showTrayNotification(title, msg) }
func (p *winPlatform) AllowNotifications() bool                { return !allowQuit.Load() }
func (p *winPlatform) OnVPNStateChanged(bool)                  {}
func (p *winPlatform) ListInstalledApps() ([]kexecore.AppInfo, error) {
	return []kexecore.AppInfo{}, nil
}
func (p *winPlatform) OpenURL(rawURL string) error {
	return openExternalURL(rawURL)
}

func (p *winPlatform) OnQuit() {
	if p.onQuit != nil {
		p.onQuit()
	}
}

func (p *winPlatform) RestartAsAdmin() error {
	releaseSingleInstance()
	if err := restartAsAdmin(); err != nil {
		_ = ensureSingleInstance(windowTitle())
		return err
	}
	return nil
}

func (p *winPlatform) PrepareTUN(serverAddr string) (*net.Dialer, *net.Dialer, net.IP, error) {
	physIdx, physIP, err := tunengine.FindPhysicalInterface()
	if err != nil {
		return nil, nil, nil, err
	}
	serverIP := kexecore.ResolveServerIPv4(serverAddr)
	var physGW net.IP
	if gw, _, gwErr := tunengine.FindPhysicalGateway(serverIP); gwErr == nil {
		physGW = gw
	}

	p.mu.Lock()
	p.physIdx = physIdx
	p.physIP = physIP
	p.physGW = physGW
	p.serverIP = serverIP
	p.mu.Unlock()

	bd := tunengine.NewBoundDialer(physIdx, physIP, 4*time.Second)
	bud := tunengine.NewBoundUDPDialer(physIdx, physIP, 4*time.Second)
	return bd, bud, serverIP, nil
}

func (p *winPlatform) StartTUN(cb kexecore.TunCallbacks) (kexecore.TunHandle, string, error) {
	p.mu.Lock()
	physIdx := p.physIdx
	physIP := p.physIP
	physGW := p.physGW
	serverIP := p.serverIP
	p.mu.Unlock()

	eng, err := tunengine.StartWithInterface(physIdx, physIP, physGW, serverIP, cb.OnTCP, cb.OnUDP, cb.OnDNS)
	if err != nil {
		return nil, "", err
	}
	gwStr := "none"
	if physGW != nil {
		gwStr = physGW.String()
	}
	serverIPStr := ""
	if serverIP != nil {
		serverIPStr = serverIP.String()
	}
	logMsg := fmt.Sprintf("Адаптер %s поднят (NIC #%d, bypass %s -> %s)", tunengine.AdapterName, physIdx, serverIPStr, gwStr)
	return eng, logMsg, nil
}

func (p *winPlatform) CleanupTUN() {
	p.mu.Lock()
	p.physIdx = 0
	p.physIP = nil
	p.physGW = nil
	p.serverIP = nil
	p.mu.Unlock()
}
