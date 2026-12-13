//go:build android

package mobile

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"kexe-client/pkg/kexecore"
	"kexe-client/pkg/tunengine"
)

// PlatformBridge is implemented in Kotlin and passed to Start.
type PlatformBridge interface {
	ProtectSocket(fd int32) bool
	StartVPN(excludedAppsCSV string, splitMode string) (int32, error)
	StopVPN()
	CopyToClipboard(text string) error
	SystemLang() string
	OnVPNStateChanged(active bool)
	ListInstalledApps() (string, error)
	OpenURL(rawURL string) error
	IsAutoStartEnabled() bool
	SetAutoStart(enable bool) error
}

type androidPlatform struct {
	dataDir string
	mu      sync.RWMutex
	bridge  PlatformBridge
}

func (p *androidPlatform) setBridge(b PlatformBridge) {
	p.mu.Lock()
	p.bridge = b
	p.mu.Unlock()
}

func (p *androidPlatform) getBridge() PlatformBridge {
	p.mu.RLock()
	b := p.bridge
	p.mu.RUnlock()
	return b
}

func (p *androidPlatform) OS() string            { return "android" }
func (p *androidPlatform) DataDir() string       { return p.dataDir }
func (p *androidPlatform) IsAdmin() bool         { return true }
func (p *androidPlatform) RestartAsAdmin() error { return errors.New("not applicable on Android") }
func (p *androidPlatform) IsAutoStartEnabled() bool {
	if b := p.getBridge(); b != nil {
		return b.IsAutoStartEnabled()
	}
	return false
}
func (p *androidPlatform) SetAutoStart(enable bool) error {
	if b := p.getBridge(); b != nil {
		return b.SetAutoStart(enable)
	}
	return errors.New("android bridge unavailable")
}
func (p *androidPlatform) SetSystemProxy(bool, string)     {}
func (p *androidPlatform) OnThemeChanged(bool)             {}
func (p *androidPlatform) ShowNotification(string, string) {}
func (p *androidPlatform) AllowNotifications() bool        { return false }
func (p *androidPlatform) OnQuit()                         {}

func (p *androidPlatform) DetectSystemLang() string {
	if b := p.getBridge(); b != nil {
		if l := b.SystemLang(); l == "ru" || l == "en" {
			return l
		}
	}
	return "en"
}

func (p *androidPlatform) CopyToClipboard(text string) error {
	if b := p.getBridge(); b != nil {
		return b.CopyToClipboard(text)
	}
	return errors.New("android clipboard bridge unavailable")
}

func (p *androidPlatform) OnVPNStateChanged(active bool) {
	if b := p.getBridge(); b != nil {
		b.OnVPNStateChanged(active)
	}
}

func (p *androidPlatform) ListInstalledApps() ([]kexecore.AppInfo, error) {
	b := p.getBridge()
	if b == nil {
		return nil, errors.New("android bridge unavailable")
	}
	raw, err := b.ListInstalledApps()
	if err != nil {
		return nil, err
	}
	var apps []kexecore.AppInfo
	if err := json.Unmarshal([]byte(raw), &apps); err != nil {
		return nil, err
	}
	return apps, nil
}

func (p *androidPlatform) OpenURL(rawURL string) error {
	b := p.getBridge()
	if b == nil {
		return errors.New("android bridge unavailable")
	}
	return b.OpenURL(rawURL)
}

func (p *androidPlatform) PrepareTUN(serverAddr string) (*net.Dialer, *net.Dialer, net.IP, error) {
	d := tunengine.NewProtectedDialer(func(fd int) bool {
		if b := p.getBridge(); b != nil {
			return b.ProtectSocket(int32(fd))
		}
		return false
	}, 4*time.Second)
	serverIP := kexecore.ResolveServerIPv4(serverAddr)
	return d, d, serverIP, nil
}

func (p *androidPlatform) StartTUN(cb kexecore.TunCallbacks) (kexecore.TunHandle, string, error) {
	b := p.getBridge()
	if b == nil {
		return nil, "", errors.New("android VPN bridge unavailable")
	}
	fd, err := b.StartVPN(strings.Join(cb.ExcludedApps, ","), cb.AppSplitMode)
	if err != nil {
		return nil, "", err
	}
	if fd < 0 {
		return nil, "", errors.New("VPN permission denied or interface failed")
	}
	eng, err := tunengine.StartFromFD(int(fd), 1500, cb.OnTCP, cb.OnUDP, cb.OnDNS)
	if err != nil {
		b.StopVPN()
		return nil, "", err
	}
	return eng, fmt.Sprintf("Android VpnService TUN active (fd=%d)", fd), nil
}

func (p *androidPlatform) CleanupTUN() {
	if b := p.getBridge(); b != nil {
		b.StopVPN()
	}
}

var (
	mobileMu   sync.Mutex
	mobileApp  *kexecore.App
	mobilePlat *androidPlatform
	mobileURL  string
)

func Start(dataDir string, bridge PlatformBridge) (string, error) {
	mobileMu.Lock()
	defer mobileMu.Unlock()

	if mobileApp != nil {
		mobilePlat.setBridge(bridge)
		return mobileURL, nil
	}

	debug.SetMemoryLimit(192 << 20)
	plat := &androidPlatform{
		dataDir: dataDir,
		bridge:  bridge,
	}
	app := kexecore.New(plat)
	u, err := app.Start()
	if err != nil {
		return "", err
	}
	mobilePlat = plat
	mobileApp = app
	mobileURL = u
	return u, nil
}

func Disconnect() {
	mobileMu.Lock()
	app := mobileApp
	mobileMu.Unlock()
	if app != nil {
		app.Disconnect()
	}
}

func OnNetworkChanged() {
	mobileMu.Lock()
	app := mobileApp
	mobileMu.Unlock()
	if app != nil {
		app.OnNetworkChanged()
	}
}

func Toggle() error {
	mobileMu.Lock()
	app := mobileApp
	mobileMu.Unlock()
	if app == nil {
		return errors.New("KEXE core not started")
	}
	return app.ToggleVPN()
}

func IsActive() bool {
	mobileMu.Lock()
	app := mobileApp
	mobileMu.Unlock()
	if app == nil {
		return false
	}
	return app.IsActive()
}
