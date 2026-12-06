package kexecore

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"kexe-client/pkg/lves"
	"kexe-client/pkg/polnug"
)

type LogEntry struct {
	Time   string `json:"time"`
	Tag    string `json:"tag"`
	Target string `json:"target"`
	Direct bool   `json:"direct"`
	Kind   string `json:"kind"`
}

type App struct {
	plat           Platform
	dataDir        string
	configFilePath string

	cfg   Config
	cfgMu sync.RWMutex

	dnsRes *lves.Resolver
	router *polnug.Router

	lastError string
	errMu     sync.RWMutex

	deployMu      sync.Mutex
	deployRunning bool
	deployLogs    []string
	deployErr     string
	deployDone    bool

	apiToken string
	logsMu   sync.Mutex
	logs     []LogEntry

	vpnActive     atomic.Bool
	toggleMu      sync.Mutex
	tunneledCount atomic.Uint64
	bypassedCount atomic.Uint64
	rotationsCnt  atomic.Uint64
	lastPingMs    atomic.Int64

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

	tunEng          TunHandle
	directDialer    *net.Dialer
	directUDPDialer *net.Dialer
}

func New(plat Platform) *App {
	dir := plat.DataDir()
	if dir == "" {
		dir = "."
	}
	_ = os.MkdirAll(dir, 0700)

	a := &App{
		plat:           plat,
		dataDir:        dir,
		configFilePath: filepath.Join(dir, "config.json"),
	}
	a.lastPingMs.Store(-1)
	a.cfg = loadConfig(a.configFilePath, plat)

	a.dnsRes = lves.NewResolver(a.cfg.DoHURLs)
	a.router = polnug.NewRouter(a.dnsRes, a.cfg.ForceDirect, a.cfg.ForceVPN, a.cfg.LvesPlus)
	a.dnsRes.SetSplitHooks(a.router.IsForceDirect, func(target string) (net.Conn, error) {
		if !a.vpnActive.Load() {
			return nil, fmt.Errorf("vpn inactive")
		}
		return a.getStream(target)
	})
	a.router.SetLogger(func(target, reason string, direct bool) {
		kind := "mass"
		if direct {
			kind = "direct"
		}
		a.addLog(reason, target, kind, direct)
	})

	return a
}

func (a *App) Start() (string, error) {
	if a.plat.OS() != "android" {
		a.cfgMu.Lock()
		socksAddr := a.cfg.SocksAddr
		a.cfgMu.Unlock()

		ln, err := net.Listen("tcp", socksAddr)
		if err != nil {
			ln, err = net.Listen("tcp", "127.0.0.1:0")
			if err == nil {
				a.cfgMu.Lock()
				a.cfg.SocksAddr = ln.Addr().String()
				a.cfgMu.Unlock()
			}
		}
		if err == nil {
			go func() {
				for {
					c, acceptErr := ln.Accept()
					if acceptErr != nil {
						continue
					}
					go a.handleSocks5(c)
				}
			}()
		}
	}

	url, err := a.startLocalAPI()
	if err != nil {
		return "", err
	}
	a.addLog("KEXE", "Client v"+Version+" started (MASS "+ProtocolVersion+" / "+a.plat.OS()+")", "sys", false)
	return url, nil
}

func (a *App) GetLang() string {
	a.cfgMu.RLock()
	l := a.cfg.Lang
	a.cfgMu.RUnlock()
	if l != "ru" && l != "en" {
		return "en"
	}
	return l
}

func (a *App) Tr(ru, en string) string {
	if a.GetLang() == "ru" {
		return ru
	}
	return en
}

func (a *App) Theme() string {
	a.cfgMu.RLock()
	t := a.cfg.Theme
	a.cfgMu.RUnlock()
	if t != "light" {
		return "dark"
	}
	return t
}

func (a *App) IsActive() bool {
	return a.vpnActive.Load()
}

func (a *App) ToggleVPN() error {
	return a.toggleVPN()
}

func (a *App) Disconnect() {
	a.disconnectMASS()
}

func (a *App) addLog(tag, target, kind string, direct bool) {
	a.logsMu.Lock()
	defer a.logsMu.Unlock()
	a.logs = append(a.logs, LogEntry{
		Time:   time.Now().Format("15:04:05"),
		Tag:    tag,
		Target: target,
		Direct: direct,
		Kind:   kind,
	})
	if len(a.logs) > 200 {
		a.logs = a.logs[len(a.logs)-200:]
	}
}

func (a *App) setErr(msg string) {
	a.errMu.Lock()
	a.lastError = msg
	a.errMu.Unlock()
	if msg != "" {
		a.addLog("ERROR", msg, "err", false)
	}
}

func (a *App) getErr() string {
	a.errMu.RLock()
	defer a.errMu.RUnlock()
	return a.lastError
}

func (a *App) getActiveProfile() (Profile, bool) {
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	if len(a.cfg.Profiles) == 0 {
		return Profile{}, false
	}
	for _, p := range a.cfg.Profiles {
		if p.ID == a.cfg.ActiveProfileID {
			return p, true
		}
	}
	return a.cfg.Profiles[0], true
}