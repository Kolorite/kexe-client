package main

import (
	_ "embed"
	"fmt"
	"net"
	"os"
	"runtime/debug"
	"sync/atomic"

	webview "github.com/jchv/go-webview2"
	"kexe-client/pkg/lves"
	"kexe-client/pkg/polnug"
)

//go:embed serverbin/mass-server-linux
var embeddedServerBin []byte

const (
	Version         = "1.2.0"
	ProtocolVersion = "1.1"
	PoolSize        = 2
)

var (
	dnsRes *lves.Resolver
	router *polnug.Router
)

func windowTitle() string {
	return "KEXE - MASS " + ProtocolVersion
}

func main() {
	if !ensureSingleInstance(windowTitle()) {
		return
	}
	defer releaseSingleInstance()

	chdirToExeDir()
	initPaths()
	initCrashLog()
	debug.SetMemoryLimit(256 << 20)
	atomic.StoreInt64(&lastPingMs, -1)

	cfg = loadConfig(configFilePath)
	if !ensureWebView2() {
		return
	}

	dnsRes = lves.NewResolver(cfg.DoHURLs)
	router = polnug.NewRouter(dnsRes, cfg.ForceDirect, cfg.ForceVPN, cfg.LvesPlus)
	dnsRes.SetSplitHooks(router.IsForceDirect, func(target string) (net.Conn, error) {
		if !vpnActive.Load() {
			return nil, fmt.Errorf("vpn inactive")
		}
		return getStream(target)
	})
	router.SetLogger(func(target, reason string, direct bool) {
		kind := "mass"
		if direct {
			kind = "direct"
		}
		addLog(reason, target, kind, direct)
	})

	ln, err := net.Listen("tcp", cfg.SocksAddr)
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			os.Exit(1)
		}
		cfg.SocksAddr = ln.Addr().String()
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				continue
			}
			go handleSocks5(c)
		}
	}()

	w := webview.New(false)
	defer w.Destroy()

	forceQuit := func() {
		allowQuit.Store(true)
		removeTrayIcon()
		w.Terminate()
	}

	url := startLocalAPI(forceQuit)
	addLog("KEXE", "Client v"+Version+" started (MASS "+ProtocolVersion+")", "sys", false)

	w.SetTitle(windowTitle())
	w.SetSize(440, 700, webview.HintMin)
	w.SetSize(440, 700, webview.HintNone)

	startMinimized := false
	for _, arg := range os.Args[1:] {
		if arg == "--minimized" {
			startMinimized = true
			break
		}
	}

	if hwnd := uintptr(w.Window()); hwnd != 0 {
		initTray(hwnd, cfg.Theme != "light", func() { _ = toggleVPN() }, forceQuit)
		if startMinimized {
			hideMainWindow()
		}
	}

	w.Navigate(url)
	w.Run()

	removeTrayIcon()
	disconnectMASS()
}
