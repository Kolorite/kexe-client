//go:build windows

package main

import (
	"os"
	"runtime/debug"

	webview "github.com/jchv/go-webview2"
	"kexe-client/pkg/kexecore"
	"kexe-client/pkg/tunengine"
)

func windowTitle() string {
	return "KEXE - MASS " + kexecore.ProtocolVersion
}

func main() {
	if !ensureSingleInstance(windowTitle()) {
		return
	}
	defer releaseSingleInstance()
	tunengine.CleanupWindowsNRPT()

	chdirToExeDir()
	dataDir := resolveWindowsDataDir()
	initCrashLog(dataDir)
	debug.SetMemoryLimit(256 << 20)

	plat := &winPlatform{dataDir: dataDir}
	app := kexecore.New(plat)

	if !ensureWebView2(app.Tr) {
		return
	}

	w := webview.New(false)
	defer w.Destroy()

	forceQuit := func() {
		allowQuit.Store(true)
		removeTrayIcon()
		w.Terminate()
	}
	plat.onQuit = forceQuit

	url, err := app.Start()
	if err != nil {
		os.Exit(1)
	}
	startWindowsNetWatcher(app)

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
		initTray(hwnd, app, func() { _ = app.ToggleVPN() }, forceQuit)
		if startMinimized {
			hideMainWindow()
		}
	}

	w.Navigate(url)
	w.Run()

	removeTrayIcon()
	app.Disconnect()
}
