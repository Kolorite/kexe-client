//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	runRegPath   = `Software\Microsoft\Windows\CurrentVersion\Run`
	runValueName = "KEXE"
	schedTask    = "KEXE_AutoStart"

	mbOKCancel    = 0x00000001
	mbIconWarning = 0x00000030
	idOK          = 1
)

var (
	procGetUserDefaultUILang = modKernel32.NewProc("GetUserDefaultUILanguage")
	procMessageBoxW          = modUser32.NewProc("MessageBoxW")

	autoStartMu     sync.Mutex
	autoStartInited bool
	autoStartCached bool
)

func detectSystemLang() string {
	r, _, _ := procGetUserDefaultUILang.Call()
	primaryLang := uint16(r) & 0x03FF
	if primaryLang == 0x19 {
		return "ru"
	}
	return "en"
}

func runSchtasks(args ...string) error {
	cmd := exec.Command("schtasks", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run()
}

func hasRegistryAutoStart() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, runRegPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	val, _, err := k.GetStringValue(runValueName)
	return err == nil && val != ""
}

func hasTaskAutoStart() bool {
	return runSchtasks("/Query", "/TN", schedTask) == nil
}

func isAutoStartEnabled() bool {
	autoStartMu.Lock()
	defer autoStartMu.Unlock()
	if !autoStartInited {
		autoStartCached = hasTaskAutoStart() || hasRegistryAutoStart()
		autoStartInited = true
	}
	return autoStartCached
}

func deleteRegistryAutoStart() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, runRegPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	err = k.DeleteValue(runValueName)
	if err == registry.ErrNotExist {
		return nil
	}
	return err
}

func setAutoStart(enable bool) error {
	autoStartMu.Lock()
	defer autoStartMu.Unlock()

	if !enable {
		_ = runSchtasks("/Delete", "/TN", schedTask, "/F")
		err := deleteRegistryAutoStart()
		autoStartCached = false
		autoStartInited = true
		return err
	}

	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmdLine := fmt.Sprintf(`"%s" --minimized`, exe)

	// Prefer elevated Task Scheduler entry when running as Admin so TUN launches without UAC on logon.
	if isRunningAsAdmin() {
		if terr := runSchtasks("/Create", "/F", "/SC", "ONLOGON", "/RL", "HIGHEST", "/TN", schedTask, "/TR", cmdLine); terr == nil {
			_ = deleteRegistryAutoStart()
			autoStartCached = true
			autoStartInited = true
			return nil
		}
	}

	// Fallback to HKCU Run key for non-admin sessions.
	k, err := registry.OpenKey(registry.CURRENT_USER, runRegPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.SetStringValue(runValueName, cmdLine); err != nil {
		return err
	}
	autoStartCached = true
	autoStartInited = true
	return nil
}

func hasWebView2Runtime() bool {
	const guid = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
	checks := []struct {
		root registry.Key
		path string
	}{
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\` + guid},
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\EdgeUpdate\Clients\` + guid},
		{registry.CURRENT_USER, `Software\Microsoft\EdgeUpdate\Clients\` + guid},
	}
	for _, c := range checks {
		k, err := registry.OpenKey(c.root, c.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		pv, _, err := k.GetStringValue("pv")
		_ = k.Close()
		if err == nil && pv != "" && pv != "0.0.0.0" {
			return true
		}
	}
	return false
}

// ensureWebView2 alerts the user on legacy Windows 10 builds missing WebView2 Runtime.
func ensureWebView2(tr func(ru, en string) string) bool {
	if hasWebView2Runtime() {
		return true
	}
	title := tr("KEXE - требуется WebView2", "KEXE - WebView2 Required")
	msg := tr(
		"Для работы интерфейса KEXE требуется компонент Microsoft Edge WebView2 Runtime.\n\nНажмите ОК, чтобы открыть официальную страницу загрузки Microsoft.",
		"KEXE requires Microsoft Edge WebView2 Runtime to display its interface.\n\nClick OK to open the official Microsoft download page.",
	)
	tPtr, _ := syscall.UTF16PtrFromString(title)
	mPtr, _ := syscall.UTF16PtrFromString(msg)
	ret, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), mbOKCancel|mbIconWarning)
	if ret == idOK {
		verb, _ := syscall.UTF16PtrFromString("open")
		urlPtr, _ := syscall.UTF16PtrFromString("https://developer.microsoft.com/en-us/microsoft-edge/webview2/")
		_ = windows.ShellExecute(0, verb, urlPtr, nil, nil, 1)
	}
	return false
}
