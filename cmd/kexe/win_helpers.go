//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"
)

var (
	modWininet            = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOption = modWininet.NewProc("InternetSetOptionW")
	crashLogFile          *os.File
)

func chdirToExeDir() {
	if exe, err := os.Executable(); err == nil {
		_ = os.Chdir(filepath.Dir(exe))
	}
}

func resolveWindowsDataDir() string {
	exeDir := "."
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}

	var dir string
	if _, err := os.Stat(filepath.Join(exeDir, "portable")); err == nil {
		dir = exeDir
	} else if uc, err := os.UserConfigDir(); err == nil && uc != "" {
		dir = filepath.Join(uc, "KEXE")
		_ = os.MkdirAll(dir, 0700)
	} else {
		dir = exeDir
	}

	cfgPath := filepath.Join(dir, "config.json")
	if _, err := os.Stat(cfgPath); os.IsNotExist(err) {
		for _, legacy := range []string{filepath.Join(exeDir, "config.json"), "config.json"} {
			if legacy == cfgPath {
				continue
			}
			if raw, rerr := os.ReadFile(legacy); rerr == nil && len(raw) > 2 {
				_ = os.WriteFile(cfgPath, raw, 0600)
				break
			}
		}
	}
	return dir
}

func initCrashLog(dataDir string) {
	f, err := os.OpenFile(filepath.Join(dataDir, "kexe-crash.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err == nil {
		crashLogFile = f
		os.Stderr = f
		_ = windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(f.Fd()))
	}
}

func isRunningAsAdmin() bool {
	var sid *windows.SID
	err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY,
		2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0,
		&sid,
	)
	if err != nil {
		return false
	}
	defer windows.FreeSid(sid)
	token := windows.Token(0)
	member, err := token.IsMember(sid)
	return err == nil && member
}

func restartAsAdmin() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cwd, _ := os.Getwd()
	verbPtr, _ := syscall.UTF16PtrFromString("runas")
	exePtr, _ := syscall.UTF16PtrFromString(exe)
	cwdPtr, _ := syscall.UTF16PtrFromString(cwd)
	argPtr, _ := syscall.UTF16PtrFromString("")
	return windows.ShellExecute(0, verbPtr, exePtr, argPtr, cwdPtr, 1)
}

func setWindowsProxy(enable bool, proxyAddr string) {
	regPath := `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	if enable {
		c1 := exec.Command("reg", "add", regPath, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f")
		c1.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = c1.Run()

		c2 := exec.Command("reg", "add", regPath, "/v", "ProxyServer", "/t", "REG_SZ", "/d", "socks="+proxyAddr, "/f")
		c2.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = c2.Run()
	} else {
		c := exec.Command("reg", "add", regPath, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f")
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = c.Run()
	}
	_, _, _ = procInternetSetOption.Call(0, 39, 0, 0)
	_, _, _ = procInternetSetOption.Call(0, 37, 0, 0)
}