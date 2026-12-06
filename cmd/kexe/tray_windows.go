//go:build windows

package main

import (
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"kexe-client/pkg/kexecore"
)

const (
	wmClose           = 0x0010
	wmQueryEndSession = 0x0011
	wmEndSession      = 0x0016
	wmSetIcon         = 0x0080
	wmNcActivate      = 0x0086
	wmApp             = 0x8000
	wmTray            = wmApp + 1
	wmShowApp         = wmApp + 2
	wmNull            = 0x0000
	wmLButtonUp       = 0x0202
	wmLButtonDblClk   = 0x0203
	wmRButtonUp       = 0x0205

	swHide    = 0
	swShow    = 5
	swRestore = 9

	imageIcon      = 1
	lrDefaultColor = 0x00000000
	lrShared       = 0x00008000

	smCxIcon   = 11
	smCyIcon   = 12
	smCxSmIcon = 49
	smCySmIcon = 50

	nimAdd     = 0x00000000
	nimModify  = 0x00000001
	nimDelete  = 0x00000002
	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004
	nifInfo    = 0x00000010
	niifInfo   = 0x00000001

	mfString    = 0x00000000
	mfSeparator = 0x00000800

	tpmLeftAlign   = 0x0000
	tpmBottomAlign = 0x0020
	tpmRightButton = 0x0002
	tpmNonotify    = 0x0080
	tpmReturnCmd   = 0x0100

	idMenuOpen   = 1001
	idMenuToggle = 1002
	idMenuExit   = 1003

	msgfltAllow = 1
)

type notifyIconData struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         windows.GUID
	hBalloonIcon     uintptr
}

type winPoint struct {
	X int32
	Y int32
}

var (
	modUser32                       = windows.NewLazySystemDLL("user32.dll")
	modShell32                      = windows.NewLazySystemDLL("shell32.dll")
	modKernel32                     = windows.NewLazySystemDLL("kernel32.dll")
	modDwmAPI                       = windows.NewLazySystemDLL("dwmapi.dll")
	procGetModuleHandleW            = modKernel32.NewProc("GetModuleHandleW")
	procCreateMutexW                = modKernel32.NewProc("CreateMutexW")
	procGetSystemMetrics            = modUser32.NewProc("GetSystemMetrics")
	procFindWindowW                 = modUser32.NewProc("FindWindowW")
	procChangeWindowMessageFilterEx = modUser32.NewProc("ChangeWindowMessageFilterEx")
	procSetWindowLongPtrW           = modUser32.NewProc("SetWindowLongPtrW")
	procSetClassLongPtrW            = modUser32.NewProc("SetClassLongPtrW")
	procCallWindowProcW             = modUser32.NewProc("CallWindowProcW")
	procShowWindow                  = modUser32.NewProc("ShowWindow")
	procSetForegroundWindow         = modUser32.NewProc("SetForegroundWindow")
	procSendMessageW                = modUser32.NewProc("SendMessageW")
	procPostMessageW                = modUser32.NewProc("PostMessageW")
	procLoadImageW                  = modUser32.NewProc("LoadImageW")
	procCreatePopupMenu             = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW                 = modUser32.NewProc("AppendMenuW")
	procTrackPopupMenu              = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenu                 = modUser32.NewProc("DestroyMenu")
	procGetCursorPos                = modUser32.NewProc("GetCursorPos")
	procShellNotifyIconW            = modShell32.NewProc("Shell_NotifyIconW")
	procDwmSetWindowAttribute       = modDwmAPI.NewProc("DwmSetWindowAttribute")

	singleInstanceMutex windows.Handle
	trayHwnd            uintptr
	oldWndProc          uintptr
	trayAdded           atomic.Bool
	allowQuit           atomic.Bool
	trayOnToggle        func()
	trayOnExit          func()
	trayApp             *kexecore.App
	trayWndProcCB       uintptr
)

// ensureSingleInstance wakes the existing window and prevents duplicate tray processes.
func ensureSingleInstance(windowTitle string) bool {
	namePtr, err := syscall.UTF16PtrFromString("Local\\KEXE_MASS_SINGLE_INSTANCE_V1")
	if err != nil {
		return true
	}
	h, _, callErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(namePtr)))
	if (h != 0 && callErr == windows.ERROR_ALREADY_EXISTS) || (h == 0 && callErr == windows.ERROR_ACCESS_DENIED) {
		if h != 0 {
			_ = windows.CloseHandle(windows.Handle(h))
		}
		if titlePtr, terr := syscall.UTF16PtrFromString(windowTitle); terr == nil {
			if hwnd, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(titlePtr))); hwnd != 0 {
				procPostMessageW.Call(hwnd, wmShowApp, 0, 0)
			}
		}
		return false
	}
	if h != 0 {
		singleInstanceMutex = windows.Handle(h)
	}
	return true
}

func releaseSingleInstance() {
	if singleInstanceMutex != 0 {
		_ = windows.CloseHandle(singleInstanceMutex)
		singleInstanceMutex = 0
	}
}

func setTitleBarTheme(hwnd uintptr, dark bool) {
	if hwnd == 0 {
		return
	}
	var val int32
	if dark {
		val = 1
	}
	r, _, _ := procDwmSetWindowAttribute.Call(hwnd, 20, uintptr(unsafe.Pointer(&val)), unsafe.Sizeof(val))
	if r != 0 {
		procDwmSetWindowAttribute.Call(hwnd, 19, uintptr(unsafe.Pointer(&val)), unsafe.Sizeof(val))
	}
	procSendMessageW.Call(hwnd, wmNcActivate, 0, 0)
	procSendMessageW.Call(hwnd, wmNcActivate, 1, 0)
}

func loadResourceIcon(name string, cx, cy uintptr) uintptr {
	hInst, _, _ := procGetModuleHandleW.Call(0)
	if hInst == 0 {
		return 0
	}
	resName, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0
	}
	h, _, _ := procLoadImageW.Call(hInst, uintptr(unsafe.Pointer(resName)), imageIcon, cx, cy, lrDefaultColor|lrShared)
	return h
}

func initTray(hwnd uintptr, app *kexecore.App, onToggle func(), onExit func()) {
	trayApp = app
	darkMode := app.Theme() != "light"
	trayHwnd = hwnd
	trayOnToggle = onToggle
	trayOnExit = onExit

	// Allow non-elevated shortcut launches to wake an elevated window (UIPI).
	if procChangeWindowMessageFilterEx.Find() == nil {
		procChangeWindowMessageFilterEx.Call(hwnd, wmShowApp, msgfltAllow, 0)
	}

	setTitleBarTheme(hwnd, darkMode)

	cxBig, _, _ := procGetSystemMetrics.Call(smCxIcon)
	cyBig, _, _ := procGetSystemMetrics.Call(smCyIcon)
	cxSmall, _, _ := procGetSystemMetrics.Call(smCxSmIcon)
	cySmall, _, _ := procGetSystemMetrics.Call(smCySmIcon)
	if cxBig == 0 {
		cxBig, cyBig = 32, 32
	}
	if cxSmall == 0 {
		cxSmall, cySmall = 16, 16
	}

	hIconBig := loadResourceIcon("APP", cxBig, cyBig)
	hIconSmall := loadResourceIcon("APP", cxSmall, cySmall)
	hTrayIcon := loadResourceIcon("TRAY", cxSmall, cySmall)
	if hTrayIcon == 0 {
		hTrayIcon = hIconSmall
	}

	if hIconBig != 0 {
		procSendMessageW.Call(hwnd, wmSetIcon, 1, hIconBig)
		procSetClassLongPtrW.Call(hwnd, ^uintptr(13), hIconBig)
	}
	if hIconSmall != 0 {
		procSendMessageW.Call(hwnd, wmSetIcon, 0, hIconSmall)
		procSetClassLongPtrW.Call(hwnd, ^uintptr(33), hIconSmall)
	}

	var nid notifyIconData
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = hwnd
	nid.uID = 1
	nid.uFlags = nifMessage | nifIcon | nifTip
	nid.uCallbackMessage = wmTray
	nid.hIcon = hTrayIcon
	tip, _ := syscall.UTF16FromString("KEXE - MASS " + kexecore.ProtocolVersion)
	copy(nid.szTip[:len(nid.szTip)-1], tip)

	r, _, _ := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
	if r != 0 {
		trayAdded.Store(true)
	}

	trayWndProcCB = syscall.NewCallback(trayWndProc)
	oldWndProc, _, _ = procSetWindowLongPtrW.Call(hwnd, ^uintptr(3), trayWndProcCB)
}

func showTrayNotification(title, msg string) {
	if !trayAdded.Load() || trayHwnd == 0 {
		return
	}
	var nid notifyIconData
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = trayHwnd
	nid.uID = 1
	nid.uFlags = nifInfo
	nid.dwInfoFlags = niifInfo
	if t16, err := syscall.UTF16FromString(title); err == nil {
		copy(nid.szInfoTitle[:len(nid.szInfoTitle)-1], t16)
	}
	if m16, err := syscall.UTF16FromString(msg); err == nil {
		copy(nid.szInfo[:len(nid.szInfo)-1], m16)
	}
	procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func removeTrayIcon() {
	if !trayAdded.Swap(false) || trayHwnd == 0 {
		return
	}
	var nid notifyIconData
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = trayHwnd
	nid.uID = 1
	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func hideMainWindow() {
	if trayHwnd == 0 {
		return
	}
	procShowWindow.Call(trayHwnd, swHide)
}

func showMainWindow() {
	if trayHwnd == 0 {
		return
	}
	procShowWindow.Call(trayHwnd, swShow)
	procShowWindow.Call(trayHwnd, swRestore)
	procSetForegroundWindow.Call(trayHwnd)
}

func showTrayContextMenu(hwnd uintptr) {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	sOpen, _ := syscall.UTF16PtrFromString(trayApp.Tr("Открыть KEXE", "Open KEXE"))
	toggleLabel := trayApp.Tr("Подключить MASS", "Connect MASS")
	if trayApp.IsActive() {
		toggleLabel = trayApp.Tr("Отключить MASS", "Disconnect MASS")
	}
	sToggle, _ := syscall.UTF16PtrFromString(toggleLabel)
	sExit, _ := syscall.UTF16PtrFromString(trayApp.Tr("Выход", "Exit"))

	procAppendMenuW.Call(hMenu, mfString, idMenuOpen, uintptr(unsafe.Pointer(sOpen)))
	procAppendMenuW.Call(hMenu, mfString, idMenuToggle, uintptr(unsafe.Pointer(sToggle)))
	procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	procAppendMenuW.Call(hMenu, mfString, idMenuExit, uintptr(unsafe.Pointer(sExit)))

	var pt winPoint
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindow.Call(hwnd)

	cmd, _, _ := procTrackPopupMenu.Call(
		hMenu,
		tpmLeftAlign|tpmBottomAlign|tpmRightButton|tpmNonotify|tpmReturnCmd,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		hwnd,
		0,
	)
	procPostMessageW.Call(hwnd, wmNull, 0, 0)

	switch cmd {
	case idMenuOpen:
		showMainWindow()
	case idMenuToggle:
		if trayOnToggle != nil {
			go trayOnToggle()
		}
	case idMenuExit:
		if trayOnExit != nil {
			trayOnExit()
		}
	}
}

func trayWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmQueryEndSession:
		return 1
	case wmEndSession:
		if wParam != 0 {
			allowQuit.Store(true)
			trayApp.Disconnect()
			removeTrayIcon()
		}
		return 0
	case wmClose:
		if !allowQuit.Load() && trayAdded.Load() {
			procShowWindow.Call(hwnd, swHide)
			return 0
		}
	case wmShowApp:
		showMainWindow()
		return 0
	case wmTray:
		switch lParam {
		case wmLButtonUp, wmLButtonDblClk:
			showMainWindow()
		case wmRButtonUp:
			showTrayContextMenu(hwnd)
		}
		return 0
	}
	return callOldWndProc(hwnd, msg, wParam, lParam)
}

func callOldWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	r, _, _ := procCallWindowProcW.Call(oldWndProc, hwnd, msg, wParam, lParam)
	return r
}
