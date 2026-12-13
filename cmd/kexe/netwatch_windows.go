//go:build windows

package main

import (
	"net"
	"time"

	"golang.org/x/sys/windows"
	"kexe-client/pkg/kexecore"
	"kexe-client/pkg/tunengine"
)

var (
	modIPHlpWatch        = windows.NewLazySystemDLL("iphlpapi.dll")
	procNotifyAddrChange = modIPHlpWatch.NewProc("NotifyAddrChange")
)

// startWindowsNetWatcher monitors physical NIC changes (e.g., Wi-Fi <-> Ethernet/modem)
// while ignoring virtual MASS-TUN adapter creation events.
func startWindowsNetWatcher(app *kexecore.App) {
	if procNotifyAddrChange.Find() != nil {
		return
	}
	go func() {
		lastIdx, lastIP, _ := tunengine.FindPhysicalInterface()
		var lastTrigger time.Time

		for {
			r1, _, _ := procNotifyAddrChange.Call(0, 0)
			if r1 != 0 {
				time.Sleep(5 * time.Second)
				continue
			}
			// Debounce rapid interface state transitions.
			time.Sleep(1500 * time.Millisecond)

			idx, ip, err := tunengine.FindPhysicalInterface()
			if err != nil {
				continue
			}
			changed := idx != lastIdx || !ipEqual(ip, lastIP)
			lastIdx, lastIP = idx, ip

			if !changed || !app.IsActive() {
				continue
			}
			if time.Since(lastTrigger) < 4*time.Second {
				continue
			}
			lastTrigger = time.Now()
			app.OnNetworkChanged()
		}
	}()
}

func ipEqual(a, b net.IP) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.Equal(b)
}
