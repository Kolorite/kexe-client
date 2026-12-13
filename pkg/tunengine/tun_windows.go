//go:build windows

package tunengine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
)

const IP_UNICAST_IF = 31

type mibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

var (
	modIPHlpAPI      = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetBestRoute = modIPHlpAPI.NewProc("GetBestRoute")
)

type Engine struct {
	gvisorCore
	adapter       *wintun.Adapter
	session       wintun.Session
	sessionActive bool
	physIfIndex   uint32
	physIP        net.IP
	bypassIP      string
	sendMu        sync.Mutex
	ctx           context.Context
	cancel        context.CancelFunc
	stopOnce      sync.Once
}

func (e *Engine) sendPacket(raw []byte) {
	e.sendMu.Lock()
	out, err := e.session.AllocateSendPacket(len(raw))
	if err == nil {
		copy(out, raw)
		e.session.SendPacket(out)
	}
	e.sendMu.Unlock()
}

func preloadWintunDLL() {
	if exe, err := os.Executable(); err == nil {
		dll := filepath.Join(filepath.Dir(exe), "wintun.dll")
		_, _ = windows.LoadLibrary(dll)
	}
	_, _ = windows.LoadLibrary("wintun.dll")
}

func FindPhysicalInterface() (uint32, net.IP, error) {
	conn, err := net.DialTimeout("udp4", "8.8.8.8:53", 2*time.Second)
	if err != nil {
		return 0, nil, fmt.Errorf("active network interface not found: %v", err)
	}
	localIP := conn.LocalAddr().(*net.UDPAddr).IP.To4()
	conn.Close()

	ifaces, err := net.Interfaces()
	if err != nil {
		return 0, nil, err
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if strings.Contains(iface.Name, AdapterName) {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() != nil && ipNet.IP.To4().Equal(localIP) {
				return uint32(iface.Index), localIP, nil
			}
		}
	}
	return 0, nil, errors.New("failed to detect physical network adapter index")
}

func FindPhysicalGateway(destIP net.IP) (net.IP, uint32, error) {
	if destIP == nil || destIP.To4() == nil {
		destIP = net.IPv4(8, 8, 8, 8)
	}
	v4 := destIP.To4()
	destAddr := binary.LittleEndian.Uint32(v4)
	var row mibIPForwardRow
	r1, _, err := procGetBestRoute.Call(
		uintptr(destAddr),
		0,
		uintptr(unsafe.Pointer(&row)),
	)
	if r1 != 0 {
		return nil, 0, fmt.Errorf("GetBestRoute(%d): %v", r1, err)
	}
	var gw [4]byte
	binary.LittleEndian.PutUint32(gw[:], row.ForwardNextHop)
	gwIP := net.IPv4(gw[0], gw[1], gw[2], gw[3])
	return gwIP, row.ForwardIfIndex, nil
}

func NewBoundDialer(ifIndex uint32, localIP net.IP, timeout time.Duration) *net.Dialer {
	var netOrderBytes [4]byte
	binary.BigEndian.PutUint32(netOrderBytes[:], ifIndex)
	optVal := int(*(*uint32)(unsafe.Pointer(&netOrderBytes[0])))

	return &net.Dialer{
		Timeout:   timeout,
		LocalAddr: &net.TCPAddr{IP: localIP},
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			_ = c.Control(func(fd uintptr) {
				sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, IP_UNICAST_IF, optVal)
			})
			return sockErr
		},
	}
}

func NewBoundUDPDialer(ifIndex uint32, localIP net.IP, timeout time.Duration) *net.Dialer {
	var netOrderBytes [4]byte
	binary.BigEndian.PutUint32(netOrderBytes[:], ifIndex)
	optVal := int(*(*uint32)(unsafe.Pointer(&netOrderBytes[0])))

	return &net.Dialer{
		Timeout:   timeout,
		LocalAddr: &net.UDPAddr{IP: localIP},
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			_ = c.Control(func(fd uintptr) {
				sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, IP_UNICAST_IF, optVal)
			})
			return sockErr
		},
	}
}

func runNetsh(args ...string) error {
	cmd := exec.Command("netsh", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("netsh %v: %v (%s)", args, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runRoute(args ...string) {
	cmd := exec.Command("route", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()
}

func StartWithInterface(
	physIdx uint32,
	physIP net.IP,
	physGW net.IP,
	bypassIP net.IP,
	onTCP func(routeTarget, rawTarget string) (net.Conn, bool, error),
	onUDP func(dstAddr string) (net.Conn, bool, error),
	onDNS func(query []byte) []byte,
) (*Engine, error) {
	preloadWintunDLL()

	var preWG sync.WaitGroup
	preWG.Add(2)
	go func() {
		defer preWG.Done()
		runRoute("delete", "0.0.0.0", "mask", "128.0.0.0", TunGateway)
	}()
	go func() {
		defer preWG.Done()
		runRoute("delete", "128.0.0.0", "mask", "128.0.0.0", TunGateway)
	}()

	var bypassStr string
	if bypassIP != nil && bypassIP.To4() != nil && !bypassIP.IsLoopback() && physGW != nil && !physGW.IsUnspecified() {
		bypassStr = bypassIP.To4().String()
		preWG.Add(1)
		go func() {
			defer preWG.Done()
			runRoute("delete", bypassStr, "mask", "255.255.255.255")
			runRoute("add", bypassStr, "mask", "255.255.255.255", physGW.String(), "metric", "1", "if", strconv.Itoa(int(physIdx)))
		}()
	}

	adapter, err := wintun.CreateAdapter(AdapterName, "MASS", nil)
	preWG.Wait()
	if err != nil {
		if bypassStr != "" {
			runRoute("delete", bypassStr, "mask", "255.255.255.255")
		}
		return nil, fmt.Errorf("Wintun: нужен запуск от Администратора + wintun.dll (%v)", err)
	}

	sess, err := adapter.StartSession(0x800000)
	if err != nil {
		_ = adapter.Close()
		if bypassStr != "" {
			runRoute("delete", bypassStr, "mask", "255.255.255.255")
		}
		return nil, err
	}

	if err := runNetsh("interface", "ip", "set", "address", "name="+AdapterName, "static", TunIP, TunMask); err != nil {
		sess.End()
		_ = adapter.Close()
		if bypassStr != "" {
			runRoute("delete", bypassStr, "mask", "255.255.255.255")
		}
		return nil, err
	}

	tunIdx := 0
	if iface, ierr := net.InterfaceByName(AdapterName); ierr == nil {
		tunIdx = iface.Index
	}

	var postWG sync.WaitGroup
	postWG.Add(3)
	go func() {
		defer postWG.Done()
		_ = runNetsh("interface", "ip", "set", "interface", "interface="+AdapterName, "metric=1")
		_ = runNetsh("interface", "ip", "set", "dns", "name="+AdapterName, "static", TunGateway, "primary")
		_ = runNetsh("interface", "ipv6", "set", "address", "interface="+AdapterName, "address=fd00:10:88::2", "store=active")
		_ = runNetsh("interface", "ipv6", "add", "route", "prefix=::/1", "interface="+AdapterName, "metric=1", "store=active")
		_ = runNetsh("interface", "ipv6", "add", "route", "prefix=8000::/1", "interface="+AdapterName, "metric=1", "store=active")
	}()
	go func() {
		defer postWG.Done()
		if tunIdx > 0 {
			runRoute("add", "0.0.0.0", "mask", "128.0.0.0", TunGateway, "metric", "5", "if", strconv.Itoa(tunIdx))
		} else {
			runRoute("add", "0.0.0.0", "mask", "128.0.0.0", TunGateway, "metric", "5")
		}
	}()
	go func() {
		defer postWG.Done()
		if tunIdx > 0 {
			runRoute("add", "128.0.0.0", "mask", "128.0.0.0", TunGateway, "metric", "5", "if", strconv.Itoa(tunIdx))
		} else {
			runRoute("add", "128.0.0.0", "mask", "128.0.0.0", TunGateway, "metric", "5")
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	eng := &Engine{
		gvisorCore: gvisorCore{
			OnTCP: onTCP,
			OnUDP: onUDP,
			OnDNS: onDNS,
		},
		adapter:       adapter,
		session:       sess,
		sessionActive: true,
		physIfIndex:   physIdx,
		physIP:        physIP,
		bypassIP:      bypassStr,
		ctx:           ctx,
		cancel:        cancel,
	}

	if err := eng.gvisorCore.init(1500); err != nil {
		postWG.Wait()
		eng.Stop()
		return nil, err
	}

	go eng.pumpTunToStack()
	go eng.gvisorCore.pumpOutbound(eng.ctx, func(raw []byte) {
		eng.sendPacket(raw)
	})

	postWG.Wait()
	return eng, nil
}

func (e *Engine) pumpTunToStack() {
	waitEvent := e.session.ReadWaitEvent()
	for {
		select {
		case <-e.ctx.Done():
			return
		default:
		}
		pkt, err := e.session.ReceivePacket()
		if err == windows.ERROR_NO_MORE_ITEMS {
			_, _ = windows.WaitForSingleObject(waitEvent, 100)
			continue
		}
		if err != nil {
			return
		}
		if len(pkt) > 0 && (pkt[0]>>4) == 6 {
			if rej := buildIPv6Reject(pkt); len(rej) > 0 {
				e.sendPacket(rej)
			}
		} else if rej := buildIPv4QUICReject(pkt); len(rej) > 0 {
			e.sendPacket(rej)
		} else {
			e.gvisorCore.injectIPv4(pkt)
		}
		e.session.ReleaseReceivePacket(pkt)
	}
}

func (e *Engine) Stop() {
	e.stopOnce.Do(func() {
		e.cancel()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			runRoute("delete", "0.0.0.0", "mask", "128.0.0.0", TunGateway)
		}()
		go func() {
			defer wg.Done()
			runRoute("delete", "128.0.0.0", "mask", "128.0.0.0", TunGateway)
			_ = runNetsh("interface", "ipv6", "delete", "route", "prefix=::/1", "interface="+AdapterName)
			_ = runNetsh("interface", "ipv6", "delete", "route", "prefix=8000::/1", "interface="+AdapterName)
		}()
		if e.bypassIP != "" {
			wg.Add(1)
			go func() {
				defer wg.Done()
				runRoute("delete", e.bypassIP, "mask", "255.255.255.255")
			}()
		}
		e.gvisorCore.close()
		if e.sessionActive {
			e.session.End()
		}
		if e.adapter != nil {
			_ = e.adapter.Close()
		}
		wg.Wait()
	})
}
