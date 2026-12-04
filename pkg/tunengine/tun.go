//go:build windows

package tunengine

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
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
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	AdapterName   = "MASS-TUN"
	TunIP         = "10.88.0.2"
	TunGateway    = "10.88.0.1"
	TunMask       = "255.255.255.0"
	IP_UNICAST_IF = 31
)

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
	adapter       *wintun.Adapter
	session       wintun.Session
	sessionActive bool
	ipStack       *stack.Stack
	linkEP        *channel.Endpoint
	physIfIndex   uint32
	physIP        net.IP
	bypassIP      string
	ctx           context.Context
	cancel        context.CancelFunc
	stopOnce      sync.Once

	OnTCP func(routeTarget, rawTarget string) (net.Conn, bool, error)
	OnUDP func(dstAddr string) (net.Conn, bool, error)
	OnDNS func(query []byte) []byte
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

	// Remove stale routes and install /32 VPS bypass while creating the Wintun adapter.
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

	// Configure TUN DNS and split default routes in parallel.
	var postWG sync.WaitGroup
	postWG.Add(3)
	go func() {
		defer postWG.Done()
		_ = runNetsh("interface", "ip", "set", "dns", "name="+AdapterName, "static", TunGateway, "primary")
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
		adapter:       adapter,
		session:       sess,
		sessionActive: true,
		physIfIndex:   physIdx,
		physIP:        physIP,
		bypassIP:      bypassStr,
		ctx:           ctx,
		cancel:        cancel,
		OnTCP:         onTCP,
		OnUDP:         onUDP,
		OnDNS:         onDNS,
	}

	if err := eng.initGVisor(); err != nil {
		postWG.Wait()
		eng.Stop()
		return nil, err
	}

	go eng.pumpTunToStack()
	go eng.pumpStackToTun()

	postWG.Wait()
	return eng, nil
}

func (e *Engine) initGVisor() error {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})

	ep := channel.New(1024, 1500, "")
	const nicID = tcpip.NICID(1)
	if tcpErr := s.CreateNIC(nicID, ep); tcpErr != nil {
		return fmt.Errorf("gvisor CreateNIC: %v", tcpErr)
	}
	_ = s.SetPromiscuousMode(nicID, true)
	_ = s.SetSpoofing(nicID, true)
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
	})

	tcpFwd := tcp.NewForwarder(s, 0, 2048, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		dstIP := id.LocalAddress.String()
		dstPort := id.LocalPort

		var wq waiter.Queue
		ep, tcpErr := r.CreateEndpoint(&wq)
		if tcpErr != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)

		clientConn := gonet.NewTCPConn(&wq, ep)
		go e.handleTCPFlow(clientConn, dstIP, dstPort)
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		dstIP := id.LocalAddress.String()
		dstPort := id.LocalPort

		var wq waiter.Queue
		ep, tcpErr := r.CreateEndpoint(&wq)
		if tcpErr != nil {
			return false
		}
		uConn := gonet.NewUDPConn(&wq, ep)

		go e.handleUDPFlow(uConn, dstIP, dstPort)
		return true
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	e.ipStack = s
	e.linkEP = ep
	return nil
}

func (e *Engine) handleTCPFlow(client net.Conn, dstIP string, dstPort uint16) {
	defer client.Close()

	rawTarget := net.JoinHostPort(dstIP, strconv.Itoa(int(dstPort)))
	routeTarget := rawTarget
	var initial []byte

	if dstPort == 443 {
		_ = client.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		var hdr [5]byte
		n, _ := io.ReadFull(client, hdr[:])
		if n > 0 {
			initial = append(initial, hdr[:n]...)
			if n == 5 && hdr[0] == 0x16 && hdr[1] == 0x03 {
				recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
				if recLen > 0 && recLen <= 8192 {
					body := make([]byte, recLen)
					bn, _ := io.ReadFull(client, body)
					if bn > 0 {
						initial = append(initial, body[:bn]...)
					}
				}
			}
			if sni := extractTLSSNI(initial); sni != "" {
				routeTarget = net.JoinHostPort(sni, "443")
			}
		}
		_ = client.SetReadDeadline(time.Time{})
	}

	if e.OnTCP == nil {
		return
	}
	remote, _, err := e.OnTCP(routeTarget, rawTarget)
	if err != nil {
		return
	}
	defer remote.Close()

	if len(initial) > 0 {
		if _, err := remote.Write(initial); err != nil {
			return
		}
	}

	done := make(chan struct{}, 1)
	go func() {
		_, _ = io.Copy(remote, client)
		_ = remote.Close()
		done <- struct{}{}
	}()
	_, _ = io.Copy(client, remote)
	_ = client.Close()
	<-done
}

func (e *Engine) handleUDPFlow(uConn *gonet.UDPConn, dstIP string, dstPort uint16) {
	defer uConn.Close()
	buf := make([]byte, 4096)
	_ = uConn.SetReadDeadline(time.Now().Add(15 * time.Second))
	n, err := uConn.Read(buf)
	if err != nil || n == 0 {
		return
	}

	if dstPort == 53 && e.OnDNS != nil {
		if reply := e.OnDNS(buf[:n]); len(reply) > 0 {
			_, _ = uConn.Write(reply)
		}
		for {
			_ = uConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			qn, qerr := uConn.Read(buf)
			if qerr != nil || qn == 0 {
				return
			}
			if reply := e.OnDNS(buf[:qn]); len(reply) > 0 {
				_, _ = uConn.Write(reply)
			}
		}
	}

	if dstPort == 443 {
		return
	}

	target := net.JoinHostPort(dstIP, strconv.Itoa(int(dstPort)))
	if e.OnUDP == nil {
		return
	}
	remote, isDirect, err := e.OnUDP(target)
	if err != nil {
		return
	}
	defer remote.Close()

	writeUDP := func(payload []byte) error {
		if isDirect {
			_, err := remote.Write(payload)
			return err
		}
		pkt := make([]byte, 2+len(payload))
		binary.BigEndian.PutUint16(pkt[:2], uint16(len(payload)))
		copy(pkt[2:], payload)
		_, err := remote.Write(pkt)
		return err
	}

	if err := writeUDP(buf[:n]); err != nil {
		return
	}

	go func() {
		b := make([]byte, 4096)
		for {
			_ = remote.SetReadDeadline(time.Now().Add(25 * time.Second))
			if isDirect {
				rn, rerr := remote.Read(b)
				if rerr != nil {
					_ = uConn.Close()
					return
				}
				_, _ = uConn.Write(b[:rn])
			} else {
				var lbuf [2]byte
				if _, rerr := io.ReadFull(remote, lbuf[:]); rerr != nil {
					_ = uConn.Close()
					return
				}
				plen := int(binary.BigEndian.Uint16(lbuf[:]))
				if plen > len(b) {
					_ = uConn.Close()
					return
				}
				if _, rerr := io.ReadFull(remote, b[:plen]); rerr != nil {
					_ = uConn.Close()
					return
				}
				_, _ = uConn.Write(b[:plen])
			}
		}
	}()

	for {
		_ = uConn.SetReadDeadline(time.Now().Add(25 * time.Second))
		cn, cerr := uConn.Read(buf)
		if cerr != nil {
			return
		}
		if err := writeUDP(buf[:cn]); err != nil {
			return
		}
	}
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
		if len(pkt) >= 20 && (pkt[0]>>4) == 4 {
			cp := append([]byte(nil), pkt...)
			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(cp),
			})
			e.linkEP.InjectInbound(ipv4.ProtocolNumber, pb)
			pb.DecRef()
		}
		e.session.ReleaseReceivePacket(pkt)
	}
}

func (e *Engine) pumpStackToTun() {
	for {
		pkt := e.linkEP.ReadContext(e.ctx)
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		if v != nil {
			raw := v.AsSlice()
			if len(raw) > 0 {
				out, err := e.session.AllocateSendPacket(len(raw))
				if err == nil {
					copy(out, raw)
					e.session.SendPacket(out)
				}
			}
			v.Release()
		}
		pkt.DecRef()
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
		}()
		if e.bypassIP != "" {
			wg.Add(1)
			go func() {
				defer wg.Done()
				runRoute("delete", e.bypassIP, "mask", "255.255.255.255")
			}()
		}
		if e.ipStack != nil {
			e.ipStack.Close()
		}
		if e.sessionActive {
			e.session.End()
		}
		if e.adapter != nil {
			_ = e.adapter.Close()
		}
		wg.Wait()
	})
}

func extractTLSSNI(data []byte) string {
	if len(data) < 43 || data[0] != 0x16 || data[5] != 0x01 {
		return ""
	}
	pos := 43
	if pos >= len(data) {
		return ""
	}
	sessIDLen := int(data[pos])
	pos += 1 + sessIDLen
	if pos+2 > len(data) {
		return ""
	}
	cipherLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + cipherLen
	if pos+1 > len(data) {
		return ""
	}
	compLen := int(data[pos])
	pos += 1 + compLen
	if pos+2 > len(data) {
		return ""
	}
	extTotalLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	end := pos + extTotalLen
	if end > len(data) {
		end = len(data)
	}
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			break
		}
		if extType == 0x0000 && extLen >= 5 {
			listLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
			p := pos + 2
			listEnd := p + listLen
			if listEnd > pos+extLen {
				listEnd = pos + extLen
			}
			for p+3 <= listEnd {
				nameType := data[p]
				nameLen := int(binary.BigEndian.Uint16(data[p+1 : p+3]))
				p += 3
				if p+nameLen > listEnd {
					break
				}
				if nameType == 0 {
					host := string(bytes.ToLower(data[p : p+nameLen]))
					if net.ParseIP(host) == nil {
						return host
					}
				}
				p += nameLen
			}
		}
		pos += extLen
	}
	return ""
}
