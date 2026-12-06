package tunengine

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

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
	AdapterName = "MASS-TUN"
	TunIP       = "10.88.0.2"
	TunGateway  = "10.88.0.1"
	TunMask     = "255.255.255.0"
)

type gvisorCore struct {
	ipStack *stack.Stack
	linkEP  *channel.Endpoint

	OnTCP func(routeTarget, rawTarget string) (net.Conn, bool, error)
	OnUDP func(dstAddr string) (net.Conn, bool, error)
	OnDNS func(query []byte) []byte
}

func (g *gvisorCore) init(mtu uint32) error {
	if mtu == 0 {
		mtu = 1500
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})

	ep := channel.New(1024, mtu, "")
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
		go g.handleTCPFlow(clientConn, dstIP, dstPort)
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

		go g.handleUDPFlow(uConn, dstIP, dstPort)
		return true
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	g.ipStack = s
	g.linkEP = ep
	return nil
}

func (g *gvisorCore) injectIPv4(pkt []byte) {
	if len(pkt) < 20 || (pkt[0]>>4) != 4 {
		return
	}
	cp := append([]byte(nil), pkt...)
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(cp),
	})
	g.linkEP.InjectInbound(ipv4.ProtocolNumber, pb)
	pb.DecRef()
}

func (g *gvisorCore) pumpOutbound(ctx context.Context, writeFn func(raw []byte)) {
	for {
		pkt := g.linkEP.ReadContext(ctx)
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		if v != nil {
			raw := v.AsSlice()
			if len(raw) > 0 {
				writeFn(raw)
			}
			v.Release()
		}
		pkt.DecRef()
	}
}

func (g *gvisorCore) close() {
	if g.ipStack != nil {
		g.ipStack.Close()
	}
}

func (g *gvisorCore) handleTCPFlow(client net.Conn, dstIP string, dstPort uint16) {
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

	if g.OnTCP == nil {
		return
	}
	remote, _, err := g.OnTCP(routeTarget, rawTarget)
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

func (g *gvisorCore) handleUDPFlow(uConn *gonet.UDPConn, dstIP string, dstPort uint16) {
	defer uConn.Close()
	buf := make([]byte, 4096)
	_ = uConn.SetReadDeadline(time.Now().Add(15 * time.Second))
	n, err := uConn.Read(buf)
	if err != nil || n == 0 {
		return
	}

	if dstPort == 53 && g.OnDNS != nil {
		if reply := g.OnDNS(buf[:n]); len(reply) > 0 {
			_, _ = uConn.Write(reply)
		}
		for {
			_ = uConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			qn, qerr := uConn.Read(buf)
			if qerr != nil || qn == 0 {
				return
			}
			if reply := g.OnDNS(buf[:qn]); len(reply) > 0 {
				_, _ = uConn.Write(reply)
			}
		}
	}

	if dstPort == 443 {
		return
	}

	target := net.JoinHostPort(dstIP, strconv.Itoa(int(dstPort)))
	if g.OnUDP == nil {
		return
	}
	remote, isDirect, err := g.OnUDP(target)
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