package kexecore

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

func (a *App) handleSocks5(c net.Conn) {
	defer c.Close()
	buf := make([]byte, 256)
	if _, err := io.ReadFull(c, buf[:2]); err != nil || buf[0] != 0x05 {
		return
	}
	nMethods := int(buf[1])
	if _, err := io.ReadFull(c, buf[:nMethods]); err != nil {
		return
	}
	_, _ = c.Write([]byte{0x05, 0x00})

	if _, err := io.ReadFull(c, buf[:4]); err != nil || buf[1] != 0x01 {
		return
	}

	var host string
	switch buf[3] {
	case 0x01:
		if _, err := io.ReadFull(c, buf[:4]); err != nil {
			return
		}
		host = net.IP(buf[:4]).String()
	case 0x03:
		if _, err := io.ReadFull(c, buf[:1]); err != nil {
			return
		}
		dLen := int(buf[0])
		if _, err := io.ReadFull(c, buf[:dLen]); err != nil {
			return
		}
		host = string(buf[:dLen])
	case 0x04:
		if _, err := io.ReadFull(c, buf[:16]); err != nil {
			return
		}
		host = net.IP(buf[:16]).String()
	default:
		return
	}

	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(buf[:2])
	target := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	isDirect, _ := a.router.Decide(target)
	var remote net.Conn
	var err error
	if isDirect || !a.vpnActive.Load() {
		a.bypassedCount.Add(1)
		remote, err = a.getOutboundDialer(target).Dial("tcp", target)
	} else {
		a.tunneledCount.Add(1)
		remote, err = a.getStream(target)
	}

	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()

	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	done := make(chan struct{}, 1)
	go func() {
		_, _ = io.Copy(remote, c)
		if cw, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
			_ = remote.SetReadDeadline(time.Now().Add(30 * time.Second))
		} else {
			_ = remote.Close()
		}
		done <- struct{}{}
	}()
	_, _ = io.Copy(c, remote)
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	} else {
		_ = c.Close()
	}
	<-done
}
