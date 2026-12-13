//go:build windows

package main

import (
	"context"
	"log"
	"net"
	"time"

	"kexe-client/pkg/tunengine"
)

var (
	winTCPDialer = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	winUDPDialer = &net.Dialer{Timeout: 5 * time.Second}
)

func initOutboundDialers(_, _ string) {
	if idx, ip, err := tunengine.FindPhysicalInterface(); err == nil {
		winTCPDialer = tunengine.NewBoundDialer(idx, ip, 10*time.Second)
		winUDPDialer = tunengine.NewBoundUDPDialer(idx, ip, 5*time.Second)
		log.Printf("[LOCAL-SAFE] Outbound bound to NIC #%d (%s)", idx, ip)
	}
}

func dialSafeWindows(d *net.Dialer, proto4, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedIP(ip) {
			return nil, errBlockedTarget
		}
		return d.Dial(proto4, net.JoinHostPort(ip.String(), port))
	}
	if isBlockedHostName(host) {
		return nil, errBlockedTarget
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	ips, lerr := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	cancel()
	if lerr != nil || len(ips) == 0 {
		if lerr != nil {
			return nil, lerr
		}
		return nil, errBlockedTarget
	}
	var lastErr error = errBlockedTarget
	for _, ip := range ips {
		if isBlockedIP(ip) {
			continue
		}
		conn, derr := d.Dial(proto4, net.JoinHostPort(ip.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	return nil, lastErr
}

func dialOutboundTCP(addr string) (net.Conn, error) {
	return dialSafeWindows(winTCPDialer, "tcp4", addr)
}

func dialOutboundUDP(addr string) (net.Conn, error) {
	return dialSafeWindows(winUDPDialer, "udp4", addr)
}
