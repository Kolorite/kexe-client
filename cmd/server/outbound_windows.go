//go:build windows

package main

import (
	"log"
	"net"
	"time"

	"kexe-client/pkg/tunengine"
)

var (
	winTCPDialer = &net.Dialer{Timeout: 10 * time.Second}
	winUDPDialer = &net.Dialer{Timeout: 5 * time.Second}
)

func initOutboundDialers(_, _ string) {
	if idx, ip, err := tunengine.FindPhysicalInterface(); err == nil {
		winTCPDialer = tunengine.NewBoundDialer(idx, ip, 10*time.Second)
		winUDPDialer = tunengine.NewBoundUDPDialer(idx, ip, 5*time.Second)
		log.Printf("[LOCAL-SAFE] Исходящий трафик привязан к NIC #%d (%s) — Wintun-тест на этом ПК без петель!", idx, ip)
	}
}

func dialOutboundTCP(addr string) (net.Conn, error) {
	return winTCPDialer.Dial("tcp4", addr)
}

func dialOutboundUDP(addr string) (net.Conn, error) {
	return winUDPDialer.Dial("udp4", addr)
}