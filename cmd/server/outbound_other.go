//go:build !windows

package main

import (
	"log"
	"net"
	"time"
)

var (
	outTCPDialer = &net.Dialer{Timeout: 10 * time.Second}
	outUDPDialer = &net.Dialer{Timeout: 5 * time.Second}
	outTCPNet    = "tcp"
	outUDPNet    = "udp"
)

func initOutboundDialers(listenAddr string) {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil || host == "" {
		return
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() {
		return
	}
	outTCPDialer = &net.Dialer{
		Timeout:   10 * time.Second,
		LocalAddr: &net.TCPAddr{IP: ip},
	}
	outUDPDialer = &net.Dialer{
		Timeout:   5 * time.Second,
		LocalAddr: &net.UDPAddr{IP: ip},
	}
	if ip.To4() != nil {
		outTCPNet = "tcp4"
		outUDPNet = "udp4"
	} else {
		outTCPNet = "tcp6"
		outUDPNet = "udp6"
	}
	log.Printf("[BIND-OUT] Исходящий трафик сервера (TCP/UDP и MESS) строго привязан к %s", ip.String())
}

func dialOutboundTCP(addr string) (net.Conn, error) {
	return outTCPDialer.Dial(outTCPNet, addr)
}

func dialOutboundUDP(addr string) (net.Conn, error) {
	return outUDPDialer.Dial(outUDPNet, addr)
}
