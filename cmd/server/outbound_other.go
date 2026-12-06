//go:build !windows

package main

import (
	"context"
	"log"
	"net"
	"strings"
	"time"
)

var (
	outTCPDialer = &net.Dialer{Timeout: 10 * time.Second}
	outUDPDialer = &net.Dialer{Timeout: 5 * time.Second}
	outIPPolicy  = "prefer4"
)

func initOutboundDialers(listenAddr, mode string) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "only4", "ipv4":
		outIPPolicy = "only4"
	case "auto", "dual":
		outIPPolicy = "auto"
	default:
		outIPPolicy = "prefer4"
	}

	host, _, err := net.SplitHostPort(listenAddr)
	if err == nil && host != "" {
		ip := net.ParseIP(host)
		if ip != nil && !ip.IsUnspecified() && !ip.IsLoopback() {
			outTCPDialer = &net.Dialer{
				Timeout:   10 * time.Second,
				LocalAddr: &net.TCPAddr{IP: ip},
			}
			outUDPDialer = &net.Dialer{
				Timeout:   5 * time.Second,
				LocalAddr: &net.UDPAddr{IP: ip},
			}
			if ip.To4() != nil {
				outIPPolicy = "only4"
			} else {
				outIPPolicy = "only6"
			}
			log.Printf("[BIND-OUT] Исходящий трафик сервера (TCP/UDP и MESS) строго привязан к %s (%s)", ip.String(), outIPPolicy)
			return
		}
	}
	log.Printf("[OUT-IP] Режим исходящего трафика сервера: %s", outIPPolicy)
}

func dialWithPolicy(dialer *net.Dialer, proto4, proto6, protoAuto, addr string) (net.Conn, error) {
	switch outIPPolicy {
	case "only4":
		return dialer.Dial(proto4, addr)
	case "only6":
		return dialer.Dial(proto6, addr)
	case "auto":
		return dialer.Dial(protoAuto, addr)
	default: // prefer4: IPv4 first, IPv6 only when no A-record or no IPv4 route
		host, _, err := net.SplitHostPort(addr)
		if err == nil {
			if ip := net.ParseIP(host); ip != nil {
				if ip.To4() != nil {
					return dialer.Dial(proto4, addr)
				}
				return dialer.Dial(proto6, addr)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			ips, lerr := net.DefaultResolver.LookupIP(ctx, "ip", host)
			cancel()
			if lerr == nil && len(ips) > 0 {
				has4, has6 := false, false
				for _, ip := range ips {
					if ip.To4() != nil {
						has4 = true
					} else {
						has6 = true
					}
				}
				if has4 {
					conn, derr := dialer.Dial(proto4, addr)
					if derr == nil || !has6 {
						return conn, derr
					}
					msg := strings.ToLower(derr.Error())
					if strings.Contains(msg, "network is unreachable") || strings.Contains(msg, "no route to host") {
						return dialer.Dial(proto6, addr)
					}
					return nil, derr
				}
				if has6 {
					return dialer.Dial(proto6, addr)
				}
			}
		}
		conn, derr := dialer.Dial(proto4, addr)
		if derr != nil {
			if conn6, err6 := dialer.Dial(proto6, addr); err6 == nil {
				return conn6, nil
			}
		}
		return conn, derr
	}
}

func dialOutboundTCP(addr string) (net.Conn, error) {
	return dialWithPolicy(outTCPDialer, "tcp4", "tcp6", "tcp", addr)
}

func dialOutboundUDP(addr string) (net.Conn, error) {
	return dialWithPolicy(outUDPDialer, "udp4", "udp6", "udp", addr)
}