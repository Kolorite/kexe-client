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
	outTCPDialer = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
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
				KeepAlive: 30 * time.Second,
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

func dialIPList(dialer *net.Dialer, network string, ips []net.IP, port string) (net.Conn, error) {
	var lastErr error
	for _, ip := range ips {
		conn, err := dialer.Dial(network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func dialWithPolicy(dialer *net.Dialer, proto4, proto6, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedIP(ip) {
			return nil, errBlockedTarget
		}
		if ip.To4() != nil {
			if outIPPolicy == "only6" {
				return nil, errBlockedTarget
			}
			return dialer.Dial(proto4, net.JoinHostPort(ip.String(), port))
		}
		if outIPPolicy == "only4" {
			return nil, errBlockedTarget
		}
		return dialer.Dial(proto6, net.JoinHostPort(ip.String(), port))
	}

	if isBlockedHostName(host) {
		return nil, errBlockedTarget
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	resolved, lerr := net.DefaultResolver.LookupIP(ctx, "ip", host)
	cancel()
	if lerr != nil || len(resolved) == 0 {
		if lerr != nil {
			return nil, lerr
		}
		return nil, errBlockedTarget
	}

	var v4s, v6s []net.IP
	for _, ip := range resolved {
		if isBlockedIP(ip) {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			v4s = append(v4s, ip4)
		} else {
			v6s = append(v6s, ip)
		}
	}
	if len(v4s) == 0 && len(v6s) == 0 {
		return nil, errBlockedTarget
	}

	switch outIPPolicy {
	case "only4":
		if len(v4s) == 0 {
			return nil, errBlockedTarget
		}
		return dialIPList(dialer, proto4, v4s, port)
	case "only6":
		if len(v6s) == 0 {
			return nil, errBlockedTarget
		}
		return dialIPList(dialer, proto6, v6s, port)
	case "auto":
		if len(v4s) > 0 {
			conn, derr := dialIPList(dialer, proto4, v4s, port)
			if derr == nil || len(v6s) == 0 {
				return conn, derr
			}
			return dialIPList(dialer, proto6, v6s, port)
		}
		return dialIPList(dialer, proto6, v6s, port)
	default: // prefer4: IPv4 first, IPv6 only if no A record or no IPv4 route
		if len(v4s) > 0 {
			conn, derr := dialIPList(dialer, proto4, v4s, port)
			if derr == nil || len(v6s) == 0 {
				return conn, derr
			}
			msg := strings.ToLower(derr.Error())
			if strings.Contains(msg, "network is unreachable") || strings.Contains(msg, "no route to host") {
				return dialIPList(dialer, proto6, v6s, port)
			}
			return nil, derr
		}
		return dialIPList(dialer, proto6, v6s, port)
	}
}

func dialOutboundTCP(addr string) (net.Conn, error) {
	return dialWithPolicy(outTCPDialer, "tcp4", "tcp6", addr)
}

func dialOutboundUDP(addr string) (net.Conn, error) {
	return dialWithPolicy(outUDPDialer, "udp4", "udp6", addr)
}
