package main

import (
	"encoding/binary"
	"flag"
	"io"
	"log"
	"net"
	"strings"
	"time"

	"kexe-client/pkg/massproto"
	"kexe-client/pkg/toshus"
	"kexe-client/pkg/vesus"
)

const Version = "1.1.1"

func main() {
	listenAddr := flag.String("listen", ":8443", "Основной адрес прослушивания (на VPS лучше :443)")
	extraPortsFlag := flag.String("extra-ports", "", "Дополнительные порты мультипорта (например: 8443,2053)")
	secret := flag.String("secret", "change-me-secret", "Секретный ключ доступа")
	fallbackAddr := flag.String("fallback", "www.microsoft.com:443", "Зеркало по умолчанию для MESS")
	mirrorsFlag := flag.String("mirrors", "dl.google.com,www.microsoft.com,www.yahoo.com,www.amd.com,www.asus.com,www.apple.com,www.samsung.com", "Белый список зеркал MESS (через запятую)")
	outIPMode := flag.String("out-ip", "prefer4", "Режим исходящего IP: prefer4, only4, auto")
	_ = flag.String("sni", "www.microsoft.com", "Совместимость")
	_ = flag.String("cert", "", "Не требуется в режиме MESS")
	_ = flag.String("key", "", "Не требуется в режиме MESS")
	_ = flag.Bool("fallback-tls", true, "Совместимость")
	flag.Parse()

	initOutboundDialers(*listenAddr, *outIPMode)

	allowedMirrors := toshus.BuildMirrorMap(*fallbackAddr, strings.Split(*mirrorsFlag, ","))
	matcher := massproto.NewPairMatcher()

	mainLn, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatal(err)
	}

	serveListener := func(ln net.Listener) {
		for {
			conn, err := ln.Accept()
			if err != nil {
				continue
			}
			go handleRawConn(conn, *secret, *fallbackAddr, allowedMirrors, matcher)
		}
	}

	activeAddrs := []string{*listenAddr}
	listenHost, mainPort, _ := net.SplitHostPort(*listenAddr)
	seenPort := map[string]bool{mainPort: true}

	for _, rawP := range strings.Split(*extraPortsFlag, ",") {
		p := strings.TrimSpace(rawP)
		if p == "" || seenPort[p] {
			continue
		}
		seenPort[p] = true
		addr := net.JoinHostPort(listenHost, p)
		eln, err := net.Listen("tcp", addr)
		if err != nil {
			log.Printf("[WARN] Доп. порт %s занят/недоступен: %v", addr, err)
			continue
		}
		activeAddrs = append(activeAddrs, addr)
		go serveListener(eln)
	}

	log.Printf("[MASS Server v%s] %s | TOSHUS-%s (default=%s, mirrors=%d) | VESUS %s | Split v%s | OutIP=%s",
		Version, strings.Join(activeAddrs, ", "), toshus.Version, *fallbackAddr, len(allowedMirrors), vesus.Version, massproto.Version, *outIPMode)

	serveListener(mainLn)
}

func handleRawConn(
	rawConn net.Conn,
	secret, fallbackAddr string,
	allowedMirrors map[string]string,
	matcher *massproto.PairMatcher,
) {
	sessionSeed, usedMirror, ok := toshus.MESSServerHandshake(rawConn, secret, fallbackAddr, allowedMirrors, dialOutboundTCP)
	if !ok {
		_ = rawConn.Close()
		return
	}

	sc, err := vesus.NewStealthConn(rawConn, secret, sessionSeed, true)
	if err != nil {
		_ = rawConn.Close()
		return
	}

	_ = rawConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	role, pairID, err := massproto.ReadPairHeader(sc)
	if err != nil {
		_ = sc.Close()
		return
	}
	_ = rawConn.SetReadDeadline(time.Time{})

	sc.StartMutualCover()

	upConn, downConn, ready := matcher.Submit(role, pairID, sc)
	if !ready {
		return
	}

	log.Printf("[MASS] Поднята Split Up/Down пара (MESS %s + MC) от %s", usedMirror, rawConn.RemoteAddr())
	sess := massproto.NewSplitSession(downConn, upConn, handleTarget)
	sess.Wait()
}

func handleTarget(target string, stream net.Conn) {
	defer stream.Close()

	if strings.HasPrefix(target, "udp://") {
		udpAddr := strings.TrimPrefix(target, "udp://")
		remoteUDP, err := dialOutboundUDP(udpAddr)
		if err != nil {
			return
		}
		defer remoteUDP.Close()

		go func() {
			buf := make([]byte, 4096)
			for {
				_ = remoteUDP.SetReadDeadline(time.Now().Add(30 * time.Second))
				n, rerr := remoteUDP.Read(buf)
				if rerr != nil {
					_ = stream.Close()
					return
				}
				pkt := make([]byte, 2+n)
				binary.BigEndian.PutUint16(pkt[:2], uint16(n))
				copy(pkt[2:], buf[:n])
				if _, werr := stream.Write(pkt); werr != nil {
					return
				}
			}
		}()

		var plenBuf [2]byte
		payload := make([]byte, 4096)
		for {
			if _, err := io.ReadFull(stream, plenBuf[:]); err != nil {
				return
			}
			plen := int(binary.BigEndian.Uint16(plenBuf[:]))
			if plen > len(payload) {
				return
			}
			if _, err := io.ReadFull(stream, payload[:plen]); err != nil {
				return
			}
			_, _ = remoteUDP.Write(payload[:plen])
		}
	}

	remote, err := dialOutboundTCP(target)
	if err != nil {
		return
	}
	defer remote.Close()
	done := make(chan struct{}, 1)
	go func() {
		_, _ = io.Copy(remote, stream)
		_ = remote.Close()
		done <- struct{}{}
	}()
	_, _ = io.Copy(stream, remote)
	_ = stream.Close()
	<-done
}