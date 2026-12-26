package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"kexe-client/pkg/massproto"
	"kexe-client/pkg/toshus"
	"kexe-client/pkg/vesus"
)

const (
	Version       = "2.7.0"
	logLevelError = 0
	logLevelWarn  = 1
	logLevelInfo  = 2
)

type serverConfig struct {
	Listen       string `json:"listen"`
	ExtraPorts   string `json:"extra_ports"`
	Secret       string `json:"secret"`
	Fallback     string `json:"fallback"`
	Mirrors      string `json:"mirrors"`
	OutIP        string `json:"out_ip"`
	LogLevel     string `json:"log_level"`
	AllowPrivate bool   `json:"allow_private"`
	EnableUDP    bool   `json:"enable_udp"`
	UDPPort      int    `json:"udp_port,omitempty"`
}

var (
	curLogLevel = logLevelWarn
	copyBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 32*1024)
			return &b
		},
	}
)

func logInfo(format string, args ...any) {
	if curLogLevel >= logLevelInfo {
		log.Printf(format, args...)
	}
}

func logWarn(format string, args ...any) {
	if curLogLevel >= logLevelWarn {
		log.Printf(format, args...)
	}
}

func parseLogLevel(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "info", "debug":
		return logLevelInfo
	case "error", "quiet":
		return logLevelError
	default:
		return logLevelWarn
	}
}

func loadConfigFile(path string, cfg *serverConfig) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, cfg)
}

func main() {
	configPath := flag.String("config", "", "Путь к JSON-конфигу (секрет не светится в ps aux)")
	listenAddr := flag.String("listen", ":443", "Основной адрес прослушивания")
	extraPortsFlag := flag.String("extra-ports", "", "Дополнительные порты (по умолчанию выключены)")
	secretFlag := flag.String("secret", "change-me-secret", "Секретный ключ доступа")
	fallbackAddr := flag.String("fallback", "www.asus.com:443", "Единственное зеркало по умолчанию для MESS")
	mirrorsFlag := flag.String("mirrors", "", "Белый список зеркал MESS (пусто = только fallback, 1 IP = 1 SNI)")
	outIPMode := flag.String("out-ip", "prefer4", "Режим исходящего IP: prefer4, only4, auto")
	logLevelFlag := flag.String("log-level", "warn", "Уровень логов: error, warn, info")
	allowPrivFlag := flag.Bool("allow-private", false, "Разрешить проксирование в приватные/локальные IP (не рекомендуется)")
	enableUDPFlag := flag.Bool("enable-udp", false, "Включить UDP MACC (по умолчанию выключен для защиты от ТСПУ)")
	udpPortFlag := flag.Int("udp-port", 0, "Отдельный высокий порт для MACC UDP (0 = порт listen)")
	findMirrorFlag := flag.Bool("find-mirror", false, "Найти живое TLS 1.3 зеркало в той же подсети/ASN и выйти")
	findMirrorIPFlag := flag.String("find-mirror-ip", "", "Подсказка публичного IPv4 для -find-mirror")
	_ = flag.String("sni", "www.asus.com", "Совместимость")
	_ = flag.String("cert", "", "Не требуется в режиме MESS")
	_ = flag.String("key", "", "Не требуется в режиме MESS")
	_ = flag.Bool("fallback-tls", true, "Совместимость")
	flag.Parse()

	if *findMirrorFlag {
		for _, dom := range findNeighborMirrors(*findMirrorIPFlag, 10) {
			fmt.Println(dom)
		}
		return
	}

	cfg := serverConfig{
		Listen:       *listenAddr,
		ExtraPorts:   *extraPortsFlag,
		Secret:       *secretFlag,
		Fallback:     *fallbackAddr,
		Mirrors:      *mirrorsFlag,
		OutIP:        *outIPMode,
		LogLevel:     *logLevelFlag,
		AllowPrivate: *allowPrivFlag,
		EnableUDP:    *enableUDPFlag,
		UDPPort:      *udpPortFlag,
	}

	if *configPath != "" {
		if err := loadConfigFile(*configPath, &cfg); err != nil {
			log.Fatalf("[MASS] Не удалось прочитать конфиг %s: %v", *configPath, err)
		}
		flag.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "listen":
				cfg.Listen = *listenAddr
			case "extra-ports":
				cfg.ExtraPorts = *extraPortsFlag
			case "secret":
				cfg.Secret = *secretFlag
			case "fallback":
				cfg.Fallback = *fallbackAddr
			case "mirrors":
				cfg.Mirrors = *mirrorsFlag
			case "out-ip":
				cfg.OutIP = *outIPMode
			case "log-level":
				cfg.LogLevel = *logLevelFlag
			case "allow-private":
				cfg.AllowPrivate = *allowPrivFlag
			case "enable-udp":
				cfg.EnableUDP = *enableUDPFlag
			case "udp-port":
				cfg.UDPPort = *udpPortFlag
			}
		})
	}

	if cfg.Listen == "" {
		cfg.Listen = ":443"
	}
	if cfg.Fallback == "" {
		cfg.Fallback = "www.asus.com:443"
	}
	if cfg.OutIP == "" {
		cfg.OutIP = "prefer4"
	}

	curLogLevel = parseLogLevel(cfg.LogLevel)
	allowPrivateTargets = cfg.AllowPrivate
	initOutboundDialers(cfg.Listen, cfg.OutIP)

	var mirrorList []string
	if strings.TrimSpace(cfg.Mirrors) != "" {
		mirrorList = strings.Split(cfg.Mirrors, ",")
	}
	allowedMirrors := toshus.BuildMirrorMap(cfg.Fallback, mirrorList)
	limiter := newUnauthLimiter(256, 12, 30, 10*time.Second)

	var maccHub *massproto.MACCHub
	if cfg.EnableUDP {
		maccHub = massproto.NewMACCHub()
		defer maccHub.Close()
	}
	hwAES := vesus.HasHardwareAES()

	mainLn, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Fatal(err)
	}
	listenHostEarly, _, _ := net.SplitHostPort(cfg.Listen)
	udpAddrs := []string{}
	if maccHub != nil {
		udpListenAddr := cfg.Listen
		if cfg.UDPPort > 0 && cfg.UDPPort <= 65535 {
			udpListenAddr = net.JoinHostPort(listenHostEarly, strconv.Itoa(cfg.UDPPort))
		}
		if err := maccHub.ListenUDP(udpListenAddr); err != nil {
			logWarn("[WARN] MACC UDP %s недоступен (клиенты пойдут через TCP): %v", udpListenAddr, err)
		} else {
			udpAddrs = append(udpAddrs, udpListenAddr)
		}
	}

	serveListener := func(ln net.Listener) {
		for {
			conn, err := ln.Accept()
			if err != nil {
				continue
			}
			releaseUnauth, allowed := limiter.Acquire(conn.RemoteAddr())
			if !allowed {
				_ = conn.Close()
				continue
			}
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
				_ = tc.SetKeepAlive(true)
				_ = tc.SetKeepAlivePeriod(45 * time.Second)
				_ = tc.SetReadBuffer(4 * 1024 * 1024)
				_ = tc.SetWriteBuffer(4 * 1024 * 1024)
			}
			go handleRawConn(conn, cfg.Secret, cfg.Fallback, allowedMirrors, maccHub, hwAES, releaseUnauth)
		}
	}

	activeAddrs := []string{cfg.Listen}
	listenHost, mainPort, _ := net.SplitHostPort(cfg.Listen)
	seenPort := map[string]bool{mainPort: true}

	for _, rawP := range strings.Split(cfg.ExtraPorts, ",") {
		p := strings.TrimSpace(rawP)
		if p == "" || seenPort[p] {
			continue
		}
		seenPort[p] = true
		addr := net.JoinHostPort(listenHost, p)
		eln, err := net.Listen("tcp", addr)
		if err != nil {
			logWarn("[WARN] Доп. порт %s занят/недоступен: %v", addr, err)
			continue
		}
		activeAddrs = append(activeAddrs, addr)
		if maccHub != nil {
			if uerr := maccHub.ListenUDP(addr); uerr != nil {
				logWarn("[WARN] MACC UDP %s недоступен: %v", addr, uerr)
			} else {
				udpAddrs = append(udpAddrs, addr)
			}
		}
		go serveListener(eln)
	}

	aesTag := "ChaCha20-only"
	if hwAES {
		aesTag = "AES-128-GCM + ChaCha20"
	}
	udpTag := "OFF (TCP-only)"
	if len(udpAddrs) > 0 {
		udpTag = strings.Join(udpAddrs, ", ")
	}
	log.Printf("[MASS Server v%s] TCP[%s] UDP-MACC[%s] | TOSHUS-%s (default=%s, mirrors=%d) | VESUS %s (%s) | MASSPROTO v%s | OutIP=%s | SSRFGuard=%v",
		Version, strings.Join(activeAddrs, ", "), udpTag, toshus.Version, cfg.Fallback, len(allowedMirrors), vesus.Version, aesTag, massproto.Version, cfg.OutIP, !allowPrivateTargets)

	serveListener(mainLn)
}

func handleRawConn(
	rawConn net.Conn,
	secret, fallbackAddr string,
	allowedMirrors map[string]string,
	maccHub *massproto.MACCHub,
	serverSupportsAES bool,
	releaseUnauth func(),
) {
	if releaseUnauth != nil {
		defer releaseUnauth()
	}
	hs := toshus.MESSServerHandshakeV2(rawConn, secret, fallbackAddr, allowedMirrors, dialOutboundTCP, serverSupportsAES)
	if !hs.OK {
		_ = rawConn.Close()
		return
	}
	if releaseUnauth != nil {
		releaseUnauth()
	}

	sc, err := vesus.NewStealthConnV2(rawConn, secret, hs.SessionSeed, hs.ProtoVer, hs.Cipher, true)
	if err != nil {
		_ = rawConn.Close()
		return
	}

	var role byte
	var pairID [16]byte
	if hs.HasMeta {
		role = hs.Role
		pairID = hs.PairID
		if role != massproto.RoleDuplex && role != massproto.RoleAsymmetric {
			_ = sc.Close()
			return
		}
	} else {
		_ = rawConn.SetReadDeadline(time.Now().Add(10 * time.Second))
		role, pairID, err = massproto.ReadPairHeader(sc)
		if err != nil {
			_ = sc.Close()
			return
		}
		_ = rawConn.SetReadDeadline(time.Time{})
	}

	sc.StartMutualCover()

	if role == massproto.RoleAsymmetric {
		var connID [8]byte
		copy(connID[:], pairID[:8])
		maccKeys, kerr := vesus.DeriveMACCKeys(secret, hs.SessionSeed, hs.Cipher)
		if kerr != nil {
			_ = sc.Close()
			return
		}
		logInfo("[MASS 2.7 MACC] Поднята Asymmetric-сессия (MESS %s | %s) от %s", hs.Mirror, sc.CipherName(), rawConn.RemoteAddr())
		sess := massproto.NewAsymmetricServerSession(sc, maccHub, connID, maccKeys, handleTarget)
		sess.Wait()
		return
	}

	if role == massproto.RoleDuplex {
		logInfo("[MASS 2.7] Поднята Duplex-сессия (MESS %s | %s) от %s", hs.Mirror, sc.CipherName(), rawConn.RemoteAddr())
		sess := massproto.NewDuplexSession(sc, handleTarget)
		sess.Wait()
		return
	}

	_ = sc.Close()
}

func copyPooled(dst io.Writer, src io.Reader) {
	bp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bp)
	_, _ = io.CopyBuffer(dst, src, *bp)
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
			buf := make([]byte, 2+4096)
			for {
				_ = remoteUDP.SetReadDeadline(time.Now().Add(60 * time.Second))
				n, rerr := remoteUDP.Read(buf[2:])
				if rerr != nil {
					_ = stream.Close()
					return
				}
				binary.BigEndian.PutUint16(buf[:2], uint16(n))
				if _, werr := stream.Write(buf[:2+n]); werr != nil {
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
	if tc, ok := remote.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	done := make(chan struct{}, 1)
	go func() {
		copyPooled(remote, stream)
		if cw, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
			_ = remote.SetReadDeadline(time.Now().Add(30 * time.Second))
		} else {
			_ = remote.Close()
		}
		done <- struct{}{}
	}()
	copyPooled(stream, remote)
	if cw, ok := stream.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		_ = stream.SetReadDeadline(time.Now().Add(30 * time.Second))
	} else {
		_ = stream.Close()
	}
	<-done
}
