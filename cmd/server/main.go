package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"kexe-client/pkg/massproto"
	"kexe-client/pkg/toshus"
	"kexe-client/pkg/vesus"
)

const (
	Version       = "2.5.0"
	defaultPool   = "www.asus.com,www.amd.com,www.yahoo.com,www.nvidia.com,www.samsung.com,www.logitech.com,www.sony.com,www.dell.com,www.hp.com,www.intel.com"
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
	listenAddr := flag.String("listen", ":8443", "Основной адрес прослушивания (на VPS лучше :443)")
	extraPortsFlag := flag.String("extra-ports", "", "Дополнительные порты мультипорта (например: 8443,2053)")
	secretFlag := flag.String("secret", "change-me-secret", "Секретный ключ доступа")
	fallbackAddr := flag.String("fallback", "www.asus.com:443", "Зеркало по умолчанию для MESS")
	mirrorsFlag := flag.String("mirrors", defaultPool, "Белый список зеркал MESS (через запятую)")
	outIPMode := flag.String("out-ip", "prefer4", "Режим исходящего IP: prefer4, only4, auto")
	logLevelFlag := flag.String("log-level", "warn", "Уровень логов: error, warn, info")
	allowPrivFlag := flag.Bool("allow-private", false, "Разрешить проксирование в приватные/локальные IP (не рекомендуется)")
	_ = flag.String("sni", "www.asus.com", "Совместимость")
	_ = flag.String("cert", "", "Не требуется в режиме MESS")
	_ = flag.String("key", "", "Не требуется в режиме MESS")
	_ = flag.Bool("fallback-tls", true, "Совместимость")
	flag.Parse()

	cfg := serverConfig{
		Listen:       *listenAddr,
		ExtraPorts:   *extraPortsFlag,
		Secret:       *secretFlag,
		Fallback:     *fallbackAddr,
		Mirrors:      *mirrorsFlag,
		OutIP:        *outIPMode,
		LogLevel:     *logLevelFlag,
		AllowPrivate: *allowPrivFlag,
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
			}
		})
	}

	if cfg.Listen == "" {
		cfg.Listen = ":443"
	}
	if cfg.Fallback == "" {
		cfg.Fallback = "www.asus.com:443"
	}
	if cfg.Mirrors == "" {
		cfg.Mirrors = defaultPool
	}
	if cfg.OutIP == "" {
		cfg.OutIP = "prefer4"
	}

	curLogLevel = parseLogLevel(cfg.LogLevel)
	allowPrivateTargets = cfg.AllowPrivate
	initOutboundDialers(cfg.Listen, cfg.OutIP)

	allowedMirrors := toshus.BuildMirrorMap(cfg.Fallback, strings.Split(cfg.Mirrors, ","))
	matcher := massproto.NewPairMatcher()
	maccHub := massproto.NewMACCHub()
	defer maccHub.Close()
	hwAES := vesus.HasHardwareAES()

	mainLn, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Fatal(err)
	}
	udpAddrs := []string{}
	if err := maccHub.ListenUDP(cfg.Listen); err != nil {
		logWarn("[WARN] MACC UDP %s недоступен (клиенты пойдут через TCP fallback): %v", cfg.Listen, err)
	} else {
		udpAddrs = append(udpAddrs, cfg.Listen)
	}

	serveListener := func(ln net.Listener) {
		for {
			conn, err := ln.Accept()
			if err != nil {
				continue
			}
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
				_ = tc.SetKeepAlive(true)
				_ = tc.SetKeepAlivePeriod(45 * time.Second)
			}
			go handleRawConn(conn, cfg.Secret, cfg.Fallback, allowedMirrors, matcher, maccHub, hwAES)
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
		if uerr := maccHub.ListenUDP(addr); uerr != nil {
			logWarn("[WARN] MACC UDP %s недоступен: %v", addr, uerr)
		} else {
			udpAddrs = append(udpAddrs, addr)
		}
		go serveListener(eln)
	}

	aesTag := "ChaCha20-only"
	if hwAES {
		aesTag = "AES-128-GCM + ChaCha20"
	}
	log.Printf("[MASS Server v%s] TCP[%s] UDP-MACC[%s] | TOSHUS-%s (default=%s, mirrors=%d) | VESUS %s (%s) | MASSPROTO v%s | OutIP=%s | SSRFGuard=%v",
		Version, strings.Join(activeAddrs, ", "), strings.Join(udpAddrs, ", "), toshus.Version, cfg.Fallback, len(allowedMirrors), vesus.Version, aesTag, massproto.Version, cfg.OutIP, !allowPrivateTargets)

	serveListener(mainLn)
}

func handleRawConn(
	rawConn net.Conn,
	secret, fallbackAddr string,
	allowedMirrors map[string]string,
	matcher *massproto.PairMatcher,
	maccHub *massproto.MACCHub,
	serverSupportsAES bool,
) {
	hs := toshus.MESSServerHandshakeV2(rawConn, secret, fallbackAddr, allowedMirrors, dialOutboundTCP, serverSupportsAES)
	if !hs.OK {
		_ = rawConn.Close()
		return
	}

	sc, err := vesus.NewStealthConnV2(rawConn, secret, hs.SessionSeed, hs.ProtoVer, hs.Cipher, true)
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

	if role == massproto.RoleAsymmetric {
		var connID [8]byte
		copy(connID[:], pairID[:8])
		maccKeys, kerr := vesus.DeriveMACCKeys(secret, hs.SessionSeed, hs.Cipher)
		if kerr != nil {
			_ = sc.Close()
			return
		}
		logInfo("[MASS 2.5 MACC] Поднята Asymmetric-сессия (MESS %s | %s) от %s", hs.Mirror, sc.CipherName(), rawConn.RemoteAddr())
		sess := massproto.NewAsymmetricServerSession(sc, maccHub, connID, maccKeys, handleTarget)
		sess.Wait()
		return
	}

	if role == massproto.RoleDuplex {
		logInfo("[MASS 2.0] Поднята Duplex-сессия (MESS %s | %s) от %s", hs.Mirror, sc.CipherName(), rawConn.RemoteAddr())
		sess := massproto.NewDuplexSession(sc, handleTarget)
		sess.Wait()
		return
	}

	upConn, downConn, ready := matcher.Submit(role, pairID, sc)
	if !ready {
		return
	}

	logInfo("[MASS 1.1] Поднята Split Up/Down пара (MESS %s | %s) от %s", hs.Mirror, sc.CipherName(), rawConn.RemoteAddr())
	sess := massproto.NewSplitSession(downConn, upConn, handleTarget)
	sess.Wait()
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
				_ = remoteUDP.SetReadDeadline(time.Now().Add(30 * time.Second))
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
		_ = remote.Close()
		done <- struct{}{}
	}()
	copyPooled(stream, remote)
	_ = stream.Close()
	<-done
}
