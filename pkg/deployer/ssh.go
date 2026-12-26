package deployer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type Request struct {
	Host             string `json:"host"`
	SSHPort          string `json:"ssh_port"`
	User             string `json:"user"`
	Password         string `json:"password"`
	BindIP           string `json:"bind_ip"`
	Domain           string `json:"domain"`
	Fallback         string `json:"fallback"`
	ListenPort       int    `json:"listen_port"`
	OutIPMode        string `json:"out_ip_mode"`
	EnableUDP        bool   `json:"enable_udp,omitempty"`
	UDPPort          int    `json:"udp_port,omitempty"`
	Lang             string `json:"lang,omitempty"`
	KnownFingerprint string `json:"-"`
}

type Result struct {
	Name            string
	Server          string
	ExtraPorts      string
	SNI             string
	Secret          string
	Port            int
	UDPPort         int
	HostFingerprint string
}

type remoteServerConfig struct {
	Listen       string `json:"listen"`
	ExtraPorts   string `json:"extra_ports,omitempty"`
	Secret       string `json:"secret"`
	Fallback     string `json:"fallback"`
	Mirrors      string `json:"mirrors"`
	OutIP        string `json:"out_ip"`
	LogLevel     string `json:"log_level"`
	AllowPrivate bool   `json:"allow_private"`
	EnableUDP    bool   `json:"enable_udp"`
	UDPPort      int    `json:"udp_port,omitempty"`
}

func tr(lang, ru, en string) string {
	if lang == "ru" {
		return ru
	}
	return en
}

func isSafeToken(s string) bool {
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '.' || r == '-' || r == ':' || r == ','
		if !ok {
			return false
		}
	}
	return true
}

func runCmd(cl *ssh.Client, cmd string) (string, error) {
	sess, err := cl.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	out, err := sess.CombinedOutput(cmd)
	return strings.TrimSpace(string(out)), err
}

func uploadFile(cl *ssh.Client, data []byte, remotePath string, mode string) error {
	sess, err := cl.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	sess.Stdin = bytes.NewReader(data)
	cmd := fmt.Sprintf("cat > %s && chmod %s %s", remotePath, mode, remotePath)
	out, err := sess.CombinedOutput(cmd)
	if err != nil {
		return fmt.Errorf("%v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func isPortBusy(cl *ssh.Client, bindIP string, port int) bool {
	var checkCmd string
	if bindIP != "" {
		checkCmd = fmt.Sprintf("ss -tln 2>/dev/null | grep -E '(0\\.0\\.0\\.0|\\*|\\[::\\]|%s):%d[[:space:]]' || true", strings.ReplaceAll(bindIP, ".", "\\."), port)
	} else {
		checkCmd = fmt.Sprintf("ss -tln 2>/dev/null | grep -E '[:.]%d[[:space:]]' || true", port)
	}
	busy, _ := runCmd(cl, checkCmd)
	return busy != ""
}

func isUDPPortBusy(cl *ssh.Client, bindIP string, port int) bool {
	var checkCmd string
	if bindIP != "" {
		checkCmd = fmt.Sprintf("ss -uln 2>/dev/null | grep -E '(0\\.0\\.0\\.0|\\*|\\[::\\]|%s):%d[[:space:]]' || true", strings.ReplaceAll(bindIP, ".", "\\."), port)
	} else {
		checkCmd = fmt.Sprintf("ss -uln 2>/dev/null | grep -E '[:.]%d[[:space:]]' || true", port)
	}
	busy, _ := runCmd(cl, checkCmd)
	return busy != ""
}

func pickFreeHighUDPPort(cl *ssh.Client, bindIP string) int {
	for i := 0; i < 16; i++ {
		var rb [2]byte
		_, _ = rand.Read(rb[:])
		cand := 24000 + int(binary.BigEndian.Uint16(rb[:]))%34000
		if !isUDPPortBusy(cl, bindIP, cand) {
			return cand
		}
	}
	return 44321
}

func probeMirrorFromClient(domain string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2000*time.Millisecond)
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", domain)
	cancel()
	if err != nil || len(ips) == 0 {
		return false
	}
	var targetIP net.IP
	for _, ip := range ips {
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		if v4.IsLoopback() || v4.IsPrivate() || v4.IsUnspecified() || v4.IsLinkLocalUnicast() {
			return false
		}
		targetIP = v4
		break
	}
	if targetIP == nil {
		return false
	}

	d := &net.Dialer{Timeout: 1800 * time.Millisecond}
	raw, err := d.Dial("tcp4", net.JoinHostPort(targetIP.String(), "443"))
	if err != nil {
		return false
	}
	defer raw.Close()

	_ = raw.SetDeadline(time.Now().Add(2200 * time.Millisecond))
	tc := tls.Client(raw, &tls.Config{
		ServerName: domain,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"},
	})
	if err := tc.Handshake(); err != nil {
		return false
	}
	if tc.ConnectionState().Version != tls.VersionTLS13 {
		return false
	}

	_ = raw.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:136.0) Gecko/20100101 Firefox/136.0\r\nAccept: text/html,*/*;q=0.8\r\nConnection: close\r\n\r\n", domain)
	if _, err := tc.Write([]byte(req)); err != nil {
		return false
	}

	buf := make([]byte, 4096)
	acc := make([]byte, 0, 22528)
	for len(acc) < 20480 {
		n, rerr := tc.Read(buf)
		if n > 0 {
			acc = append(acc, buf[:n]...)
			if len(acc) >= 16 && !bytes.HasPrefix(acc, []byte("HTTP/")) {
				return false
			}
			if idx := bytes.Index(acc, []byte("\r\n")); idx > 0 {
				if bytes.Contains(acc[:idx], []byte(" 451 ")) {
					return false
				}
			}
		}
		if rerr == io.EOF {
			return len(acc) >= 16 && bytes.HasPrefix(acc, []byte("HTTP/"))
		}
		if rerr != nil {
			return false
		}
	}
	return bytes.HasPrefix(acc, []byte("HTTP/"))
}

func Deploy(req Request, serverBinary []byte, logFn func(string)) (*Result, error) {
	lang := req.Lang
	if lang != "ru" {
		lang = "en"
	}

	host := strings.TrimSpace(req.Host)
	if host == "" {
		return nil, errors.New(tr(lang, "укажи IP или адрес сервера", "enter server IP or host"))
	}
	sshPort := strings.TrimSpace(req.SSHPort)
	if sshPort == "" {
		sshPort = "22"
	}
	user := strings.TrimSpace(req.User)
	if user == "" {
		user = "root"
	}
	bindIP := strings.TrimSpace(req.BindIP)
	if bindIP != "" && net.ParseIP(bindIP) == nil {
		return nil, errors.New(tr(lang, "некорректный формат Bind IP", "invalid Bind IP format"))
	}
	domain := strings.TrimSpace(req.Domain)
	if domain != "" && !isSafeToken(domain) {
		return nil, errors.New(tr(lang, "недопустимые символы в домене", "invalid characters in domain"))
	}
	fallback := strings.TrimSpace(req.Fallback)
	autoPickMirror := fallback == "" || strings.EqualFold(fallback, "auto")
	if !autoPickMirror && !isSafeToken(fallback) {
		return nil, errors.New(tr(lang, "недопустимые символы в fallback-адресе", "invalid characters in mirror address"))
	}
	if len(serverBinary) < 1024 {
		return nil, errors.New(tr(lang, "встроенный бинарник mass-server-linux отсутствует", "embedded mass-server-linux binary is missing"))
	}

	logFn(tr(lang, "[1/6] Подключение по SSH к ", "[1/6] Connecting via SSH to ") + net.JoinHostPort(host, sshPort) + "...")
	var serverFP string
	cfg := &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{ssh.Password(req.Password)},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			fp := ssh.FingerprintSHA256(key)
			serverFP = fp
			if req.KnownFingerprint != "" && fp != req.KnownFingerprint {
				return fmt.Errorf(
					tr(lang,
						"SSH-ключ сервера изменился (возможна MITM-атака)! Ожидался %s, получен %s",
						"Server SSH host key changed (possible MITM)! Expected %s, got %s"),
					req.KnownFingerprint, fp,
				)
			}
			if req.KnownFingerprint != "" {
				logFn(tr(lang, "SSH-ключ подтверждён (TOFU): ", "SSH host key verified (TOFU): ") + fp)
			} else {
				logFn(tr(lang, "SSH-ключ сервера (TOFU сохранён): ", "Server SSH host key (TOFU pinned): ") + fp)
			}
			return nil
		},
		Timeout: 12 * time.Second,
	}
	cl, err := ssh.Dial("tcp", net.JoinHostPort(host, sshPort), cfg)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", tr(lang, "SSH ошибка", "SSH error"), err)
	}
	defer cl.Close()

	arch, _ := runCmd(cl, "uname -m")
	if arch != "" && arch != "x86_64" && arch != "amd64" {
		return nil, fmt.Errorf(tr(lang, "сервер имеет архитектуру %s, а бинарник собран под x86_64/amd64", "server architecture is %s, expected x86_64/amd64"), arch)
	}
	uid, _ := runCmd(cl, "id -u")
	if uid != "0" {
		return nil, errors.New(tr(lang, "для установки нужен вход под root", "root privileges are required for deployment"))
	}

	existingSecret, _ := runCmd(cl, `sed -n 's/.*"secret"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' /etc/mass-server/config.json 2>/dev/null | head -n 1`)
	existingSecret = strings.TrimSpace(existingSecret)
	if existingSecret == "" {
		existingSecret, _ = runCmd(cl, `sed -n 's/.*-secret "\([^"]*\)".*/\1/p' /etc/systemd/system/mass-server.service 2>/dev/null | head -n 1`)
		existingSecret = strings.TrimSpace(existingSecret)
	}

	_, _ = runCmd(cl, "systemctl stop mass-server 2>/dev/null || true")

	portCandidates := []int{443, 8443, 2053, 2083, 2087, 2096, 8444}
	listenPort := req.ListenPort
	if listenPort <= 0 || listenPort > 65535 {
		logFn(tr(lang, "[2/6] Проверяю свободный TCP-порт (по умолчанию 443)...", "[2/6] Checking free primary TCP port (default 443)..."))
		listenPort = 0
		for _, cand := range portCandidates {
			if !isPortBusy(cl, bindIP, cand) {
				listenPort = cand
				break
			}
			logFn(fmt.Sprintf(tr(lang, "Порт %d/tcp занят -> пробую следующий", "Port %d/tcp is busy -> trying next"), cand))
		}
		if listenPort == 0 {
			return nil, errors.New(tr(lang, "все стандартные порты (443, 8443, 2053, 2083, 2087, 2096, 8444) заняты, укажи свободный порт вручную", "all default ports are busy, specify a free port manually"))
		}
		logFn(fmt.Sprintf(tr(lang, "Выбран свободный основной порт %d/tcp", "Selected free primary port %d/tcp"), listenPort))
	} else {
		logFn(fmt.Sprintf(tr(lang, "[2/6] Проверяю выбранный основной порт %d/tcp...", "[2/6] Checking selected primary port %d/tcp..."), listenPort))
		if isPortBusy(cl, bindIP, listenPort) {
			return nil, fmt.Errorf(tr(lang, "порт %d/tcp уже занят другим процессом на сервере", "port %d/tcp is already in use on the server"), listenPort)
		}
	}

	extraPortsArg := ""

	udpPort := 0
	if req.EnableUDP {
		if req.UDPPort > 0 && req.UDPPort <= 65535 && req.UDPPort != 443 {
			udpPort = req.UDPPort
		} else {
			udpPort = pickFreeHighUDPPort(cl, bindIP)
		}
		logFn(fmt.Sprintf(tr(lang, "MACC UDP включён на выделенном высоком порту %d/udp", "MACC UDP enabled on dedicated high port %d/udp"), udpPort))
	}

	listenAddr := fmt.Sprintf(":%d", listenPort)
	if bindIP != "" {
		listenAddr = fmt.Sprintf("%s:%d", bindIP, listenPort)
		logFn(tr(lang, "Привязка строго к адресу ", "Binding strictly to ") + listenAddr)
	}

	logFn(fmt.Sprintf(tr(lang, "[3/6] Заливаю mass-server v2.7.0 (%.1f МБ)...", "[3/6] Uploading mass-server v2.7.0 (%.1f MB)..."), float64(len(serverBinary))/(1024*1024)))
	if err := uploadFile(cl, serverBinary, "/usr/local/bin/mass-server", "755"); err != nil {
		return nil, fmt.Errorf("%s: %v", tr(lang, "ошибка загрузки бинарника", "binary upload failed"), err)
	}

	logFn(tr(lang, "[4/6] Включаю TCP BBR, сетевой тюнинг ядра (до 150+ юзеров) и открываю порты...", "[4/6] Enabling TCP BBR, high-load kernel tuning, and firewall ports..."))
	sysctlCfg := strings.Join([]string{
		"net.core.default_qdisc = fq",
		"net.ipv4.tcp_congestion_control = bbr",
		"net.core.somaxconn = 65535",
		"net.core.netdev_max_backlog = 65535",
		"net.ipv4.tcp_max_syn_backlog = 65535",
		"net.core.rmem_max = 16777216",
		"net.core.wmem_max = 16777216",
		"net.ipv4.udp_rmem_min = 16384",
		"net.ipv4.udp_wmem_min = 16384",
		"net.ipv4.tcp_rmem = 4096 87380 8388608",
		"net.ipv4.tcp_wmem = 4096 65536 8388608",
		"net.ipv4.ip_local_port_range = 1024 65535",
		"net.ipv4.tcp_tw_reuse = 1",
		"net.ipv4.tcp_slow_start_after_idle = 0",
		"net.ipv4.tcp_mtu_probing = 1",
		"",
	}, "\n")
	_ = uploadFile(cl, []byte(sysctlCfg), "/etc/sysctl.d/99-mass-bbr.conf", "644")
	_, _ = runCmd(cl, "sysctl --system >/dev/null 2>&1 || true")

	if bindIP != "" {
		_, _ = runCmd(cl, fmt.Sprintf("if command -v ufw >/dev/null 2>&1; then ufw allow to %s port %d proto tcp >/dev/null 2>&1 || true; fi", bindIP, listenPort))
		if udpPort > 0 {
			_, _ = runCmd(cl, fmt.Sprintf("if command -v ufw >/dev/null 2>&1; then ufw allow to %s port %d proto udp >/dev/null 2>&1 || true; fi", bindIP, udpPort))
		}
	} else {
		_, _ = runCmd(cl, fmt.Sprintf("if command -v ufw >/dev/null 2>&1; then ufw allow %d/tcp >/dev/null 2>&1 || true; fi", listenPort))
		if udpPort > 0 {
			_, _ = runCmd(cl, fmt.Sprintf("if command -v ufw >/dev/null 2>&1; then ufw allow %d/udp >/dev/null 2>&1 || true; fi", udpPort))
		}
	}
	if udpPort > 0 {
		_, _ = runCmd(cl, fmt.Sprintf("if command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --permanent --add-port=%d/tcp >/dev/null 2>&1 || true; firewall-cmd --permanent --add-port=%d/udp >/dev/null 2>&1 || true; firewall-cmd --reload >/dev/null 2>&1 || true; fi", listenPort, udpPort))
	} else {
		_, _ = runCmd(cl, fmt.Sprintf("if command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --permanent --add-port=%d/tcp >/dev/null 2>&1 || true; firewall-cmd --reload >/dev/null 2>&1 || true; fi", listenPort))
	}

	var primaryMirror string
	if autoPickMirror {
		logFn(tr(lang, "[5/6] Сканирую соседние IP (/24../22) на живой TLS 1.3 в той же ASN...", "[5/6] Scanning neighbor IPs (/24../22) for a same-ASN TLS 1.3 mirror..."))
		scanHint := bindIP
		if scanHint == "" && net.ParseIP(host) != nil {
			scanHint = host
		}
		scanCmd := "/usr/local/bin/mass-server -find-mirror 2>/dev/null || true"
		if scanHint != "" && isSafeToken(scanHint) {
			scanCmd = fmt.Sprintf("/usr/local/bin/mass-server -find-mirror -find-mirror-ip %s 2>/dev/null || true", scanHint)
		}
		rawList, _ := runCmd(cl, scanCmd)
		var neighbors []string
		for _, line := range strings.Split(rawList, "\n") {
			d := strings.TrimSpace(line)
			if d != "" && isSafeToken(d) && strings.Contains(d, ".") && net.ParseIP(d) == nil {
				neighbors = append(neighbors, d)
			}
		}
		if len(neighbors) > 0 {
			logFn(fmt.Sprintf(tr(lang, "Найдено кандидатов в подсети: %d -> проверяю доступность без блокировок с клиента...", "Found %d subnet candidates -> verifying reachability from client..."), len(neighbors)))
			for _, cand := range neighbors {
				if probeMirrorFromClient(cand) {
					primaryMirror = cand
					logFn(tr(lang, "Выбрано проверенное зеркало в той же подсети/ASN: ", "Selected verified same-ASN TLS 1.3 mirror: ") + primaryMirror)
					break
				}
				logFn(tr(lang, "Кандидат отсеян (недоступен/блок с клиента): ", "Candidate skipped (blocked/unreachable from client): ") + cand)
			}
		}
		if primaryMirror == "" {
			logFn(tr(lang, "Живых незаблокированных соседей в /22 нет -> подбираю внешнее зеркало...", "No reachable unblocked neighbors in /22 -> picking external mirror..."))
			pickCmd := `for d in www.asus.com www.amd.com www.logitech.com www.dell.com www.sony.com www.samsung.com www.intel.com; do out=$(curl -o /dev/null -s -w "%{ssl_verify_result} %{http_code} %{time_appconnect}" --tlsv1.3 --max-time 2 "https://$d" 2>/dev/null); ssl=$(echo "$out" | awk '{print $1}'); code=$(echo "$out" | awk '{print $2}'); t=$(echo "$out" | awk '{print $3}'); if [ "$ssl" = "0" ] && [ "$code" != "000" ] && [ -n "$t" ]; then ms=$(awk -v x="$t" 'BEGIN{printf "%d", x*1000}'); if [ "$ms" -gt 0 ]; then echo "$ms $d"; fi; fi; done | sort -n | awk '{print $2}'`
			extRaw, _ := runCmd(cl, pickCmd)
			for _, line := range strings.Split(extRaw, "\n") {
				d := strings.TrimSpace(line)
				if d != "" && isSafeToken(d) && probeMirrorFromClient(d) {
					primaryMirror = d
					logFn(tr(lang, "Выбрано проверенное внешнее зеркало MESS: ", "Selected verified external MESS mirror: ") + primaryMirror)
					break
				}
			}
		}
		if primaryMirror == "" {
			primaryMirror = "www.asus.com"
			logFn(tr(lang, "Автоподбор MESS: использую базовое зеркало ", "MESS auto-probe: falling back to ") + primaryMirror)
		}
		fallback = primaryMirror + ":443"
	} else {
		logFn(tr(lang, "[5/6] Режим TOSHUS-MESS: задано зеркало -> ", "[5/6] TOSHUS-MESS mode: custom mirror -> ") + fallback)
		h := fallback
		if hostOnly, _, err := net.SplitHostPort(fallback); err == nil && hostOnly != "" {
			h = hostOnly
		}
		primaryMirror = h
		if !strings.Contains(fallback, ":") {
			fallback = h + ":443"
		}
	}

	mirrorsArg := primaryMirror
	sniVal := primaryMirror

	var secret string
	if len(existingSecret) >= 16 && isSafeToken(existingSecret) {
		secret = existingSecret
		logFn(tr(lang, "Найден существующий ключ MASS - сохраняю его (старые mass:// продолжат работать)", "Found existing MASS key - preserving it (existing mass:// links remain valid)"))
	} else {
		var rawSec [16]byte
		_, _ = rand.Read(rawSec[:])
		secret = hex.EncodeToString(rawSec[:])
	}

	outIPMode := strings.ToLower(strings.TrimSpace(req.OutIPMode))
	switch outIPMode {
	case "only4", "auto", "prefer4":
	default:
		outIPMode = "prefer4"
	}
	if outIPMode == "only4" && bindIP == "" {
		hasV4, _ := runCmd(cl, "ip -4 route get 1.1.1.1 >/dev/null 2>&1 && echo ok || true")
		if hasV4 != "ok" {
			logFn(tr(lang, "На VDS не найден IPv4-маршрут -> переключаю режим на Авто (IPv4+IPv6)", "No IPv4 route found on VPS -> switching outbound mode to Auto (IPv4+IPv6)"))
			outIPMode = "auto"
		}
	}
	logFn(tr(lang, "Режим исходящего IP сервера: ", "Server outbound IP mode: ") + outIPMode)

	srvCfg := remoteServerConfig{
		Listen:       listenAddr,
		ExtraPorts:   extraPortsArg,
		Secret:       secret,
		Fallback:     fallback,
		Mirrors:      mirrorsArg,
		OutIP:        outIPMode,
		LogLevel:     "warn",
		AllowPrivate: false,
		EnableUDP:    req.EnableUDP,
		UDPPort:      udpPort,
	}
	cfgBytes, err := json.MarshalIndent(srvCfg, "", "  ")
	if err != nil {
		return nil, err
	}
	cfgBytes = append(cfgBytes, '\n')

	_, _ = runCmd(cl, "mkdir -p /etc/mass-server && chmod 700 /etc/mass-server")
	if err := uploadFile(cl, cfgBytes, "/etc/mass-server/config.json", "600"); err != nil {
		return nil, fmt.Errorf("%s: %v", tr(lang, "ошибка записи /etc/mass-server/config.json", "failed to write /etc/mass-server/config.json"), err)
	}

	serviceUnit := `[Unit]
Description=MASS VPN Server v2.7.0
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/mass-server -config /etc/mass-server/config.json
Restart=always
RestartSec=3
LimitNOFILE=1048576
TasksMax=infinity

[Install]
WantedBy=multi-user.target
`

	logFn(tr(lang, "[6/6] Регистрирую службу systemd и запускаю MASS Server v2.7.0...", "[6/6] Registering systemd service and starting MASS Server v2.7.0..."))
	if err := uploadFile(cl, []byte(serviceUnit), "/etc/systemd/system/mass-server.service", "644"); err != nil {
		return nil, fmt.Errorf("%s: %v", tr(lang, "ошибка записи systemd", "failed to write systemd unit"), err)
	}
	if out, err := runCmd(cl, "systemctl daemon-reload && systemctl enable --now mass-server && sleep 1 && systemctl is-active mass-server"); err != nil {
		jlog, _ := runCmd(cl, "journalctl -u mass-server -n 6 --no-pager -o cat 2>/dev/null || true")
		if jlog != "" {
			return nil, fmt.Errorf("%s: %v (%s) | %s", tr(lang, "служба не запустилась", "service failed to start"), err, out, jlog)
		}
		return nil, fmt.Errorf("%s: %v (%s)", tr(lang, "служба не запустилась", "service failed to start"), err, out)
	}

	connectHost := host
	if bindIP != "" {
		connectHost = bindIP
	}
	if domain != "" {
		connectHost = domain
	}
	logFn(tr(lang, "ГОТОВО! MASS Server v2.7.0 активен на ", "DONE! MASS Server v2.7.0 is active on ") + fmt.Sprintf("%s:%d", connectHost, listenPort))

	return &Result{
		Name:            "MASS VPS (" + connectHost + ")",
		Server:          fmt.Sprintf("%s:%d", connectHost, listenPort),
		ExtraPorts:      "",
		SNI:             sniVal,
		Secret:          secret,
		Port:            listenPort,
		UDPPort:         udpPort,
		HostFingerprint: serverFP,
	}, nil
}

func Uninstall(req Request, logFn func(string)) (string, error) {
	lang := req.Lang
	if lang != "ru" {
		lang = "en"
	}
	host := strings.TrimSpace(req.Host)
	if host == "" {
		return "", errors.New(tr(lang, "укажи IP или адрес сервера", "enter server IP or host"))
	}
	sshPort := strings.TrimSpace(req.SSHPort)
	if sshPort == "" {
		sshPort = "22"
	}
	user := strings.TrimSpace(req.User)
	if user == "" {
		user = "root"
	}

	logFn(tr(lang, "[1/3] Подключение по SSH к ", "[1/3] Connecting via SSH to ") + net.JoinHostPort(host, sshPort) + "...")
	var serverFP string
	cfg := &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{ssh.Password(req.Password)},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			fp := ssh.FingerprintSHA256(key)
			serverFP = fp
			if req.KnownFingerprint != "" && fp != req.KnownFingerprint {
				return fmt.Errorf(
					tr(lang,
						"SSH-ключ сервера изменился (возможна MITM-атака)! Ожидался %s, получен %s",
						"Server SSH host key changed (possible MITM)! Expected %s, got %s"),
					req.KnownFingerprint, fp,
				)
			}
			if req.KnownFingerprint != "" {
				logFn(tr(lang, "SSH-ключ подтверждён (TOFU): ", "SSH host key verified (TOFU): ") + fp)
			} else {
				logFn(tr(lang, "SSH-ключ сервера (TOFU сохранён): ", "Server SSH host key (TOFU pinned): ") + fp)
			}
			return nil
		},
		Timeout: 12 * time.Second,
	}
	cl, err := ssh.Dial("tcp", net.JoinHostPort(host, sshPort), cfg)
	if err != nil {
		return "", fmt.Errorf("%s: %v", tr(lang, "SSH ошибка", "SSH error"), err)
	}
	defer cl.Close()

	uid, _ := runCmd(cl, "id -u")
	if uid != "0" {
		return "", errors.New(tr(lang, "для удаления нужен вход под root", "root privileges are required"))
	}

	logFn(tr(lang, "[2/3] Останавливаю службу mass-server и чищу правила фаервола...", "[2/3] Stopping mass-server service and cleaning firewall rules..."))
	rawCfg, _ := runCmd(cl, "cat /etc/mass-server/config.json 2>/dev/null || true")
	_, _ = runCmd(cl, "systemctl stop mass-server 2>/dev/null || true")
	_, _ = runCmd(cl, "systemctl disable mass-server 2>/dev/null || true")

	if rawCfg != "" {
		var oldCfg remoteServerConfig
		if json.Unmarshal([]byte(rawCfg), &oldCfg) == nil {
			bindH, mainP, _ := net.SplitHostPort(strings.TrimSpace(oldCfg.Listen))
			if bindH != "" && net.ParseIP(bindH) == nil {
				bindH = ""
			}
			seenP := make(map[int]bool)
			var portsToClean []int
			addPortStr := func(ps string) {
				var p int
				if _, err := fmt.Sscanf(strings.TrimSpace(ps), "%d", &p); err == nil && p > 0 && p <= 65535 && !seenP[p] {
					seenP[p] = true
					portsToClean = append(portsToClean, p)
				}
			}
			addPortStr(mainP)
			if oldCfg.UDPPort > 0 && oldCfg.UDPPort <= 65535 && !seenP[oldCfg.UDPPort] {
				seenP[oldCfg.UDPPort] = true
				portsToClean = append(portsToClean, oldCfg.UDPPort)
			}
			for _, ep := range strings.Split(oldCfg.ExtraPorts, ",") {
				addPortStr(ep)
			}
			for _, p := range portsToClean {
				if bindH != "" {
					_, _ = runCmd(cl, fmt.Sprintf("if command -v ufw >/dev/null 2>&1; then ufw delete allow to %s port %d proto tcp >/dev/null 2>&1 || true; ufw delete allow to %s port %d proto udp >/dev/null 2>&1 || true; fi", bindH, p, bindH, p))
				} else {
					_, _ = runCmd(cl, fmt.Sprintf("if command -v ufw >/dev/null 2>&1; then ufw delete allow %d/tcp >/dev/null 2>&1 || true; ufw delete allow %d/udp >/dev/null 2>&1 || true; fi", p, p))
				}
				_, _ = runCmd(cl, fmt.Sprintf("if command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --permanent --remove-port=%d/tcp >/dev/null 2>&1 || true; firewall-cmd --permanent --remove-port=%d/udp >/dev/null 2>&1 || true; fi", p, p))
			}
			if len(portsToClean) > 0 {
				_, _ = runCmd(cl, "if command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --reload >/dev/null 2>&1 || true; fi")
			}
		}
	}

	logFn(tr(lang, "[3/3] Удаляю бинарник, конфиг и службу systemd...", "[3/3] Removing binary, config, and systemd unit..."))
	_, _ = runCmd(cl, "rm -rf /etc/mass-server /etc/systemd/system/mass-server.service /usr/local/bin/mass-server /etc/sysctl.d/99-mass-bbr.conf")
	_, _ = runCmd(cl, "systemctl daemon-reload && systemctl reset-failed 2>/dev/null || true")

	logFn(tr(lang, "ГОТОВО! MASS Server полностью удалён с VDS, все порты и правила фаервола очищены.", "DONE! MASS Server removed from VPS, all ports and firewall rules cleaned."))
	return serverFP, nil
}
