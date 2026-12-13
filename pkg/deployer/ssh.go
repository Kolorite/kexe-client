package deployer

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type Request struct {
	Host       string `json:"host"`
	SSHPort    string `json:"ssh_port"`
	User       string `json:"user"`
	Password   string `json:"password"`
	BindIP     string `json:"bind_ip"`
	Domain     string `json:"domain"`
	Fallback   string `json:"fallback"`
	ListenPort int    `json:"listen_port"`
	OutIPMode  string `json:"out_ip_mode"`
	Lang       string `json:"lang,omitempty"`
}

type Result struct {
	Name       string
	Server     string
	ExtraPorts string
	SNI        string
	Secret     string
	Port       int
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
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(req.Password)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         12 * time.Second,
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

	// Preserve existing secret from v2 config.json OR legacy v1 systemd ExecStart.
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
		logFn(tr(lang, "[2/6] Проверяю свободные TCP порты (443 + запасные для мультипорта)...", "[2/6] Checking free TCP ports (443 + multi-port backups)..."))
		listenPort = 0
		for _, cand := range portCandidates {
			if !isPortBusy(cl, bindIP, cand) {
				listenPort = cand
				break
			}
			logFn(fmt.Sprintf(tr(lang, "Порт %d/tcp занят -> пробую следующий", "Port %d/tcp is busy -> trying next"), cand))
		}
		if listenPort == 0 {
			return nil, errors.New(tr(lang, "все стандартные порты (443, 8443, 2053, 2083, 2087, 2096, 8444) заняты — укажи свободный порт вручную", "all default ports are busy — specify a free port manually"))
		}
		logFn(fmt.Sprintf(tr(lang, "Выбран свободный основной порт %d/tcp", "Selected free primary port %d/tcp"), listenPort))
	} else {
		logFn(fmt.Sprintf(tr(lang, "[2/6] Проверяю выбранный основной порт %d/tcp...", "[2/6] Checking selected primary port %d/tcp..."), listenPort))
		if isPortBusy(cl, bindIP, listenPort) {
			return nil, fmt.Errorf(tr(lang, "порт %d/tcp уже занят другим процессом на сервере", "port %d/tcp is already in use on the server"), listenPort)
		}
	}

	var extraPortNums []int
	var extraPortStrs []string
	for _, cand := range []int{8443, 2053, 2083, 2087, 2096, 8444} {
		if cand == listenPort {
			continue
		}
		if !isPortBusy(cl, bindIP, cand) {
			extraPortNums = append(extraPortNums, cand)
			extraPortStrs = append(extraPortStrs, strconv.Itoa(cand))
			if len(extraPortNums) >= 2 {
				break
			}
		}
	}
	extraPortsArg := strings.Join(extraPortStrs, ",")
	if len(extraPortStrs) > 0 {
		logFn(tr(lang, "Мультипорт активен: резервные порты ", "Multi-port enabled: backup ports ") + strings.Join(extraPortStrs, ", "))
	}

	listenAddr := fmt.Sprintf(":%d", listenPort)
	if bindIP != "" {
		listenAddr = fmt.Sprintf("%s:%d", bindIP, listenPort)
		logFn(tr(lang, "Привязка строго к адресу ", "Binding strictly to ") + listenAddr)
	}

	logFn(fmt.Sprintf(tr(lang, "[3/6] Заливаю mass-server v2.5.0 (%.1f МБ)...", "[3/6] Uploading mass-server v2.5.0 (%.1f MB)..."), float64(len(serverBinary))/(1024*1024)))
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
		"net.ipv4.tcp_rmem = 4096 87380 4194304",
		"net.ipv4.tcp_wmem = 4096 65536 4194304",
		"net.ipv4.ip_local_port_range = 1024 65535",
		"net.ipv4.tcp_tw_reuse = 1",
		"net.ipv4.tcp_slow_start_after_idle = 0",
		"net.ipv4.tcp_mtu_probing = 1",
		"",
	}, "\n")
	_ = uploadFile(cl, []byte(sysctlCfg), "/etc/sysctl.d/99-mass-bbr.conf", "644")
	_, _ = runCmd(cl, "sysctl --system >/dev/null 2>&1 || true")

	allPorts := append([]int{listenPort}, extraPortNums...)
	for _, p := range allPorts {
		if bindIP != "" {
			_, _ = runCmd(cl, fmt.Sprintf("if command -v ufw >/dev/null 2>&1; then ufw allow to %s port %d proto tcp >/dev/null 2>&1 || true; ufw allow to %s port %d proto udp >/dev/null 2>&1 || true; fi", bindIP, p, bindIP, p))
		} else {
			_, _ = runCmd(cl, fmt.Sprintf("if command -v ufw >/dev/null 2>&1; then ufw allow %d/tcp >/dev/null 2>&1 || true; ufw allow %d/udp >/dev/null 2>&1 || true; fi", p, p))
		}
		_, _ = runCmd(cl, fmt.Sprintf("if command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --permanent --add-port=%d/tcp >/dev/null 2>&1 || true; firewall-cmd --permanent --add-port=%d/udp >/dev/null 2>&1 || true; fi", p, p))
	}
	_, _ = runCmd(cl, "if command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --reload >/dev/null 2>&1 || true; fi")

	var workingMirrors []string
	if autoPickMirror {
		logFn(tr(lang, "[5/6] Подбираю пул стабильных TLS 1.3 зеркал MESS с этого VDS...", "[5/6] Probing fastest TLS 1.3 MESS mirrors from this VPS..."))
		pickCmd := `for d in www.asus.com www.amd.com www.yahoo.com www.nvidia.com www.samsung.com www.logitech.com www.sony.com www.dell.com www.hp.com www.intel.com; do out=$(curl -o /dev/null -s -w "%{ssl_verify_result} %{http_code} %{time_appconnect}" --tlsv1.3 --max-time 2 "https://$d" 2>/dev/null); ssl=$(echo "$out" | awk '{print $1}'); code=$(echo "$out" | awk '{print $2}'); t=$(echo "$out" | awk '{print $3}'); if [ "$ssl" = "0" ] && [ "$code" != "000" ] && [ -n "$t" ]; then ms=$(awk -v x="$t" 'BEGIN{printf "%d", x*1000}'); if [ "$ms" -gt 0 ]; then echo "$ms $d"; fi; fi; done | sort -n | awk '{print $2}' | paste -sd, -`
		picked, _ := runCmd(cl, pickCmd)
		for _, item := range strings.Split(strings.TrimSpace(picked), ",") {
			item = strings.TrimSpace(item)
			if item != "" && isSafeToken(item) {
				workingMirrors = append(workingMirrors, item)
			}
		}
		if len(workingMirrors) == 0 {
			workingMirrors = []string{"www.asus.com", "www.amd.com", "www.yahoo.com", "www.nvidia.com", "www.samsung.com", "www.logitech.com", "www.sony.com", "www.dell.com", "www.hp.com", "www.intel.com"}
			logFn(tr(lang, "Автоподбор MESS: использую базовый пул зеркал", "MESS auto-probe: falling back to default mirror pool"))
		} else {
			logFn(tr(lang, "Пул зеркал MESS (по скорости): ", "MESS mirror pool (fastest first): ") + strings.Join(workingMirrors, ", "))
		}
		fallback = workingMirrors[0] + ":443"
	} else {
		logFn(tr(lang, "[5/6] Режим TOSHUS-MESS: задано зеркало -> ", "[5/6] TOSHUS-MESS mode: custom mirror -> ") + fallback)
		h := fallback
		if hostOnly, _, err := net.SplitHostPort(fallback); err == nil && hostOnly != "" {
			h = hostOnly
		}
		workingMirrors = []string{h}
	}

	mirrorsArg := strings.Join(workingMirrors, ",")
	sniVal := strings.Join(workingMirrors, ", ")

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
Description=MASS VPN Server v2.5.0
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

	logFn(tr(lang, "[6/6] Регистрирую службу systemd и запускаю MASS Server v2.5.0...", "[6/6] Registering systemd service and starting MASS Server v2.5.0..."))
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
	logFn(tr(lang, "ГОТОВО! MASS Server v2.5.0 активен на ", "DONE! MASS Server v2.5.0 is active on ") + fmt.Sprintf("%s:%d", connectHost, listenPort))

	return &Result{
		Name:       "MASS VPS (" + connectHost + ")",
		Server:     fmt.Sprintf("%s:%d", connectHost, listenPort),
		ExtraPorts: strings.Join(extraPortStrs, ", "),
		SNI:        sniVal,
		Secret:     secret,
		Port:       listenPort,
	}, nil
}

func Uninstall(req Request, logFn func(string)) error {
	lang := req.Lang
	if lang != "ru" {
		lang = "en"
	}
	host := strings.TrimSpace(req.Host)
	if host == "" {
		return errors.New(tr(lang, "укажи IP или адрес сервера", "enter server IP or host"))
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
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(req.Password)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         12 * time.Second,
	}
	cl, err := ssh.Dial("tcp", net.JoinHostPort(host, sshPort), cfg)
	if err != nil {
		return fmt.Errorf("%s: %v", tr(lang, "SSH ошибка", "SSH error"), err)
	}
	defer cl.Close()

	uid, _ := runCmd(cl, "id -u")
	if uid != "0" {
		return errors.New(tr(lang, "для удаления нужен вход под root", "root privileges are required"))
	}

	logFn(tr(lang, "[2/3] Останавливаю службу mass-server и освобождаю порты...", "[2/3] Stopping mass-server service and freeing ports..."))
	_, _ = runCmd(cl, "systemctl stop mass-server 2>/dev/null || true")
	_, _ = runCmd(cl, "systemctl disable mass-server 2>/dev/null || true")

	logFn(tr(lang, "[3/3] Удаляю бинарник, конфиг и службу systemd...", "[3/3] Removing binary, config, and systemd unit..."))
	_, _ = runCmd(cl, "rm -rf /etc/mass-server /etc/systemd/system/mass-server.service /usr/local/bin/mass-server /etc/sysctl.d/99-mass-bbr.conf")
	_, _ = runCmd(cl, "systemctl daemon-reload && systemctl reset-failed 2>/dev/null || true")

	logFn(tr(lang, "ГОТОВО! MASS Server полностью удалён с VDS, все порты свободны.", "DONE! MASS Server removed from VPS, all ports are free."))
	return nil
}
