package main

import (
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kexe-client/pkg/deployer"
	"kexe-client/pkg/lves"
	"kexe-client/pkg/massproto"
	"kexe-client/pkg/polnug"
	"kexe-client/pkg/toshus"
	"kexe-client/pkg/vesus"
)

//go:embed web/*
var webFS embed.FS

type LogEntry struct {
	Time   string `json:"time"`
	Tag    string `json:"tag"`
	Target string `json:"target"`
	Direct bool   `json:"direct"`
	Kind   string `json:"kind"`
}

var (
	lastError string
	errMu     sync.RWMutex

	deployMu      sync.Mutex
	deployRunning bool
	deployLogs    []string
	deployErr     string
	deployDone    bool

	apiToken string
	logsMu   sync.Mutex
	logs     []LogEntry
)

func addLog(tag, target, kind string, direct bool) {
	logsMu.Lock()
	defer logsMu.Unlock()
	logs = append(logs, LogEntry{
		Time:   time.Now().Format("15:04:05"),
		Tag:    tag,
		Target: target,
		Direct: direct,
		Kind:   kind,
	})
	if len(logs) > 200 {
		logs = logs[len(logs)-200:]
	}
}

func setErr(msg string) {
	errMu.Lock()
	lastError = msg
	errMu.Unlock()
	if msg != "" {
		addLog("ERROR", msg, "err", false)
	}
}

func getErr() string {
	errMu.RLock()
	defer errMu.RUnlock()
	return lastError
}

func checkAuth(w http.ResponseWriter, r *http.Request) bool {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host != "127.0.0.1" && host != "localhost" {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return false
	}
	if r.Header.Get("X-Kexe-Token") != apiToken {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

func requirePost(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	return checkAuth(w, r)
}

func startLocalAPI(onQuit func()) string {
	var rawTok [16]byte
	_, _ = rand.Read(rawTok[:])
	apiToken = hex.EncodeToString(rawTok[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}

	isAdmin := isRunningAsAdmin()
	mux := http.NewServeMux()

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		cfgMu.RLock()
		c := cfg
		cfgMu.RUnlock()

		activePairs := 0
		poolMu.Lock()
		curMirror := currentMirror
		curEndpoint := currentEndpoint
		for i := 0; i < PoolSize; i++ {
			if pool[i] != nil && pool[i].sess != nil && !pool[i].sess.IsClosed() {
				activePairs++
			}
		}
		poolMu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version":           Version,
			"protocol_version":  ProtocolVersion,
			"is_admin":          isAdmin,
			"active":            vpnActive.Load(),
			"mode":              c.Mode,
			"theme":             c.Theme,
			"lang":              c.Lang,
			"autostart":         isAutoStartEnabled(),
			"notifications":     c.Notifications,
			"routing_preset":    c.RoutingPreset,
			"pool_active":       activePairs,
			"pool_size":         PoolSize,
			"rotations":         atomic.LoadUint64(&rotationsCnt),
			"ping_ms":           atomic.LoadInt64(&lastPingMs),
			"tunneled":          atomic.LoadUint64(&tunneledCount),
			"bypassed":          atomic.LoadUint64(&bypassedCount),
			"active_profile_id": c.ActiveProfileID,
			"profiles":          c.Profiles,
			"doh_urls":          strings.Join(c.DoHURLs, ", "),
			"lves_plus":         c.LvesPlus,
			"force_direct":      strings.Join(c.ForceDirect, ", "),
			"force_vpn":         strings.Join(c.ForceVPN, ", "),
			"socks_addr":        c.SocksAddr,
			"active_mirror":     curMirror,
			"active_endpoint":   curEndpoint,
			"error":             getErr(),
			"components": map[string]string{
				"kexe":      Version,
				"mass":      ProtocolVersion,
				"massproto": massproto.Version,
				"toshus":    toshus.Version,
				"vesus":     vesus.Version,
				"lves":      lves.Version,
				"polnug":    polnug.Version,
			},
		})
	})

	mux.HandleFunc("/api/lang", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		var req struct {
			Lang string `json:"lang"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if req.Lang != "ru" && req.Lang != "en" {
			http.Error(w, "invalid lang", 400)
			return
		}
		cfgMu.Lock()
		cfg.Lang = req.Lang
		saveConfig(configFilePath, cfg)
		cfgMu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/autostart", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if err := setAutoStart(req.Enabled); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		cfgMu.Lock()
		cfg.AutoStart = req.Enabled
		saveConfig(configFilePath, cfg)
		cfgMu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/notifications", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		cfgMu.Lock()
		cfg.Notifications = req.Enabled
		saveConfig(configFilePath, cfg)
		cfgMu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/theme", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		var req struct {
			Theme string `json:"theme"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if req.Theme != "dark" && req.Theme != "light" {
			http.Error(w, "invalid theme", 400)
			return
		}
		cfgMu.Lock()
		cfg.Theme = req.Theme
		saveConfig(configFilePath, cfg)
		cfgMu.Unlock()
		setTitleBarTheme(trayHwnd, req.Theme != "light")
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/deploy/start", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		var req deployer.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		deployMu.Lock()
		if deployRunning {
			deployMu.Unlock()
			http.Error(w, tr("Установка уже выполняется", "Deployment is already running"), 409)
			return
		}
		deployRunning = true
		req.Lang = getLang()
		deployLogs = []string{tr("Старт автоустановки MASS Server "+ProtocolVersion+"...", "Starting MASS Server "+ProtocolVersion+" deployment...")}
		deployErr = ""
		deployDone = false
		deployMu.Unlock()

		go func() {
			res, err := deployer.Deploy(req, embeddedServerBin, func(msg string) {
				deployMu.Lock()
				deployLogs = append(deployLogs, msg)
				deployMu.Unlock()
				addLog("DEPLOY", msg, "sys", false)
			})
			deployMu.Lock()
			deployRunning = false
			if err != nil {
				deployErr = err.Error()
				deployLogs = append(deployLogs, "ERROR: "+err.Error())
				deployMu.Unlock()
				addLog("DEPLOY", err.Error(), "err", false)
				return
			}
			deployDone = true
			deployMu.Unlock()

			p := Profile{
				ID:          newID(),
				Name:        res.Name,
				Server:      res.Server,
				ExtraPorts:  res.ExtraPorts,
				SNI:         res.SNI,
				Fingerprint: "firefox",
				Secret:      res.Secret,
				Pacing:      true,
			}
			p.normalize()
			cfgMu.Lock()
			updated := false
			for i := range cfg.Profiles {
				if strings.EqualFold(cfg.Profiles[i].Server, p.Server) {
					p.ID = cfg.Profiles[i].ID
					cfg.Profiles[i] = p
					updated = true
					break
				}
			}
			if !updated {
				cfg.Profiles = append(cfg.Profiles, p)
			}
			cfg.ActiveProfileID = p.ID
			saveConfig(configFilePath, cfg)
			cfgMu.Unlock()
			if vpnActive.Load() {
				disconnectMASS()
			}
		}()

		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/deploy/status", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		deployMu.Lock()
		resp := map[string]any{
			"running": deployRunning,
			"done":    deployDone,
			"error":   deployErr,
			"logs":    append([]string(nil), deployLogs...),
		}
		deployMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("/api/elevate", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		releaseSingleInstance()
		if err := restartAsAdmin(); err != nil {
			_ = ensureSingleInstance(windowTitle())
			http.Error(w, err.Error(), 500)
			return
		}
		w.WriteHeader(http.StatusOK)
		go func() {
			time.Sleep(250 * time.Millisecond)
			if onQuit != nil {
				onQuit()
			}
		}()
	})

	mux.HandleFunc("/api/toggle", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		if err := toggleVPN(); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/mode", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		var req struct {
			Mode string `json:"mode"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if req.Mode != "tun" && req.Mode != "socks" {
			http.Error(w, "invalid mode", 400)
			return
		}
		cfgMu.Lock()
		cfg.Mode = req.Mode
		saveConfig(configFilePath, cfg)
		cfgMu.Unlock()
		if vpnActive.Load() {
			disconnectMASS()
		}
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/profile/select", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		cfgMu.Lock()
		for _, p := range cfg.Profiles {
			if p.ID == req.ID {
				cfg.ActiveProfileID = req.ID
				saveConfig(configFilePath, cfg)
				break
			}
		}
		cfgMu.Unlock()
		if vpnActive.Load() {
			disconnectMASS()
		}
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/profile/save", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		var p Profile
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		p.Name = strings.TrimSpace(p.Name)
		if p.Name == "" {
			p.Name = p.Server
		}
		p.Server = strings.TrimSpace(p.Server)
		p.ExtraPorts = strings.TrimSpace(p.ExtraPorts)
		p.SNI = strings.TrimSpace(p.SNI)
		p.Secret = strings.TrimSpace(p.Secret)
		p.normalize()

		cfgMu.Lock()
		updated := false
		if p.ID != "" {
			for i := range cfg.Profiles {
				if cfg.Profiles[i].ID == p.ID {
					cfg.Profiles[i] = p
					updated = true
					break
				}
			}
		}
		if !updated {
			p.ID = newID()
			cfg.Profiles = append(cfg.Profiles, p)
			cfg.ActiveProfileID = p.ID
		}
		saveConfig(configFilePath, cfg)
		isActiveEdited := cfg.ActiveProfileID == p.ID
		cfgMu.Unlock()

		if isActiveEdited && vpnActive.Load() {
			disconnectMASS()
		}
		addLog("CONFIG", "Profile saved: "+p.Name, "sys", false)
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/profile/delete", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		cfgMu.Lock()
		next := make([]Profile, 0, len(cfg.Profiles))
		for _, p := range cfg.Profiles {
			if p.ID != req.ID {
				next = append(next, p)
			}
		}
		cfg.Profiles = next
		if cfg.ActiveProfileID == req.ID {
			if len(cfg.Profiles) > 0 {
				cfg.ActiveProfileID = cfg.Profiles[0].ID
			} else {
				cfg.ActiveProfileID = ""
			}
			if vpnActive.Load() {
				go disconnectMASS()
			}
		}
		saveConfig(configFilePath, cfg)
		cfgMu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/profile/import", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		var req struct {
			URI string `json:"uri"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		raw := strings.TrimSpace(req.URI)
		if !strings.HasPrefix(raw, "mass://") {
			http.Error(w, tr("Ссылка должна начинаться с mass://", "URI must start with mass://"), 400)
			return
		}
		payload := strings.TrimPrefix(raw, "mass://")
		decoded, err := base64.RawURLEncoding.DecodeString(payload)
		if err != nil {
			decoded, err = base64.StdEncoding.DecodeString(payload)
			if err != nil {
				http.Error(w, tr("Повреждённая строка mass://", "Malformed mass:// URI"), 400)
				return
			}
		}
		var p Profile
		if err := json.Unmarshal(decoded, &p); err != nil || p.Server == "" || p.Secret == "" {
			http.Error(w, tr("В конфиге не хватает server или secret", "Missing server or secret in profile"), 400)
			return
		}
		p.ID = newID()
		if p.Name == "" {
			p.Name = p.Server
		}
		p.normalize()

		cfgMu.Lock()
		cfg.Profiles = append(cfg.Profiles, p)
		cfg.ActiveProfileID = p.ID
		saveConfig(configFilePath, cfg)
		cfgMu.Unlock()

		if vpnActive.Load() {
			disconnectMASS()
		}
		addLog("IMPORT", "Imported profile: "+p.Name, "sys", false)
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/profile/export", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		id := r.URL.Query().Get("id")
		cfgMu.RLock()
		var target *Profile
		for i := range cfg.Profiles {
			if cfg.Profiles[i].ID == id {
				cp := cfg.Profiles[i]
				cp.ID = ""
				target = &cp
				break
			}
		}
		cfgMu.RUnlock()
		if target == nil {
			http.Error(w, tr("Профиль не найден", "Profile not found"), 404)
			return
		}
		b, _ := json.Marshal(target)
		uri := "mass://" + base64.RawURLEncoding.EncodeToString(b)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(uri))
	})

	mux.HandleFunc("/api/settings/preset", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		var req struct {
			Preset string `json:"preset"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if req.Preset != "ru" && req.Preset != "global" {
			http.Error(w, "invalid preset", 400)
			return
		}
		fd, fv := presetRules(req.Preset)
		cfgMu.Lock()
		cfg.RoutingPreset = req.Preset
		cfg.ForceDirect = fd
		cfg.ForceVPN = fv
		saveConfig(configFilePath, cfg)
		lp := cfg.LvesPlus
		cfgMu.Unlock()

		router.UpdateRules(fd, fv, lp)
		addLog("POLNUG", "Applied routing preset: "+req.Preset, "sys", false)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"preset":       req.Preset,
			"force_direct": strings.Join(fd, ", "),
			"force_vpn":    strings.Join(fv, ", "),
		})
	})

	mux.HandleFunc("/api/settings/save", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		var req struct {
			DoHURLs     string `json:"doh_urls"`
			LvesPlus    bool   `json:"lves_plus"`
			ForceDirect string `json:"force_direct"`
			ForceVPN    string `json:"force_vpn"`
			Preset      string `json:"preset"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		cfgMu.Lock()
		cfg.DoHURLs = splitClean(req.DoHURLs)
		cfg.LvesPlus = req.LvesPlus
		cfg.ForceDirect = splitClean(req.ForceDirect)
		cfg.ForceVPN = splitClean(req.ForceVPN)
		if req.Preset == "ru" || req.Preset == "global" || req.Preset == "custom" {
			cfg.RoutingPreset = req.Preset
		} else {
			cfg.RoutingPreset = "custom"
		}
		saveConfig(configFilePath, cfg)
		doh, fd, fv, lp := cfg.DoHURLs, cfg.ForceDirect, cfg.ForceVPN, cfg.LvesPlus
		cfgMu.Unlock()

		dnsRes.UpdateURLs(doh)
		router.UpdateRules(fd, fv, lp)
		addLog("POLNUG", "Routing rules updated", "sys", false)
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/clear-cache", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		router.ClearCache()
		addLog("LVES+", "Probe and DNS cache cleared", "sys", false)
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/logs", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		logsMu.Lock()
		cp := append([]LogEntry(nil), logs...)
		logsMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(cp)
	})

	mux.HandleFunc("/api/clipboard", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		var req struct {
			Text string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if err := copyToClipboard(req.Text); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/logs/clear", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		logsMu.Lock()
		logs = nil
		logsMu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/style.css", func(w http.ResponseWriter, r *http.Request) {
		data, err := webFS.ReadFile("web/style.css")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		_, _ = w.Write(data)
	})

	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		data, err := webFS.ReadFile("web/app.js")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = w.Write(data)
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		data, err := webFS.ReadFile("web/index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		cfgMu.RLock()
		theme := cfg.Theme
		lang := cfg.Lang
		cfgMu.RUnlock()
		if theme != "light" {
			theme = "dark"
		}
		if lang != "ru" && lang != "en" {
			lang = "en"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		html := strings.ReplaceAll(string(data), "__API_TOKEN__", apiToken)
		html = strings.ReplaceAll(html, "__THEME__", theme)
		html = strings.ReplaceAll(html, "__LANG__", lang)
		_, _ = w.Write([]byte(html))
	})

	go http.Serve(ln, mux)
	return "http://" + ln.Addr().String()
}
