package kexecore

import (
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"strings"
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

//go:embed serverbin/mass-server-linux
var embeddedServerBin []byte

func (a *App) checkAuth(w http.ResponseWriter, r *http.Request) bool {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host != "127.0.0.1" && host != "localhost" {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return false
	}
	if r.Header.Get("X-Kexe-Token") != a.apiToken {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

func (a *App) requirePost(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	return a.checkAuth(w, r)
}

func (a *App) startLocalAPI() (string, error) {
	var rawTok [16]byte
	_, _ = rand.Read(rawTok[:])
	a.apiToken = hex.EncodeToString(rawTok[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}

	isAdmin := a.plat.IsAdmin()
	mux := http.NewServeMux()

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		if !a.checkAuth(w, r) {
			return
		}
		a.cfgMu.RLock()
		c := a.cfg
		a.cfgMu.RUnlock()

		activePairs := 0
		a.poolMu.Lock()
		curMirror := a.currentMirror
		curEndpoint := a.currentEndpoint
		for i := 0; i < PoolSize; i++ {
			if a.pool[i] != nil && a.pool[i].sess != nil && !a.pool[i].sess.IsClosed() {
				activePairs++
			}
		}
		a.poolMu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"platform":          a.plat.OS(),
			"version":           Version,
			"protocol_version":  ProtocolVersion,
			"is_admin":          isAdmin,
			"active":            a.vpnActive.Load(),
			"mode":              c.Mode,
			"theme":             c.Theme,
			"lang":              c.Lang,
			"autostart":         a.plat.IsAutoStartEnabled(),
			"notifications":     c.Notifications,
			"routing_preset":    c.RoutingPreset,
			"pool_active":       activePairs,
			"pool_size":         PoolSize,
			"rotations":         a.rotationsCnt.Load(),
			"ping_ms":           a.lastPingMs.Load(),
			"tunneled":          a.tunneledCount.Load(),
			"bypassed":          a.bypassedCount.Load(),
			"active_profile_id": c.ActiveProfileID,
			"profiles":          c.Profiles,
			"doh_urls":          strings.Join(c.DoHURLs, ", "),
			"lves_plus":         c.LvesPlus,
			"force_direct":      strings.Join(c.ForceDirect, ", "),
			"force_vpn":         strings.Join(c.ForceVPN, ", "),
			"socks_addr":        c.SocksAddr,
			"active_mirror":     curMirror,
			"active_endpoint":   curEndpoint,
			"error":             a.getErr(),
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
		if !a.requirePost(w, r) {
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
		a.cfgMu.Lock()
		a.cfg.Lang = req.Lang
		saveConfig(a.configFilePath, a.cfg)
		a.cfgMu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/autostart", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
			return
		}
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if err := a.plat.SetAutoStart(req.Enabled); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		a.cfgMu.Lock()
		a.cfg.AutoStart = req.Enabled
		saveConfig(a.configFilePath, a.cfg)
		a.cfgMu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/notifications", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
			return
		}
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		a.cfgMu.Lock()
		a.cfg.Notifications = req.Enabled
		saveConfig(a.configFilePath, a.cfg)
		a.cfgMu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/theme", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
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
		a.cfgMu.Lock()
		a.cfg.Theme = req.Theme
		saveConfig(a.configFilePath, a.cfg)
		a.cfgMu.Unlock()
		a.plat.OnThemeChanged(req.Theme != "light")
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/deploy/start", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
			return
		}
		var req deployer.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		a.deployMu.Lock()
		if a.deployRunning {
			a.deployMu.Unlock()
			http.Error(w, a.Tr("Установка уже выполняется", "Deployment is already running"), 409)
			return
		}
		a.deployRunning = true
		req.Lang = a.GetLang()
		a.deployLogs = []string{a.Tr("Старт автоустановки MASS Server "+ProtocolVersion+"...", "Starting MASS Server "+ProtocolVersion+" deployment...")}
		a.deployErr = ""
		a.deployDone = false
		a.deployMu.Unlock()

		go func() {
			res, err := deployer.Deploy(req, embeddedServerBin, func(msg string) {
				a.deployMu.Lock()
				a.deployLogs = append(a.deployLogs, msg)
				a.deployMu.Unlock()
				a.addLog("DEPLOY", msg, "sys", false)
			})
			a.deployMu.Lock()
			a.deployRunning = false
			if err != nil {
				a.deployErr = err.Error()
				a.deployLogs = append(a.deployLogs, "ERROR: "+err.Error())
				a.deployMu.Unlock()
				a.addLog("DEPLOY", err.Error(), "err", false)
				return
			}
			a.deployDone = true
			a.deployMu.Unlock()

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
			a.cfgMu.Lock()
			updated := false
			for i := range a.cfg.Profiles {
				if strings.EqualFold(a.cfg.Profiles[i].Server, p.Server) {
					p.ID = a.cfg.Profiles[i].ID
					a.cfg.Profiles[i] = p
					updated = true
					break
				}
			}
			if !updated {
				a.cfg.Profiles = append(a.cfg.Profiles, p)
			}
			a.cfg.ActiveProfileID = p.ID
			saveConfig(a.configFilePath, a.cfg)
			a.cfgMu.Unlock()
			if a.vpnActive.Load() {
				a.disconnectMASS()
			}
		}()

		w.WriteHeader(http.StatusOK)
	})

		mux.HandleFunc("/api/deploy/uninstall", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
			return
		}
		var req deployer.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		a.deployMu.Lock()
		if a.deployRunning {
			a.deployMu.Unlock()
			http.Error(w, a.Tr("Операция уже выполняется", "Operation is already running"), 409)
			return
		}
		a.deployRunning = true
		req.Lang = a.GetLang()
		a.deployLogs = []string{a.Tr("Старт удаления MASS Server с VDS...", "Starting MASS Server removal from VPS...")}
		a.deployErr = ""
		a.deployDone = false
		a.deployMu.Unlock()

		go func() {
			err := deployer.Uninstall(req, func(msg string) {
				a.deployMu.Lock()
				a.deployLogs = append(a.deployLogs, msg)
				a.deployMu.Unlock()
				a.addLog("DEPLOY", msg, "sys", false)
			})
			a.deployMu.Lock()
			a.deployRunning = false
			if err != nil {
				a.deployErr = err.Error()
				a.deployLogs = append(a.deployLogs, "ERROR: "+err.Error())
				a.deployMu.Unlock()
				a.addLog("DEPLOY", err.Error(), "err", false)
				return
			}
			a.deployDone = true
			a.deployMu.Unlock()
		}()

		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/deploy/status", func(w http.ResponseWriter, r *http.Request) {
		if !a.checkAuth(w, r) {
			return
		}
		a.deployMu.Lock()
		resp := map[string]any{
			"running": a.deployRunning,
			"done":    a.deployDone,
			"error":   a.deployErr,
			"logs":    append([]string(nil), a.deployLogs...),
		}
		a.deployMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("/api/elevate", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
			return
		}
		if err := a.plat.RestartAsAdmin(); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.WriteHeader(http.StatusOK)
		go func() {
			time.Sleep(250 * time.Millisecond)
			a.plat.OnQuit()
		}()
	})

	mux.HandleFunc("/api/toggle", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
			return
		}
		if err := a.toggleVPN(); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/mode", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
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
		if a.plat.OS() == "android" {
			req.Mode = "tun"
		}
		a.cfgMu.Lock()
		a.cfg.Mode = req.Mode
		saveConfig(a.configFilePath, a.cfg)
		a.cfgMu.Unlock()
		if a.vpnActive.Load() {
			a.disconnectMASS()
		}
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/profile/select", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		a.cfgMu.Lock()
		for _, p := range a.cfg.Profiles {
			if p.ID == req.ID {
				a.cfg.ActiveProfileID = req.ID
				saveConfig(a.configFilePath, a.cfg)
				break
			}
		}
		a.cfgMu.Unlock()
		if a.vpnActive.Load() {
			a.disconnectMASS()
		}
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/profile/save", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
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

		a.cfgMu.Lock()
		updated := false
		if p.ID != "" {
			for i := range a.cfg.Profiles {
				if a.cfg.Profiles[i].ID == p.ID {
					a.cfg.Profiles[i] = p
					updated = true
					break
				}
			}
		}
		if !updated {
			p.ID = newID()
			a.cfg.Profiles = append(a.cfg.Profiles, p)
			a.cfg.ActiveProfileID = p.ID
		}
		saveConfig(a.configFilePath, a.cfg)
		isActiveEdited := a.cfg.ActiveProfileID == p.ID
		a.cfgMu.Unlock()

		if isActiveEdited && a.vpnActive.Load() {
			a.disconnectMASS()
		}
		a.addLog("CONFIG", "Profile saved: "+p.Name, "sys", false)
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/profile/delete", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		a.cfgMu.Lock()
		next := make([]Profile, 0, len(a.cfg.Profiles))
		for _, p := range a.cfg.Profiles {
			if p.ID != req.ID {
				next = append(next, p)
			}
		}
		a.cfg.Profiles = next
		if a.cfg.ActiveProfileID == req.ID {
			if len(a.cfg.Profiles) > 0 {
				a.cfg.ActiveProfileID = a.cfg.Profiles[0].ID
			} else {
				a.cfg.ActiveProfileID = ""
			}
			if a.vpnActive.Load() {
				go a.disconnectMASS()
			}
		}
		saveConfig(a.configFilePath, a.cfg)
		a.cfgMu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/profile/import", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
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
			http.Error(w, a.Tr("Ссылка должна начинаться с mass://", "URI must start with mass://"), 400)
			return
		}
		payload := strings.TrimPrefix(raw, "mass://")
		decoded, err := base64.RawURLEncoding.DecodeString(payload)
		if err != nil {
			decoded, err = base64.StdEncoding.DecodeString(payload)
			if err != nil {
				http.Error(w, a.Tr("Повреждённая строка mass://", "Malformed mass:// URI"), 400)
				return
			}
		}
		var p Profile
		if err := json.Unmarshal(decoded, &p); err != nil || p.Server == "" || p.Secret == "" {
			http.Error(w, a.Tr("В конфиге не хватает server или secret", "Missing server or secret in profile"), 400)
			return
		}
		p.ID = newID()
		if p.Name == "" {
			p.Name = p.Server
		}
		p.normalize()

		a.cfgMu.Lock()
		a.cfg.Profiles = append(a.cfg.Profiles, p)
		a.cfg.ActiveProfileID = p.ID
		saveConfig(a.configFilePath, a.cfg)
		a.cfgMu.Unlock()

		if a.vpnActive.Load() {
			a.disconnectMASS()
		}
		a.addLog("IMPORT", "Imported profile: "+p.Name, "sys", false)
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/profile/export", func(w http.ResponseWriter, r *http.Request) {
		if !a.checkAuth(w, r) {
			return
		}
		id := r.URL.Query().Get("id")
		a.cfgMu.RLock()
		var target *Profile
		for i := range a.cfg.Profiles {
			if a.cfg.Profiles[i].ID == id {
				cp := a.cfg.Profiles[i]
				cp.ID = ""
				target = &cp
				break
			}
		}
		a.cfgMu.RUnlock()
		if target == nil {
			http.Error(w, a.Tr("Профиль не найден", "Profile not found"), 404)
			return
		}
		b, _ := json.Marshal(target)
		uri := "mass://" + base64.RawURLEncoding.EncodeToString(b)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(uri))
	})

	mux.HandleFunc("/api/settings/preset", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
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
		a.cfgMu.Lock()
		a.cfg.RoutingPreset = req.Preset
		a.cfg.ForceDirect = fd
		a.cfg.ForceVPN = fv
		saveConfig(a.configFilePath, a.cfg)
		lp := a.cfg.LvesPlus
		a.cfgMu.Unlock()

		a.router.UpdateRules(fd, fv, lp)
		a.addLog("POLNUG", "Applied routing preset: "+req.Preset, "sys", false)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"preset":       req.Preset,
			"force_direct": strings.Join(fd, ", "),
			"force_vpn":    strings.Join(fv, ", "),
		})
	})

	mux.HandleFunc("/api/settings/save", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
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
		a.cfgMu.Lock()
		a.cfg.DoHURLs = splitClean(req.DoHURLs)
		a.cfg.LvesPlus = req.LvesPlus
		a.cfg.ForceDirect = splitClean(req.ForceDirect)
		a.cfg.ForceVPN = splitClean(req.ForceVPN)
		if req.Preset == "ru" || req.Preset == "global" || req.Preset == "custom" {
			a.cfg.RoutingPreset = req.Preset
		} else {
			a.cfg.RoutingPreset = "custom"
		}
		saveConfig(a.configFilePath, a.cfg)
		doh, fd, fv, lp := a.cfg.DoHURLs, a.cfg.ForceDirect, a.cfg.ForceVPN, a.cfg.LvesPlus
		a.cfgMu.Unlock()

		a.dnsRes.UpdateURLs(doh)
		a.router.UpdateRules(fd, fv, lp)
		a.addLog("POLNUG", "Routing rules updated", "sys", false)
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/clear-cache", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
			return
		}
		a.router.ClearCache()
		a.addLog("LVES+", "Probe and DNS cache cleared", "sys", false)
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/logs", func(w http.ResponseWriter, r *http.Request) {
		if !a.checkAuth(w, r) {
			return
		}
		a.logsMu.Lock()
		cp := append([]LogEntry(nil), a.logs...)
		a.logsMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(cp)
	})

	mux.HandleFunc("/api/clipboard", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
			return
		}
		var req struct {
			Text string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if err := a.plat.CopyToClipboard(req.Text); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/logs/clear", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
			return
		}
		a.logsMu.Lock()
		a.logs = nil
		a.logsMu.Unlock()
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
		a.cfgMu.RLock()
		theme := a.cfg.Theme
		lang := a.cfg.Lang
		a.cfgMu.RUnlock()
		if theme != "light" {
			theme = "dark"
		}
		if lang != "ru" && lang != "en" {
			lang = "en"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		html := strings.ReplaceAll(string(data), "__API_TOKEN__", a.apiToken)
		html = strings.ReplaceAll(html, "__THEME__", theme)
		html = strings.ReplaceAll(html, "__LANG__", lang)
		_, _ = w.Write([]byte(html))
	})

	go http.Serve(ln, mux)
	return "http://" + ln.Addr().String(), nil
}