package kexecore

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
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
	gotTok := r.Header.Get("X-Kexe-Token")
	if len(gotTok) != len(a.apiToken) || subtle.ConstantTimeCompare([]byte(gotTok), []byte(a.apiToken)) != 1 {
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
	var rawBoot [16]byte
	_, _ = rand.Read(rawBoot[:])
	a.bootToken = hex.EncodeToString(rawBoot[:])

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

		activeTransport := "tcp"
		for _, p := range c.Profiles {
			if p.ID == c.ActiveProfileID {
				if p.Transport == "macc" {
					activeTransport = "macc"
				}
				break
			}
		}

		activePairs := 0
		maccUDPActive := false
		var maccUDPRx, maccFECRec, maccNacks uint64
		a.poolMu.Lock()
		curMirror := a.currentMirror
		curEndpoint := a.currentEndpoint
		curCipher := a.currentCipher
		for i := 0; i < PoolSize; i++ {
			if a.pool[i] != nil && a.pool[i].sess != nil && !a.pool[i].sess.IsClosed() {
				activePairs++
				if a.pool[i].useMACC {
					activeTransport = "macc"
				}
				if a.pool[i].sess.IsMACCActive() {
					maccUDPActive = true
				}
				rx, fec, nk := a.pool[i].sess.MACCStats()
				maccUDPRx += rx
				maccFECRec += fec
				maccNacks += nk
			}
		}
		a.poolMu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"platform":           a.plat.OS(),
			"version":            Version,
			"protocol_version":   ProtocolVersion,
			"is_admin":           isAdmin,
			"active":             a.vpnActive.Load(),
			"mode":               c.Mode,
			"theme":              c.Theme,
			"lang":               c.Lang,
			"autostart":          a.plat.IsAutoStartEnabled(),
			"notifications":      c.Notifications,
			"routing_preset":     c.RoutingPreset,
			"pool_active":        activePairs,
			"pool_size":          PoolSize,
			"rotations":          a.rotationsCnt.Load(),
			"ping_ms":            a.lastPingMs.Load(),
			"tunneled":           a.tunneledCount.Load(),
			"bypassed":           a.bypassedCount.Load(),
			"active_profile_id":  c.ActiveProfileID,
			"profiles":           c.Profiles,
			"doh_urls":           strings.Join(c.DoHURLs, ", "),
			"lves_plus":          c.LvesPlus,
			"force_direct":       strings.Join(c.ForceDirect, ", "),
			"force_vpn":          strings.Join(c.ForceVPN, ", "),
			"excluded_apps":      append([]string{}, c.ExcludedApps...),
			"app_split_mode":     c.AppSplitMode,
			"socks_addr":         c.SocksAddr,
			"active_mirror":      curMirror,
			"active_endpoint":    curEndpoint,
			"active_cipher":      curCipher,
			"active_transport":   activeTransport,
			"macc_udp_active":    maccUDPActive,
			"macc_udp_rx":        maccUDPRx,
			"macc_fec_recovered": maccFECRec,
			"macc_nacks":         maccNacks,
			"error":              a.getErr(),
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
		sshPort := strings.TrimSpace(req.SSHPort)
		if sshPort == "" {
			sshPort = "22"
		}
		sshKey := strings.ToLower(strings.TrimSpace(req.Host)) + ":" + sshPort
		a.cfgMu.RLock()
		if a.cfg.KnownSSHHosts != nil {
			req.KnownFingerprint = a.cfg.KnownSSHHosts[sshKey]
		}
		a.cfgMu.RUnlock()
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

			transport := "tcp"
			if res.UDPPort > 0 {
				transport = "macc"
			}
			p := Profile{
				ID:          newID(),
				Name:        res.Name,
				Server:      res.Server,
				ExtraPorts:  res.ExtraPorts,
				SNI:         res.SNI,
				Fingerprint: "firefox",
				Secret:      res.Secret,
				Pacing:      true,
				Transport:   transport,
				UDPPort:     res.UDPPort,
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
			if res.HostFingerprint != "" {
				if a.cfg.KnownSSHHosts == nil {
					a.cfg.KnownSSHHosts = make(map[string]string)
				}
				a.cfg.KnownSSHHosts[sshKey] = res.HostFingerprint
			}
			a.cfg.ActiveProfileID = p.ID
			a.activePortIdx.Store(0)
			a.activeMirrorIdx.Store(0)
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
		sshPort := strings.TrimSpace(req.SSHPort)
		if sshPort == "" {
			sshPort = "22"
		}
		sshKey := strings.ToLower(strings.TrimSpace(req.Host)) + ":" + sshPort
		a.cfgMu.RLock()
		if a.cfg.KnownSSHHosts != nil {
			req.KnownFingerprint = a.cfg.KnownSSHHosts[sshKey]
		}
		a.cfgMu.RUnlock()
		a.deployLogs = []string{a.Tr("Старт удаления MASS Server с VDS...", "Starting MASS Server removal from VPS...")}
		a.deployErr = ""
		a.deployDone = false
		a.deployMu.Unlock()

		go func() {
			fp, err := deployer.Uninstall(req, func(msg string) {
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
			if fp != "" {
				a.cfgMu.Lock()
				if a.cfg.KnownSSHHosts == nil {
					a.cfg.KnownSSHHosts = make(map[string]string)
				}
				a.cfg.KnownSSHHosts[sshKey] = fp
				saveConfig(a.configFilePath, a.cfg)
				a.cfgMu.Unlock()
			}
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
				a.activePortIdx.Store(0)
				a.activeMirrorIdx.Store(0)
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
			a.activePortIdx.Store(0)
			a.activeMirrorIdx.Store(0)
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
				a.activePortIdx.Store(0)
				a.activeMirrorIdx.Store(0)
			} else {
				a.cfg.ActiveProfileID = ""
				a.activePortIdx.Store(0)
				a.activeMirrorIdx.Store(0)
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
		a.activePortIdx.Store(0)
		a.activeMirrorIdx.Store(0)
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

	mux.HandleFunc("/api/profile/qr", func(w http.ResponseWriter, r *http.Request) {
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
		dataURL, err := generateQRDataURL(uri)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"name":     target.Name,
			"uri":      uri,
			"data_url": dataURL,
		})
	})

	mux.HandleFunc("/api/qr/decode", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
			return
		}
		text, err := decodeQRImage(r.Body)
		if err != nil {
			http.Error(w, a.Tr("QR-код не распознан", "QR code not recognized"), 422)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"text": text})
	})

	mux.HandleFunc("/api/update/check", func(w http.ResponseWriter, r *http.Request) {
		if !a.checkAuth(w, r) {
			return
		}
		var dialCtx func(ctx context.Context, network, addr string) (net.Conn, error)
		if a.vpnActive.Load() {
			dialCtx = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return a.getStream(addr)
			}
		}
		info, err := checkGithubUpdate(Version, dialCtx)
		if err != nil {
			http.Error(w, a.Tr("Не удалось проверить обновления", "Failed to check updates"), 502)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(info)
	})

	mux.HandleFunc("/api/open-url", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
			return
		}
		var req struct {
			URL string `json:"url"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if !isAllowedExternalURL(req.URL) {
			http.Error(w, "forbidden url", 403)
			return
		}
		if err := a.plat.OpenURL(req.URL); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.WriteHeader(http.StatusOK)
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
		a.cfg.PresetVersion = CurrentPresetVersion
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
		a.cfg.PresetVersion = CurrentPresetVersion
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

	mux.HandleFunc("/api/apps", func(w http.ResponseWriter, r *http.Request) {
		if !a.checkAuth(w, r) {
			return
		}
		apps, err := a.plat.ListInstalledApps()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		if apps == nil {
			apps = []AppInfo{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(apps)
	})

	mux.HandleFunc("/api/apps/excluded", func(w http.ResponseWriter, r *http.Request) {
		if !a.requirePost(w, r) {
			return
		}
		var req struct {
			Packages []string `json:"packages"`
			Mode     string   `json:"mode"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		mode := "exclude"
		if req.Mode == "include" {
			mode = "include"
		}
		seen := make(map[string]bool)
		clean := make([]string, 0, len(req.Packages))
		for _, pkg := range req.Packages {
			p := strings.TrimSpace(pkg)
			if p == "" || seen[p] {
				continue
			}
			seen[p] = true
			clean = append(clean, p)
		}
		a.cfgMu.Lock()
		a.cfg.ExcludedApps = clean
		a.cfg.AppSplitMode = mode
		saveConfig(a.configFilePath, a.cfg)
		a.cfgMu.Unlock()

		a.addLog("POLNUG", a.Tr("Исключения приложений обновлены", "Excluded apps updated"), "sys", false)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"count":          len(clean),
			"need_reconnect": a.vpnActive.Load(),
		})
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
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != "127.0.0.1" && host != "localhost" {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		gotBoot := r.URL.Query().Get("k")
		if len(gotBoot) != len(a.bootToken) || subtle.ConstantTimeCompare([]byte(gotBoot), []byte(a.bootToken)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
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
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		html := strings.ReplaceAll(string(data), "__API_TOKEN__", a.apiToken)
		html = strings.ReplaceAll(html, "__THEME__", theme)
		html = strings.ReplaceAll(html, "__LANG__", lang)
		_, _ = w.Write([]byte(html))
	})

	go http.Serve(ln, mux)
	return "http://" + ln.Addr().String() + "/?k=" + a.bootToken, nil
}
