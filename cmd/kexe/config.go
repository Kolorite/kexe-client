package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"kexe-client/pkg/lves"
)

type Profile struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Server      string `json:"server"`
	ExtraPorts  string `json:"extra_ports,omitempty"`
	SNI         string `json:"sni"`
	Fingerprint string `json:"fingerprint"`
	Secret      string `json:"secret"`
	Pacing      bool   `json:"pacing"`
}

func (p *Profile) normalize() {
	if p.Fingerprint == "" {
		p.Fingerprint = "firefox"
	}
	if p.SNI == "" {
		p.SNI = "www.asus.com, www.amd.com, www.yahoo.com, www.nvidia.com, www.samsung.com, www.logitech.com, www.sony.com, www.dell.com, www.hp.com, www.intel.com"
	}
	p.ExtraPorts = strings.TrimSpace(p.ExtraPorts)
}

type Config struct {
	ActiveProfileID string    `json:"active_profile_id"`
	Profiles        []Profile `json:"profiles"`
	Mode            string    `json:"mode"`
	Theme           string    `json:"theme"`
	Lang            string    `json:"lang"`
	AutoStart       bool      `json:"autostart"`
	Notifications   bool      `json:"notifications"`
	RoutingPreset   string    `json:"routing_preset"`
	SocksAddr       string    `json:"socks_addr"`
	DoHURLs         []string  `json:"doh_urls"`
	LvesPlus        bool      `json:"lves_plus"`
	ForceDirect     []string  `json:"force_direct"`
	ForceVPN        []string  `json:"force_vpn"`
}

var (
	cfg            Config
	cfgMu          sync.RWMutex
	dataDir        string
	configFilePath string
	crashLogPath   string
	crashLogFile   *os.File
)

// presetRules returns built-in POLNUG Direct/MASS lists for a region preset.
func presetRules(preset string) ([]string, []string) {
	switch preset {
	case "ru":
		return []string{
			".ru", ".рф", ".su", ".by",
			"wildberries.ru", "wb.ru", "wbstatic.net",
			"ozon.ru", "ozonru.me", "ozonusercontent.com",
			"max.ru",
			"vk.com", "vkuser.net", "userapi.com", "vk-cdn.net",
			"yandex.ru", "ya.ru", "yastatic.net", "yandex.net",
			"sberbank.ru", "tbank.ru", "alfabank.ru", "vtb.ru",
			"gosuslugi.ru", "avito.ru",
		}, []string{}
	default:
		return []string{}, []string{}
	}
}

func chdirToExeDir() {
	if exe, err := os.Executable(); err == nil {
		_ = os.Chdir(filepath.Dir(exe))
	}
}

// initPaths resolves the writable data dir (%APPDATA%\KEXE by default,
// or next to K.exe when a "portable" marker file is present).
func initPaths() {
	exeDir := "."
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}

	if _, err := os.Stat(filepath.Join(exeDir, "portable")); err == nil {
		dataDir = exeDir
	} else if uc, err := os.UserConfigDir(); err == nil && uc != "" {
		dataDir = filepath.Join(uc, "KEXE")
		_ = os.MkdirAll(dataDir, 0700)
	} else {
		dataDir = exeDir
	}

	configFilePath = filepath.Join(dataDir, "config.json")
	crashLogPath = filepath.Join(dataDir, "kexe-crash.log")

	if _, err := os.Stat(configFilePath); os.IsNotExist(err) {
		for _, legacy := range []string{filepath.Join(exeDir, "config.json"), "config.json"} {
			if legacy == configFilePath {
				continue
			}
			if raw, rerr := os.ReadFile(legacy); rerr == nil && len(raw) > 2 {
				_ = os.WriteFile(configFilePath, raw, 0600)
				break
			}
		}
	}
}

func initCrashLog() {
	f, err := os.OpenFile(crashLogPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err == nil {
		crashLogFile = f
		os.Stderr = f
		_ = windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(f.Fd()))
	}
}

func newID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func splitClean(s string) []string {
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func getLang() string {
	cfgMu.RLock()
	l := cfg.Lang
	cfgMu.RUnlock()
	if l != "ru" && l != "en" {
		return "en"
	}
	return l
}

func tr(ru, en string) string {
	if getLang() == "ru" {
		return ru
	}
	return en
}

func loadConfig(path string) Config {
	def := Config{
		ActiveProfileID: "",
		Profiles:        []Profile{},
		Mode:            "tun",
		Theme:           "dark",
		Lang:            "",
		AutoStart:       false,
		Notifications:   true,
		RoutingPreset:   "",
		SocksAddr:       "127.0.0.1:1080",
		DoHURLs:         lves.DefaultDoH,
		LvesPlus:        true,
		ForceDirect:     []string{},
		ForceVPN:        []string{},
	}

	data, err := os.ReadFile(path)
	if err == nil {
		_ = json.Unmarshal(data, &def)
	}

	filtered := make([]Profile, 0, len(def.Profiles))
	for _, p := range def.Profiles {
		if p.ID == "local-test" && p.Server == "127.0.0.1:8443" {
			continue
		}
		p.normalize()
		filtered = append(filtered, p)
	}
	def.Profiles = filtered

	if def.Mode != "tun" && def.Mode != "socks" {
		def.Mode = "tun"
	}
	if def.Theme != "dark" && def.Theme != "light" {
		def.Theme = "dark"
	}
	if def.Lang != "ru" && def.Lang != "en" {
		def.Lang = detectSystemLang()
	}

	if def.RoutingPreset == "" {
		if def.Lang == "ru" {
			def.RoutingPreset = "ru"
		} else {
			def.RoutingPreset = "global"
		}
		def.ForceDirect, def.ForceVPN = presetRules(def.RoutingPreset)
	}

	if len(def.Profiles) == 0 {
		def.ActiveProfileID = ""
	} else {
		found := false
		for _, p := range def.Profiles {
			if p.ID == def.ActiveProfileID {
				found = true
				break
			}
		}
		if !found {
			def.ActiveProfileID = def.Profiles[0].ID
		}
	}

	if len(def.DoHURLs) == 0 {
		def.DoHURLs = lves.DefaultDoH
	}
	if def.SocksAddr == "" {
		def.SocksAddr = "127.0.0.1:1080"
	}
	def.AutoStart = isAutoStartEnabled()
	saveConfig(path, def)
	return def
}

func saveConfig(path string, c Config) {
	out, _ := json.MarshalIndent(c, "", "  ")
	_ = os.WriteFile(path, out, 0600)
}

func getActiveProfile() (Profile, bool) {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	if len(cfg.Profiles) == 0 {
		return Profile{}, false
	}
	for _, p := range cfg.Profiles {
		if p.ID == cfg.ActiveProfileID {
			return p, true
		}
	}
	return cfg.Profiles[0], true
}
