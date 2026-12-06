package kexecore

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"strings"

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
		}, []string{
			"googlevideo.com", "youtube.com", "ytimg.com", "ggpht.com", "youtu.be",
			"instagram.com", "cdninstagram.com", "fbcdn.net",
			"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media",
			"tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-eu.com",
			"twitch.tv", "ttvnw.net", "jtvnw.net",
			"x.com", "twitter.com", "twimg.com",
			"sndcdn.com", "scdn.co",
		}
	default:
		return []string{}, []string{}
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

func ResolveServerIPv4(serverAddr string) net.IP {
	host, _, err := net.SplitHostPort(serverAddr)
	if err != nil {
		host = serverAddr
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.To4()
	}
	if ips, err := net.LookupIP(host); err == nil {
		for _, ip := range ips {
			if v4 := ip.To4(); v4 != nil {
				return v4
			}
		}
	}
	return nil
}

func loadConfig(path string, plat Platform) Config {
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

	if plat.OS() == "android" {
		def.Mode = "tun"
	} else if def.Mode != "tun" && def.Mode != "socks" {
		def.Mode = "tun"
	}
	if def.Theme != "dark" && def.Theme != "light" {
		def.Theme = "dark"
	}
	if def.Lang != "ru" && def.Lang != "en" {
		def.Lang = plat.DetectSystemLang()
		if def.Lang != "ru" && def.Lang != "en" {
			def.Lang = "en"
		}
	}

	if def.RoutingPreset == "" {
		if def.Lang == "ru" {
			def.RoutingPreset = "ru"
		} else {
			def.RoutingPreset = "global"
		}
		def.ForceDirect, def.ForceVPN = presetRules(def.RoutingPreset)
	} else if def.RoutingPreset == "ru" && len(def.ForceVPN) == 0 {
		_, def.ForceVPN = presetRules("ru")
	} else if def.RoutingPreset == "ru" && len(def.ForceVPN) == 0 {
		_, def.ForceVPN = presetRules("ru")
	} else if def.RoutingPreset == "ru" && len(def.ForceVPN) == 0 {
		_, def.ForceVPN = presetRules("ru")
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
	def.AutoStart = plat.IsAutoStartEnabled()
	saveConfig(path, def)
	return def
}

func saveConfig(path string, c Config) {
	out, _ := json.MarshalIndent(c, "", "  ")
	_ = os.WriteFile(path, out, 0600)
}