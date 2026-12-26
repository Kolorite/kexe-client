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

const CurrentPresetVersion = 2

type Profile struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Server      string `json:"server"`
	ExtraPorts  string `json:"extra_ports,omitempty"`
	SNI         string `json:"sni"`
	Fingerprint string `json:"fingerprint"`
	Secret      string `json:"secret"`
	Pacing      bool   `json:"pacing"`
	Transport   string `json:"transport,omitempty"`
	UDPPort     int    `json:"udp_port,omitempty"`
}

func (p *Profile) normalize() {
	if strings.EqualFold(strings.TrimSpace(p.Fingerprint), "chrome") {
		p.Fingerprint = "chrome"
	} else {
		p.Fingerprint = "firefox"
	}
	if strings.TrimSpace(p.SNI) == "" {
		p.SNI = "www.asus.com"
	}
	p.ExtraPorts = strings.TrimSpace(p.ExtraPorts)
	switch strings.ToLower(strings.TrimSpace(p.Transport)) {
	case "macc", "udp":
		p.Transport = "macc"
	default:
		p.Transport = "tcp"
	}
	if p.UDPPort < 0 || p.UDPPort > 65535 {
		p.UDPPort = 0
	}
}

type Config struct {
	ActiveProfileID string            `json:"active_profile_id"`
	Profiles        []Profile         `json:"profiles"`
	Mode            string            `json:"mode"`
	Theme           string            `json:"theme"`
	Lang            string            `json:"lang"`
	AutoStart       bool              `json:"autostart"`
	Notifications   bool              `json:"notifications"`
	RoutingPreset   string            `json:"routing_preset"`
	PresetVersion   int               `json:"preset_version,omitempty"`
	SocksAddr       string            `json:"socks_addr"`
	DoHURLs         []string          `json:"doh_urls"`
	LvesPlus        bool              `json:"lves_plus"`
	ForceDirect     []string          `json:"force_direct"`
	ForceVPN        []string          `json:"force_vpn"`
	ExcludedApps    []string          `json:"excluded_apps,omitempty"`
	AppSplitMode    string            `json:"app_split_mode,omitempty"`
	KnownSSHHosts   map[string]string `json:"known_ssh_hosts,omitempty"`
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
			"googlevideo.com", "youtube.com", "youtubei.googleapis.com", "ytimg.com", "ggpht.com", "youtu.be",
			"gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com",
			"google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "gvt1.com", "gvt2.com",
			"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
			"claude.ai", "anthropic.com", "perplexity.ai",
			"instagram.com", "cdninstagram.com", "fbcdn.net",
			"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media",
			"tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-eu.com",
			"twitch.tv", "ttvnw.net", "jtvnw.net",
			"x.com", "twitter.com", "twimg.com",
			"sndcdn.com", "scdn.co",
			"whatsapp.com", "whatsapp.net",
			"t.me", "telegram.org", "telegram.me", "tdesktop.com", "telegra.ph",
			"91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.20.0/22", "91.108.56.0/22",
			"149.154.160.0/20", "91.105.192.0/23", "185.76.151.0/24",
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
		PresetVersion:   0,
		SocksAddr:       "127.0.0.1:1080",
		DoHURLs:         lves.DefaultDoH,
		LvesPlus:        false,
		ForceDirect:     []string{},
		ForceVPN:        []string{},
		ExcludedApps:    []string{},
		AppSplitMode:    "exclude",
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
		def.PresetVersion = CurrentPresetVersion
	} else if def.RoutingPreset == "ru" && def.PresetVersion < CurrentPresetVersion {
		_, ruVPN := presetRules("ru")
		have := make(map[string]bool, len(def.ForceVPN))
		for _, item := range def.ForceVPN {
			have[strings.ToLower(strings.TrimSpace(item))] = true
		}
		for _, item := range ruVPN {
			if !have[strings.ToLower(item)] {
				def.ForceVPN = append(def.ForceVPN, item)
			}
		}
		def.PresetVersion = CurrentPresetVersion
	}
	if def.AppSplitMode != "include" {
		def.AppSplitMode = "exclude"
	}
	if def.KnownSSHHosts == nil {
		def.KnownSSHHosts = make(map[string]string)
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
