package kexecore

import "net"

const (
	Version         = "1.4.0"
	ProtocolVersion = "2.5"
	PoolSize        = 2
)

type AppInfo struct {
	Name    string `json:"name"`
	Package string `json:"package"`
}

type TunCallbacks struct {
	OnTCP        func(routeTarget, rawTarget string) (net.Conn, bool, error)
	OnUDP        func(dstAddr string) (net.Conn, bool, error)
	OnDNS        func(query []byte) []byte
	ExcludedApps []string
	AppSplitMode string
}

type TunHandle interface {
	Stop()
}

type Platform interface {
	OS() string
	DataDir() string
	DetectSystemLang() string
	IsAdmin() bool
	RestartAsAdmin() error
	IsAutoStartEnabled() bool
	SetAutoStart(enable bool) error
	SetSystemProxy(enable bool, socksAddr string)
	CopyToClipboard(text string) error
	OnThemeChanged(dark bool)
	ShowNotification(title, msg string)
	AllowNotifications() bool
	OnVPNStateChanged(active bool)
	OnQuit()

	ListInstalledApps() ([]AppInfo, error)
	OpenURL(rawURL string) error

	PrepareTUN(serverAddr string) (tcpDialer *net.Dialer, udpDialer *net.Dialer, serverIP net.IP, err error)
	StartTUN(cb TunCallbacks) (TunHandle, string, error)
	CleanupTUN()
}
