package kexecore

import "net"

const (
	Version         = "1.3.0"
	ProtocolVersion = "1.1"
	PoolSize        = 2
)

type TunCallbacks struct {
	OnTCP func(routeTarget, rawTarget string) (net.Conn, bool, error)
	OnUDP func(dstAddr string) (net.Conn, bool, error)
	OnDNS func(query []byte) []byte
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

	PrepareTUN(serverAddr string) (tcpDialer *net.Dialer, udpDialer *net.Dialer, serverIP net.IP, err error)
	StartTUN(cb TunCallbacks) (TunHandle, string, error)
	CleanupTUN()
}