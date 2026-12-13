//go:build android

package tunengine

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type ProtectFunc func(fd int) bool

type Engine struct {
	gvisorCore
	tunFile  *os.File
	mtu      int
	ctx      context.Context
	cancel   context.CancelFunc
	stopOnce sync.Once
}

func NewProtectedDialer(protect ProtectFunc, timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			if protect == nil {
				return nil
			}
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if !protect(int(fd)) {
					sockErr = errors.New("android VpnService.protect failed")
				}
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
}

func StartFromFD(
	tunFD int,
	mtu int,
	onTCP func(routeTarget, rawTarget string) (net.Conn, bool, error),
	onUDP func(dstAddr string) (net.Conn, bool, error),
	onDNS func(query []byte) []byte,
) (*Engine, error) {
	if tunFD < 0 {
		return nil, errors.New("invalid Android TUN file descriptor")
	}
	if mtu <= 0 {
		mtu = 1500
	}

	// Non-blocking mode lets Go's netpoller manage the fd so Close() unblocks Read immediately.
	_ = unix.SetNonblock(tunFD, true)
	f := os.NewFile(uintptr(tunFD), "kexe-android-tun")
	if f == nil {
		return nil, errors.New("failed to wrap TUN file descriptor")
	}

	ctx, cancel := context.WithCancel(context.Background())
	eng := &Engine{
		gvisorCore: gvisorCore{
			OnTCP: onTCP,
			OnUDP: onUDP,
			OnDNS: onDNS,
		},
		tunFile: f,
		mtu:     mtu,
		ctx:     ctx,
		cancel:  cancel,
	}

	if err := eng.gvisorCore.init(uint32(mtu)); err != nil {
		eng.Stop()
		return nil, err
	}

	go eng.pumpTunToStack()
	go eng.gvisorCore.pumpOutbound(eng.ctx, func(raw []byte) {
		_, _ = eng.tunFile.Write(raw)
	})

	return eng, nil
}

func (e *Engine) pumpTunToStack() {
	buf := make([]byte, e.mtu+64)
	for {
		n, err := e.tunFile.Read(buf)
		if n > 0 {
			if (buf[0] >> 4) == 6 {
				if rej := buildIPv6Reject(buf[:n]); len(rej) > 0 {
					_, _ = e.tunFile.Write(rej)
				}
			} else if rej := buildIPv4QUICReject(buf[:n]); len(rej) > 0 {
				_, _ = e.tunFile.Write(rej)
			} else {
				e.gvisorCore.injectIPv4(buf[:n])
			}
		}
		if err != nil {
			if e.ctx.Err() != nil {
				return
			}
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) {
				continue
			}
			return
		}
	}
}

func (e *Engine) Stop() {
	e.stopOnce.Do(func() {
		e.cancel()
		e.gvisorCore.close()
		if e.tunFile != nil {
			_ = e.tunFile.Close()
		}
	})
}
