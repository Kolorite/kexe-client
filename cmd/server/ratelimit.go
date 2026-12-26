package main

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type ipRateState struct {
	active      int
	windowStart time.Time
	hits        int
	lastSeen    time.Time
}

type unauthLimiter struct {
	maxGlobal    int32
	maxPerIP     int
	maxHitsWin   int
	window       time.Duration
	globalActive atomic.Int32

	mu    sync.Mutex
	peers map[string]*ipRateState
}

func newUnauthLimiter(maxGlobal int32, maxPerIP, maxHitsWin int, window time.Duration) *unauthLimiter {
	l := &unauthLimiter{
		maxGlobal:  maxGlobal,
		maxPerIP:   maxPerIP,
		maxHitsWin: maxHitsWin,
		window:     window,
		peers:      make(map[string]*ipRateState),
	}
	go l.gcLoop()
	return l
}

func (l *unauthLimiter) gcLoop() {
	t := time.NewTicker(60 * time.Second)
	for range t.C {
		cutoff := time.Now().Add(-2 * time.Minute)
		l.mu.Lock()
		for k, st := range l.peers {
			if st.active <= 0 && st.lastSeen.Before(cutoff) {
				delete(l.peers, k)
			}
		}
		l.mu.Unlock()
	}
}

func (l *unauthLimiter) Acquire(remote net.Addr) (func(), bool) {
	if remote == nil {
		return func() {}, true
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		host = remote.String()
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return func() {}, true
	}

	if l.globalActive.Add(1) > l.maxGlobal {
		l.globalActive.Add(-1)
		return nil, false
	}

	now := time.Now()
	l.mu.Lock()
	st, ok := l.peers[host]
	if !ok {
		if len(l.peers) >= 16384 {
			l.mu.Unlock()
			l.globalActive.Add(-1)
			return nil, false
		}
		st = &ipRateState{windowStart: now, lastSeen: now}
		l.peers[host] = st
	}
	if now.Sub(st.windowStart) >= l.window {
		st.windowStart = now
		st.hits = 0
	}
	if st.active >= l.maxPerIP || st.hits >= l.maxHitsWin {
		st.lastSeen = now
		l.mu.Unlock()
		l.globalActive.Add(-1)
		return nil, false
	}
	st.active++
	st.hits++
	st.lastSeen = now
	l.mu.Unlock()

	var once sync.Once
	release := func() {
		once.Do(func() {
			l.globalActive.Add(-1)
			l.mu.Lock()
			if cur, exists := l.peers[host]; exists {
				cur.active--
				if cur.active < 0 {
					cur.active = 0
				}
				cur.lastSeen = time.Now()
			}
			l.mu.Unlock()
		})
	}
	return release, true
}
