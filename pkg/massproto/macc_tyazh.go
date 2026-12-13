package massproto

import (
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"kexe-client/pkg/vesus"
)

const (
	tyazhRingSize = 16384
	tyazhRingMask = tyazhRingSize - 1
	tyazhInitRate = 16.0 * 1024 * 1024 // 128 Mbps initial pacing rate
	tyazhMinRate  = 512.0 * 1024       // 4 Mbps floor
	tyazhMaxRate  = 75.0 * 1024 * 1024 // 600 Mbps cap per session
	tyazhMinBurst = 64.0 * 1024        // 64 KB min smooth burst (eliminates 1ms timer ceiling)
	tyazhMaxBurst = 192.0 * 1024       // 192 KB max burst cap
	tyazhMinInfl  = 512 * 1024         // 512 KB min inflight
	tyazhMaxInfl  = 4 * 1024 * 1024    // 4 MB max inflight (OOM safe)
)

var maccBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, maccMaxDataChunk)
		return &b
	},
}

func putMACCBuf(bp *[]byte) {
	if bp != nil && cap(*bp) >= maccMaxDataChunk {
		*bp = (*bp)[:maccMaxDataChunk]
		maccBufPool.Put(bp)
	}
}

type MACCHub struct {
	mu       sync.RWMutex
	sessions map[[8]byte]*maccServerSession
	conns    []*net.UDPConn
	closed   atomic.Bool
}

func NewMACCHub() *MACCHub {
	return &MACCHub{
		sessions: make(map[[8]byte]*maccServerSession),
	}
}

func (h *MACCHub) ListenUDP(addr string) error {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return err
	}
	_ = conn.SetReadBuffer(8 * 1024 * 1024)
	_ = conn.SetWriteBuffer(8 * 1024 * 1024)

	h.mu.Lock()
	h.conns = append(h.conns, conn)
	h.mu.Unlock()

	go h.readLoop(conn)
	return nil
}

func (h *MACCHub) Close() {
	if !h.closed.Swap(true) {
		h.mu.Lock()
		for _, c := range h.conns {
			_ = c.Close()
		}
		h.conns = nil
		h.mu.Unlock()
	}
}

func (h *MACCHub) register(connID [8]byte, s *maccServerSession) {
	h.mu.Lock()
	h.sessions[connID] = s
	h.mu.Unlock()
}

func (h *MACCHub) unregister(connID [8]byte, s *maccServerSession) {
	h.mu.Lock()
	if cur, ok := h.sessions[connID]; ok && cur == s {
		delete(h.sessions, connID)
	}
	h.mu.Unlock()
}

func (h *MACCHub) readLoop(conn *net.UDPConn) {
	buf := make([]byte, 2048)
	for {
		n, remoteAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if h.closed.Load() {
				return
			}
			continue
		}
		if n < maccOuterHdrLen+8+16 || (buf[0]&0xC0) != 0x40 {
			continue
		}
		var connID [8]byte
		copy(connID[:], buf[1:9])
		h.mu.RLock()
		sess := h.sessions[connID]
		h.mu.RUnlock()
		if sess != nil {
			sess.onClientBeacon(conn, remoteAddr, buf[:n])
		}
	}
}

type maccTxItem struct {
	sid       uint32
	streamOff uint64
	data      []byte
	bufPtr    *[]byte
}

type maccFallbackItem struct {
	sid       uint32
	relSeq    uint32
	streamOff uint64
	data      []byte
	bufPtr    *[]byte
}

type sentUDPEntry struct {
	relSeq      uint32
	sid         uint32
	streamOff   uint64
	data        []byte
	bufPtr      *[]byte
	wireBytes   int
	firstSentAt time.Time
	sentAt      time.Time
	retries     int
}

type bwSample struct {
	at   time.Time
	rate float64
}

type maccServerSession struct {
	sess             *SplitSession
	hub              *MACCHub
	connID           [8]byte
	keys             *vesus.MACCKeys
	peerMu           sync.RWMutex
	udpConn          *net.UDPConn
	peerAddr         *net.UDPAddr
	lastBeaconSeq    uint32
	udpActive        atomic.Bool
	readySent        atomic.Bool
	lastBeatNs       atomic.Int64
	lastFbNs         atomic.Int64
	udpDisabledUntil atomic.Int64
	blackholeCount   atomic.Int32

	expressCh     chan maccTxItem
	bulkCh        chan maccTxItem
	fbCh          chan maccFeedback
	tcpFallbackCh chan maccFallbackItem
	closeOnce     sync.Once
}

func newMACCServerSession(sess *SplitSession, hub *MACCHub, connID [8]byte, keys *vesus.MACCKeys) *maccServerSession {
	ms := &maccServerSession{
		sess:          sess,
		hub:           hub,
		connID:        connID,
		keys:          keys,
		expressCh:     make(chan maccTxItem, 512),
		bulkCh:        make(chan maccTxItem, 1024),
		fbCh:          make(chan maccFeedback, 64),
		tcpFallbackCh: make(chan maccFallbackItem, 4096),
	}
	now := time.Now().UnixNano()
	ms.lastBeatNs.Store(now)
	ms.lastFbNs.Store(now)
	if hub != nil {
		hub.register(connID, ms)
	}
	go ms.tcpFallbackLoop()
	go ms.sendLoop()
	return ms
}

func (m *maccServerSession) IsUDPActive() bool {
	return m.udpActive.Load()
}

func (m *maccServerSession) Close() {
	m.closeOnce.Do(func() {
		m.udpActive.Store(false)
		if m.hub != nil {
			m.hub.unregister(m.connID, m)
		}
	})
}

func (m *maccServerSession) tcpFallbackLoop() {
	for {
		select {
		case <-m.sess.doneCh:
			return
		case item := <-m.tcpFallbackCh:
			_ = m.sess.writeDataOff(item.sid, item.relSeq, item.streamOff, item.data)
			putMACCBuf(item.bufPtr)
		}
	}
}

func (m *maccServerSession) enqueueFallback(sid, relSeq uint32, off uint64, data []byte, bp *[]byte) {
	if len(data) == 0 {
		putMACCBuf(bp)
		return
	}
	select {
	case m.tcpFallbackCh <- maccFallbackItem{
		sid:       sid,
		relSeq:    relSeq,
		streamOff: off,
		data:      data,
		bufPtr:    bp,
	}:
	case <-m.sess.doneCh:
		putMACCBuf(bp)
	}
}

func (m *maccServerSession) onClientBeacon(conn *net.UDPConn, addr *net.UDPAddr, pkt []byte) {
	var scratch [96]byte
	seq, ok := cmOpenBeacon(scratch[:0], m.keys, pkt)
	if !ok || seq == 0 {
		return
	}
	m.peerMu.Lock()
	if seq <= m.lastBeaconSeq {
		m.peerMu.Unlock()
		return
	}
	m.lastBeaconSeq = seq
	m.udpConn = conn
	m.peerAddr = addr
	m.peerMu.Unlock()

	now := time.Now().UnixNano()
	m.lastBeatNs.Store(now)
	if now < m.udpDisabledUntil.Load() {
		return
	}
	m.lastFbNs.Store(now)
	m.udpActive.Store(true)

	if !m.readySent.Swap(true) {
		go func() {
			_ = m.sess.writeFrame(cmdMaccReady, 0, nil)
		}()
	}
}

func (m *maccServerSession) OnFeedback(fb maccFeedback) {
	m.lastFbNs.Store(time.Now().UnixNano())
	if fb.DeliveredBytes > 0 {
		m.blackholeCount.Store(0)
	}
	select {
	case m.fbCh <- fb:
	default:
		select {
		case <-m.fbCh:
		default:
		}
		select {
		case m.fbCh <- fb:
		default:
		}
	}
}

func (m *maccServerSession) EnqueueData(sid uint32, off uint64, chunk []byte, express bool) bool {
	if !m.udpActive.Load() {
		return false
	}
	var cp []byte
	var bp *[]byte
	if len(chunk) <= maccMaxDataChunk {
		bp = maccBufPool.Get().(*[]byte)
		cp = (*bp)[:len(chunk)]
	} else {
		cp = make([]byte, len(chunk))
	}
	copy(cp, chunk)
	item := maccTxItem{
		sid:       sid,
		streamOff: off,
		data:      cp,
		bufPtr:    bp,
	}
	ch := m.bulkCh
	if express {
		ch = m.expressCh
	}
	select {
	case ch <- item:
		return true
	case <-m.sess.doneCh:
		putMACCBuf(bp)
		return true
	}
}

func (m *maccServerSession) sendLoop() {
	defer m.Close()

	var (
		nextWireSeq   uint32
		nextRelSeq    uint32
		oldestRelSeq  uint32 = 1
		inflightBytes int64
		sentRing      [tyazhRingSize]*sentUDPEntry
		fec           = newCKFECEncoder(12)

		pacingRate  = tyazhInitRate
		maxBw       = tyazhInitRate
		bwWin       = make([]bwSample, 0, 64)
		minRTT      = 90 * time.Millisecond
		tokens      = tyazhMinBurst
		lastTokenAt = time.Now()
		lastProbeAt = time.Now()

		innerBuf [maccMaxInnerLen]byte
		outerBuf [maccMaxOuterLen]byte
	)

	rtoTick := time.NewTicker(25 * time.Millisecond)
	defer rtoTick.Stop()
	fecTick := time.NewTicker(3 * time.Millisecond)
	defer fecTick.Stop()
	paceTimer := time.NewTimer(time.Hour)
	if !paceTimer.Stop() {
		select {
		case <-paceTimer.C:
		default:
		}
	}
	defer paceTimer.Stop()

	sendRawUDP := func(wireSeq uint32, inner []byte) (int, bool) {
		if wireSeq >= 0xFFFFFF00 {
			go m.sess.Close()
			return 0, false
		}
		m.peerMu.RLock()
		conn := m.udpConn
		addr := m.peerAddr
		m.peerMu.RUnlock()
		if conn == nil || addr == nil {
			return 0, false
		}
		wire := cmSealS2C(outerBuf[:0], m.keys, m.connID, wireSeq, inner)
		n, err := conn.WriteToUDP(wire, addr)
		if err != nil {
			return 0, false
		}
		return n, true
	}

	sendParity := func(gid uint32, actualK uint8, parity []byte) {
		if len(parity) == 0 {
			return
		}
		nextWireSeq++
		inner := innerBuf[:maccInnerHdrLen+len(parity)]
		inner[0] = maccPktFEC
		binary.BigEndian.PutUint32(inner[1:5], gid)
		inner[5] = actualK
		inner[6] = actualK
		copy(inner[7:], parity)
		if n, ok := sendRawUDP(nextWireSeq, inner); ok {
			tokens -= float64(n)
		}
	}

	clearSlot := func(rseq uint32) {
		slot := rseq & tyazhRingMask
		if e := sentRing[slot]; e != nil && e.relSeq == rseq {
			inflightBytes -= int64(e.wireBytes)
			if inflightBytes < 0 {
				inflightBytes = 0
			}
			sentRing[slot] = nil
			putMACCBuf(e.bufPtr)
		}
	}

	takeForFallback := func(rseq uint32) {
		slot := rseq & tyazhRingMask
		if e := sentRing[slot]; e != nil && e.relSeq == rseq {
			inflightBytes -= int64(e.wireBytes)
			if inflightBytes < 0 {
				inflightBytes = 0
			}
			sentRing[slot] = nil
			m.enqueueFallback(e.sid, e.relSeq, e.streamOff, e.data, e.bufPtr)
		}
	}

	retransmitRel := func(rseq uint32, now time.Time) {
		slot := rseq & tyazhRingMask
		e := sentRing[slot]
		if e == nil || e.relSeq != rseq {
			return
		}
		if e.retries >= 2 || now.Sub(e.firstSentAt) >= 420*time.Millisecond || !m.udpActive.Load() {
			takeForFallback(rseq)
			return
		}
		nextWireSeq++
		inner := innerBuf[:maccInnerHdrLen+maccShardHdrLen+len(e.data)]
		inner[0] = maccPktTCPData
		binary.BigEndian.PutUint32(inner[1:5], 0)
		inner[5] = 0
		inner[6] = 0
		cmBuildDataShard(inner[7:], e.relSeq, maccPktTCPData, e.sid, e.streamOff, e.data)

		if n, ok := sendRawUDP(nextWireSeq, inner); ok {
			tokens -= float64(n)
			e.sentAt = now
			e.retries++
		} else {
			takeForFallback(rseq)
		}
	}

	applyFeedback := func(fb maccFeedback, now time.Time) {
		rttInflated := false
		if fb.HighestSeq > 0 {
			if e := sentRing[fb.HighestSeq&tyazhRingMask]; e != nil && e.relSeq == fb.HighestSeq && e.retries == 0 {
				rtt := now.Sub(e.firstSentAt)
				if rtt >= 4*time.Millisecond && rtt <= 500*time.Millisecond {
					if rtt < minRTT {
						minRTT = rtt
					} else {
						if rtt > minRTT+45*time.Millisecond && rtt > (minRTT*13)/10 {
							rttInflated = true
						}
						minRTT = time.Duration(float64(minRTT)*0.995 + float64(rtt)*0.005)
					}
				}
			}
		}

		if fb.CumAck >= oldestRelSeq && fb.CumAck <= nextRelSeq {
			for s := oldestRelSeq; s <= fb.CumAck; s++ {
				clearSlot(s)
			}
			oldestRelSeq = fb.CumAck + 1
		}

		for _, ns := range fb.Nacks {
			retransmitRel(ns, now)
		}

		if fb.DeliveredBytes >= 8192 && fb.IntervalUs >= 4000 {
			sample := float64(fb.DeliveredBytes) / (float64(fb.IntervalUs) / 1e6)
			bwWin = append(bwWin, bwSample{at: now, rate: sample})
			cutoff := now.Add(-2500 * time.Millisecond)
			keep := 0
			best := 0.0
			for _, s := range bwWin {
				if s.at.After(cutoff) {
					bwWin[keep] = s
					keep++
					if s.rate > best {
						best = s.rate
					}
				}
			}
			bwWin = bwWin[:keep]
			if best > tyazhMinRate {
				maxBw = best
			}

			switch {
			case fb.LossPermille == 0:
				fec.SetTargetK(18)
			case fb.LossPermille <= 12:
				fec.SetTargetK(10)
			default:
				fec.SetTargetK(6)
			}

			switch {
			case fb.LossPermille >= 25:
				pacingRate = maxBw * 0.82
			case fb.LossPermille >= 10 || rttInflated:
				pacingRate = maxBw * 0.92
			case now.Sub(lastProbeAt) >= 250*time.Millisecond:
				lastProbeAt = now
				target := maxBw * 1.15
				if target < pacingRate*1.08 {
					target = pacingRate * 1.08
				}
				pacingRate = target
			default:
				if maxBw*1.08 > pacingRate {
					pacingRate = maxBw * 1.08
				}
			}
			if pacingRate < tyazhMinRate {
				pacingRate = tyazhMinRate
			}
			if pacingRate > tyazhMaxRate {
				pacingRate = tyazhMaxRate
			}
		}
	}

	drainFeedback := func(now time.Time) {
		for {
			select {
			case fb := <-m.fbCh:
				applyFeedback(fb, now)
			default:
				return
			}
		}
	}

	refillTokens := func(now time.Time) {
		dt := now.Sub(lastTokenAt).Seconds()
		if dt > 0 {
			maxBurst := pacingRate * 0.0025
			if maxBurst < tyazhMinBurst {
				maxBurst = tyazhMinBurst
			}
			if maxBurst > tyazhMaxBurst {
				maxBurst = tyazhMaxBurst
			}
			tokens += dt * pacingRate
			if tokens > maxBurst {
				tokens = maxBurst
			}
			lastTokenAt = now
		}
	}

	calcMaxInflight := func() int64 {
		rate := pacingRate
		if maxBw > rate {
			rate = maxBw
		}
		bdp := int64(rate * minRTT.Seconds() * 1.8)
		if bdp < tyazhMinInfl {
			return tyazhMinInfl
		}
		if bdp > tyazhMaxInfl {
			return tyazhMaxInfl
		}
		return bdp
	}

	sendItem := func(item maccTxItem, now time.Time) {
		if !m.udpActive.Load() {
			m.enqueueFallback(item.sid, 0, item.streamOff, item.data, item.bufPtr)
			return
		}

		need := float64(len(item.data) + maccOuterHdrLen + maccInnerHdrLen + maccShardHdrLen + 16)
		if len(item.data) > 1024 {
			refillTokens(now)
			if tokens < need {
				deficit := need - tokens
				wait := time.Duration((deficit / pacingRate) * float64(time.Second))
				if wait < 250*time.Microsecond {
					wait = 250 * time.Microsecond
				}
				if wait > 4*time.Millisecond {
					wait = 4 * time.Millisecond
				}
				paceTimer.Reset(wait)
				select {
				case <-paceTimer.C:
				case fb := <-m.fbCh:
					if !paceTimer.Stop() {
						select {
						case <-paceTimer.C:
						default:
						}
					}
					applyFeedback(fb, time.Now())
				case <-m.sess.doneCh:
					putMACCBuf(item.bufPtr)
					return
				}
				now = time.Now()
				refillTokens(now)
			}
		}

		nextWireSeq++
		wireSeq := nextWireSeq
		nextRelSeq++
		relSeq := nextRelSeq

		shardLen := maccShardHdrLen + len(item.data)
		inner := innerBuf[:maccInnerHdrLen+shardLen]
		inner[0] = maccPktTCPData
		shard := cmBuildDataShard(inner[7:], relSeq, maccPktTCPData, item.sid, item.streamOff, item.data)

		gid, fIdx, fK, parity := fec.AddShard(shard, now)
		binary.BigEndian.PutUint32(inner[1:5], gid)
		inner[5] = fIdx
		inner[6] = fK

		n, ok := sendRawUDP(wireSeq, inner)
		if !ok {
			m.enqueueFallback(item.sid, relSeq, item.streamOff, item.data, item.bufPtr)
			return
		}
		tokens -= float64(n)

		slot := relSeq & tyazhRingMask
		if old := sentRing[slot]; old != nil {
			inflightBytes -= int64(old.wireBytes)
			if inflightBytes < 0 {
				inflightBytes = 0
			}
			sentRing[slot] = nil
			m.enqueueFallback(old.sid, old.relSeq, old.streamOff, old.data, old.bufPtr)
		}
		sentRing[slot] = &sentUDPEntry{
			relSeq:      relSeq,
			sid:         item.sid,
			streamOff:   item.streamOff,
			data:        item.data,
			bufPtr:      item.bufPtr,
			wireBytes:   n,
			firstSentAt: now,
			sentAt:      now,
		}
		inflightBytes += int64(n)

		if len(parity) > 0 {
			sendParity(gid, fK, parity)
		}
	}

	checkRTOAndHealth := func(now time.Time) {
		rto := minRTT * 2
		if rto < 160*time.Millisecond {
			rto = 160 * time.Millisecond
		}
		if rto > 280*time.Millisecond {
			rto = 280 * time.Millisecond
		}

		lastFb := time.Unix(0, m.lastFbNs.Load())
		if m.udpActive.Load() && inflightBytes > 64*1024 && now.Sub(lastFb) > 1500*time.Millisecond {
			bc := m.blackholeCount.Add(1)
			var cooldown time.Duration
			switch bc {
			case 1:
				cooldown = 15 * time.Second
			case 2:
				cooldown = 60 * time.Second
			default:
				cooldown = 5 * time.Minute
			}
			m.udpDisabledUntil.Store(now.Add(cooldown).UnixNano())
			m.udpActive.Store(false)
			for s := oldestRelSeq; s <= nextRelSeq; s++ {
				takeForFallback(s)
			}
			oldestRelSeq = nextRelSeq + 1
			return
		}

		scanned := 0
		for s := oldestRelSeq; s <= nextRelSeq && scanned < tyazhRingSize; s++ {
			scanned++
			slot := s & tyazhRingMask
			e := sentRing[slot]
			if e == nil || e.relSeq != s {
				if s == oldestRelSeq {
					oldestRelSeq++
				}
				continue
			}
			if now.Sub(e.firstSentAt) >= 450*time.Millisecond {
				takeForFallback(s)
				continue
			}
			if now.Sub(e.sentAt) >= rto {
				retransmitRel(s, now)
			}
		}
	}

	for {
		now := time.Now()
		drainFeedback(now)
		refillTokens(now)

		select {
		case item := <-m.expressCh:
			sendItem(item, now)
			continue
		default:
		}

		maxInfl := calcMaxInflight()
		if inflightBytes < maxInfl {
			select {
			case item := <-m.bulkCh:
				sendItem(item, now)
				continue
			default:
			}
		}

		var bulkActiveCh <-chan maccTxItem
		if inflightBytes < maxInfl {
			bulkActiveCh = m.bulkCh
		}
		select {
		case <-m.sess.doneCh:
			return
		case fb := <-m.fbCh:
			applyFeedback(fb, time.Now())
		case item := <-m.expressCh:
			sendItem(item, time.Now())
		case item := <-bulkActiveCh:
			sendItem(item, time.Now())
		case t := <-fecTick.C:
			if m.udpActive.Load() {
				if gid, actualK, parity := fec.FlushStale(t); len(parity) > 0 {
					sendParity(gid, actualK, parity)
				} else if tail := fec.FlushTail(t); len(tail) > 0 {
					nextWireSeq++
					inner := innerBuf[:maccInnerHdrLen+len(tail)]
					inner[0] = maccPktTCPData
					binary.BigEndian.PutUint32(inner[1:5], 0)
					inner[5] = 0
					inner[6] = 0
					copy(inner[7:], tail)
					if n, ok := sendRawUDP(nextWireSeq, inner); ok {
						tokens -= float64(n)
					}
				}
			}
		case t := <-rtoTick.C:
			checkRTOAndHealth(t)
		}
	}
}

type maccClientSession struct {
	sess         *SplitSession
	udpConn      net.Conn
	connID       [8]byte
	keys         *vesus.MACCKeys
	tracker      *ckRxTracker
	decoder      *ckFECDecoder
	fbWakeCh     chan struct{}
	udpReady     atomic.Bool
	udpRxBytes   atomic.Uint64
	fecRecovered atomic.Uint64
	nacksSent    atomic.Uint64
	beaconSeq    atomic.Uint32
	closeOnce    sync.Once
	doneCh       chan struct{}
}

func newMACCClientSession(sess *SplitSession, udpConn net.Conn, connID [8]byte, keys *vesus.MACCKeys) *maccClientSession {
	if uc, ok := udpConn.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(8 * 1024 * 1024)
		_ = uc.SetWriteBuffer(2 * 1024 * 1024)
	}
	mc := &maccClientSession{
		sess:     sess,
		udpConn:  udpConn,
		connID:   connID,
		keys:     keys,
		tracker:  newCKRxTracker(),
		decoder:  &ckFECDecoder{},
		fbWakeCh: make(chan struct{}, 1),
		doneCh:   make(chan struct{}),
	}
	go mc.beaconLoop()
	go mc.readLoop()
	go mc.feedbackLoop()
	return mc
}

func (c *maccClientSession) Close() {
	c.closeOnce.Do(func() {
		close(c.doneCh)
		if c.udpConn != nil {
			_ = c.udpConn.Close()
		}
	})
}

func (c *maccClientSession) OnTCPFallbackRelSeq(relSeq uint32) {
	if relSeq == 0 {
		return
	}
	c.tracker.OnRelSeq(relSeq, time.Now())
	select {
	case c.fbWakeCh <- struct{}{}:
	default:
	}
}

func (c *maccClientSession) sendOneBeacon(buf []byte) {
	seq := c.beaconSeq.Add(1)
	pkt := cmSealBeacon(buf[:0], c.keys, c.connID, seq, time.Now().UnixNano())
	_, _ = c.udpConn.Write(pkt)
}

func (c *maccClientSession) beaconLoop() {
	var buf [128]byte
	c.sendOneBeacon(buf[:])
	for _, delay := range []time.Duration{40 * time.Millisecond, 120 * time.Millisecond} {
		select {
		case <-c.doneCh:
			return
		case <-time.After(delay):
			c.sendOneBeacon(buf[:])
		}
	}

	for {
		wait := 1500 * time.Millisecond
		if time.Since(c.sess.LastTraffic()) > 30*time.Second {
			wait = 12 * time.Second
		}
		select {
		case <-c.doneCh:
			return
		case <-time.After(wait):
			c.sendOneBeacon(buf[:])
		}
	}
}

func (c *maccClientSession) readLoop() {
	raw := make([]byte, 2048)
	plainBuf := make([]byte, 2048)
	for {
		n, err := c.udpConn.Read(raw)
		if err != nil {
			return
		}
		cid, wireSeq, plain, ok := cmOpenS2C(plainBuf[:0], c.keys, raw[:n])
		if !ok || cid != c.connID || len(plain) < maccInnerHdrLen {
			continue
		}

		now := time.Now()
		c.udpReady.Store(true)
		c.udpRxBytes.Add(uint64(n))
		c.sess.lastRx.Store(now.Unix())
		c.sess.lastTraffic.Store(now.Unix())

		if c.tracker.OnWireSeq(wireSeq, n, now) {
			select {
			case c.fbWakeCh <- struct{}{}:
			default:
			}
		}

		pType := plain[0]
		gid := binary.BigEndian.Uint32(plain[1:5])
		fIdx := plain[5]
		fK := plain[6]
		body := plain[7:]

		switch pType {
		case maccPktTCPData:
			if len(body) >= 4 {
				relSeq := binary.BigEndian.Uint32(body[0:4])
				c.tracker.OnRelSeq(relSeq, now)
			}
			c.sess.dispatchMACCShard(body)
			if fK >= 2 {
				if rec, rok := c.decoder.OnData(gid, fIdx, fK, body); rok {
					c.onFECRecovered(rec, now)
				}
			}
		case maccPktFEC:
			if rec, rok := c.decoder.OnParity(gid, fK, body); rok {
				c.onFECRecovered(rec, now)
			}
		}
	}
}

func (c *maccClientSession) onFECRecovered(recShard []byte, now time.Time) {
	relSeq, _, _, _, _, ok := cmParseDataShard(recShard)
	if !ok {
		return
	}
	c.fecRecovered.Add(1)
	c.tracker.OnRelSeq(relSeq, now)
	c.sess.dispatchMACCShard(recShard)
}

func (c *maccClientSession) feedbackLoop() {
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-c.doneCh:
			return
		case <-c.fbWakeCh:
		case <-tick.C:
		}
		fb, ok := c.tracker.BuildFeedback(time.Now())
		if !ok {
			continue
		}
		if len(fb.Nacks) > 0 {
			c.nacksSent.Add(uint64(len(fb.Nacks)))
		}
		payload := encodeFeedback(fb)
		if err := c.sess.writeFrame(cmdAckFeedback, 0, payload); err != nil {
			return
		}
	}
}
