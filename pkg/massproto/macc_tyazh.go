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
	tyazhRingSize       = 16384
	tyazhRingMask       = tyazhRingSize - 1
	tyazhInitRate       = 32.0 * 1024 * 1024
	tyazhMinRate        = 1.0 * 1024 * 1024
	tyazhMaxRate        = 100.0 * 1024 * 1024
	tyazhMinBurst       = 64.0 * 1024
	tyazhMaxBurst       = 256.0 * 1024
	tyazhMinInfl        = 1024 * 1024
	tyazhMaxInfl        = 8 * 1024 * 1024
	maxFallbackQueueMem = 12 * 1024 * 1024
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

func (h *MACCHub) registerToken(tok [8]byte, s *maccServerSession) {
	h.mu.Lock()
	h.sessions[tok] = s
	h.mu.Unlock()
}

func (h *MACCHub) unregisterToken(tok [8]byte, s *maccServerSession) {
	h.mu.Lock()
	if cur, ok := h.sessions[tok]; ok && cur == s {
		delete(h.sessions, tok)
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
		if n < maccC2SOuterHdrLen+3+16 {
			continue
		}
		var tok [8]byte
		copy(tok[:], buf[0:8])
		h.mu.RLock()
		sess := h.sessions[tok]
		h.mu.RUnlock()
		if sess != nil {
			sess.onClientPacket(conn, remoteAddr, buf[:n])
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
	lastPeerSeq      uint32
	c2sReplay        ckReplayWindow
	tokMu            sync.Mutex
	regTokens        map[uint32][8]byte
	highestTokEpoch  uint32
	udpActive        atomic.Bool
	readySent        atomic.Bool
	lastBeatNs       atomic.Int64
	lastFbNs         atomic.Int64
	udpDisabledUntil atomic.Int64
	blackholeCount   atomic.Int32
	udpFbRx          atomic.Uint64

	expressCh    chan maccTxItem
	bulkCh       chan maccTxItem
	fbCh         chan maccFeedback
	fbQueueMu    sync.Mutex
	fbQueue      []maccFallbackItem
	fbQueueBytes int64
	fbWakeCh     chan struct{}
	closeOnce    sync.Once
}

func newMACCServerSession(sess *SplitSession, hub *MACCHub, connID [8]byte, keys *vesus.MACCKeys) *maccServerSession {
	ms := &maccServerSession{
		sess:      sess,
		hub:       hub,
		connID:    connID,
		keys:      keys,
		regTokens: make(map[uint32][8]byte, 8),
		expressCh: make(chan maccTxItem, 512),
		bulkCh:    make(chan maccTxItem, 1024),
		fbCh:      make(chan maccFeedback, 64),
		fbWakeCh:  make(chan struct{}, 1),
	}
	now := time.Now().UnixNano()
	ms.lastBeatNs.Store(now)
	ms.lastFbNs.Store(now)
	if hub != nil && keys != nil {
		ms.advanceTokens(0)
	}
	go ms.tcpFallbackLoop()
	go ms.sendLoop()
	return ms
}

func (m *maccServerSession) advanceTokens(epoch uint32) {
	if m.hub == nil || m.keys == nil {
		return
	}
	m.tokMu.Lock()
	defer m.tokMu.Unlock()
	if epoch > m.highestTokEpoch {
		m.highestTokEpoch = epoch
	}
	for e := m.highestTokEpoch; e <= m.highestTokEpoch+3; e++ {
		if _, exists := m.regTokens[e]; !exists {
			tok := vesus.DeriveMACCToken(m.keys.TokenKey, e)
			m.regTokens[e] = tok
			m.hub.registerToken(tok, m)
		}
	}
	for e, tok := range m.regTokens {
		if m.highestTokEpoch >= 2 && e < m.highestTokEpoch-1 {
			m.hub.unregisterToken(tok, m)
			delete(m.regTokens, e)
		}
	}
}

func (m *maccServerSession) IsUDPActive() bool {
	return m.udpActive.Load()
}

func (m *maccServerSession) Close() {
	m.closeOnce.Do(func() {
		m.udpActive.Store(false)
		if m.hub != nil {
			m.tokMu.Lock()
			for e, tok := range m.regTokens {
				m.hub.unregisterToken(tok, m)
				delete(m.regTokens, e)
			}
			m.tokMu.Unlock()
		}
	})
}

func (m *maccServerSession) drainFallbackBuffers() {
	m.fbQueueMu.Lock()
	rem := m.fbQueue
	m.fbQueue = nil
	m.fbQueueBytes = 0
	m.fbQueueMu.Unlock()
	for _, it := range rem {
		putMACCBuf(it.bufPtr)
	}
}

func (m *maccServerSession) tcpFallbackLoop() {
	defer m.drainFallbackBuffers()
	for {
		for {
			m.fbQueueMu.Lock()
			if len(m.fbQueue) == 0 {
				m.fbQueueMu.Unlock()
				break
			}
			item := m.fbQueue[0]
			m.fbQueue[0] = maccFallbackItem{}
			m.fbQueue = m.fbQueue[1:]
			if len(m.fbQueue) == 0 {
				m.fbQueue = m.fbQueue[:0]
			}
			m.fbQueueBytes -= int64(len(item.data))
			if m.fbQueueBytes < 0 {
				m.fbQueueBytes = 0
			}
			m.fbQueueMu.Unlock()

			if m.sess.IsClosed() {
				putMACCBuf(item.bufPtr)
				return
			}
			_ = m.sess.writeDataOff(item.sid, item.relSeq, item.streamOff, item.data)
			putMACCBuf(item.bufPtr)
		}
		select {
		case <-m.sess.doneCh:
			return
		case <-m.fbWakeCh:
		}
	}
}

func (m *maccServerSession) enqueueFallback(sid, relSeq uint32, off uint64, data []byte, bp *[]byte) {
	if len(data) == 0 || m.sess.IsClosed() {
		putMACCBuf(bp)
		return
	}
	m.fbQueueMu.Lock()
	if m.fbQueueBytes+int64(len(data)) > maxFallbackQueueMem {
		m.fbQueueMu.Unlock()
		putMACCBuf(bp)
		go m.sess.Close()
		return
	}
	m.fbQueue = append(m.fbQueue, maccFallbackItem{
		sid:       sid,
		relSeq:    relSeq,
		streamOff: off,
		data:      data,
		bufPtr:    bp,
	})
	m.fbQueueBytes += int64(len(data))
	m.fbQueueMu.Unlock()

	select {
	case m.fbWakeCh <- struct{}{}:
	default:
	}
}

func (m *maccServerSession) onClientPacket(conn *net.UDPConn, addr *net.UDPAddr, pkt []byte) {
	var scratch [512]byte
	seq, c2sType, payload, ok := cmOpenC2S(scratch[:0], m.keys, pkt)
	if !ok || seq == 0 {
		return
	}
	m.peerMu.Lock()
	if !m.c2sReplay.CheckAndMark(seq) {
		m.peerMu.Unlock()
		return
	}
	if seq > m.lastPeerSeq {
		m.lastPeerSeq = seq
		m.udpConn = conn
		m.peerAddr = addr
	}
	m.peerMu.Unlock()

	epoch := seq / maccTokenStep
	if epoch > 0 {
		m.advanceTokens(epoch)
	}

	now := time.Now().UnixNano()
	m.lastBeatNs.Store(now)

	if c2sType == maccC2SFeedback {
		m.udpFbRx.Add(1)
		if fb, fok := decodeFeedback(payload); fok {
			m.OnFeedback(fb)
		}
	}

	if m.blackholeCount.Load() >= 3 || now < m.udpDisabledUntil.Load() {
		return
	}
	if c2sType == maccC2SBeacon || !m.udpActive.Load() {
		m.lastFbNs.Store(now)
		m.udpActive.Store(true)
	}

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
		minRTT      = 60 * time.Millisecond
		rttInited   = false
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
		fbAge := minRTT * 4
		if fbAge < 450*time.Millisecond {
			fbAge = 450 * time.Millisecond
		}
		if fbAge > 900*time.Millisecond {
			fbAge = 900 * time.Millisecond
		}
		if e.retries >= 2 || now.Sub(e.firstSentAt) >= fbAge || !m.udpActive.Load() {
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
		preAckInflight := inflightBytes
		appLimited := preAckInflight < 192*1024 && len(m.bulkCh) == 0 && len(m.expressCh) == 0

		rttInflated := false
		if fb.HighestSeq > 0 {
			if e := sentRing[fb.HighestSeq&tyazhRingMask]; e != nil && e.relSeq == fb.HighestSeq && e.retries == 0 {
				rtt := now.Sub(e.firstSentAt)
				if rtt >= 4*time.Millisecond && rtt <= 800*time.Millisecond {
					if !rttInited {
						minRTT = rtt
						rttInited = true
					} else if rtt < minRTT {
						minRTT = rtt
					} else {
						if rtt > minRTT+60*time.Millisecond && rtt > (minRTT*15)/10 {
							rttInflated = true
						}
						minRTT = time.Duration(float64(minRTT)*0.99 + float64(rtt)*0.01)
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

			if !appLimited || sample > maxBw {
				bwWin = append(bwWin, bwSample{at: now, rate: sample})
			}
			cutoff := now.Add(-4000 * time.Millisecond)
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
			if !appLimited && best > tyazhMinRate {
				maxBw = best
			} else if best > maxBw {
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
				pacingRate = maxBw * 0.85
			case !appLimited && (fb.LossPermille >= 10 || rttInflated):
				pacingRate = maxBw * 0.94
			case !appLimited && now.Sub(lastProbeAt) >= 180*time.Millisecond:
				lastProbeAt = now
				target := maxBw * 1.25
				if target < pacingRate*1.15 {
					target = pacingRate * 1.15
				}
				pacingRate = target
			default:
				if maxBw*1.12 > pacingRate {
					pacingRate = maxBw * 1.12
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
		bdp := int64(rate * minRTT.Seconds() * 2.2)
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

		need := float64(len(item.data) + maccS2COuterHdrLen + 2 + maccInnerHdrLen + maccShardHdrLen + maccMaxS2CBulkPad + 16)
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
		rto := minRTT*2 + 30*time.Millisecond
		if rto < 160*time.Millisecond {
			rto = 160 * time.Millisecond
		}
		if rto > 400*time.Millisecond {
			rto = 400 * time.Millisecond
		}
		fbAge := minRTT * 4
		if fbAge < 450*time.Millisecond {
			fbAge = 450 * time.Millisecond
		}
		if fbAge > 900*time.Millisecond {
			fbAge = 900 * time.Millisecond
		}

		lastFb := time.Unix(0, m.lastFbNs.Load())
		if m.udpActive.Load() && inflightBytes > 64*1024 && now.Sub(lastFb) > 1500*time.Millisecond {
			bc := m.blackholeCount.Add(1)
			var cooldown time.Duration
			switch bc {
			case 1:
				cooldown = 20 * time.Second
			case 2:
				cooldown = 90 * time.Second
			default:
				cooldown = 24 * time.Hour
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
			if now.Sub(e.firstSentAt) >= fbAge {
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
	replay       ckReplayWindow
	fbWakeCh     chan struct{}
	udpReady     atomic.Bool
	udpRxBytes   atomic.Uint64
	fecRecovered atomic.Uint64
	nacksSent    atomic.Uint64
	c2sSeq       atomic.Uint32
	lastUDPC2SNs atomic.Int64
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

func (c *maccClientSession) sendOneBeacon(buf []byte, isPrologue bool) {
	seq := c.c2sSeq.Add(1)
	minPad, maxPad := 24, 112
	if isPrologue {
		minPad, maxPad = 48, 220
	}
	pkt := cmSealBeaconRange(buf[:0], c.keys, seq, time.Now().UnixNano(), minPad, maxPad)
	_, _ = c.udpConn.Write(pkt)
	c.lastUDPC2SNs.Store(time.Now().UnixNano())
}

func (c *maccClientSession) beaconLoop() {
	var buf [600]byte
	c.sendOneBeacon(buf[:], true)

	initDelays := []time.Duration{
		time.Duration(45+vesus.RandInt(95)) * time.Millisecond,
		time.Duration(160+vesus.RandInt(220)) * time.Millisecond,
	}
	for _, delay := range initDelays {
		select {
		case <-c.doneCh:
			return
		case <-time.After(delay):
			c.sendOneBeacon(buf[:], true)
		}
	}

	for {
		idle := time.Since(c.sess.LastTraffic())
		if idle > 120*time.Second {
			select {
			case <-c.doneCh:
				return
			case <-time.After(20 * time.Second):
				continue
			}
		}

		var wait time.Duration
		if idle > 30*time.Second {
			wait = time.Duration(14000+vesus.RandInt(16000)) * time.Millisecond
		} else {
			wait = time.Duration(2600+vesus.RandInt(3400)) * time.Millisecond
		}
		select {
		case <-c.doneCh:
			return
		case <-time.After(wait):
			lastSent := time.Unix(0, c.lastUDPC2SNs.Load())
			if c.udpReady.Load() && time.Since(lastSent) < wait/2 {
				continue
			}
			c.sendOneBeacon(buf[:], false)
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
		wireSeq, plain, ok := cmOpenS2C(plainBuf[:0], c.keys, c.connID, raw[:n])
		if !ok || len(plain) < maccInnerHdrLen {
			continue
		}
		if !c.replay.CheckAndMark(wireSeq) {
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
	var udpBuf [600]byte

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

		if c.udpReady.Load() && c.udpConn != nil {
			seq := c.c2sSeq.Add(1)
			pkt := cmSealFeedback(udpBuf[:0], c.keys, seq, payload)
			if _, err := c.udpConn.Write(pkt); err == nil {
				c.lastUDPC2SNs.Store(time.Now().UnixNano())
				continue
			}
		}
		if err := c.sess.writeFrame(cmdAckFeedback, 0, payload); err != nil {
			return
		}
	}
}
