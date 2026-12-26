package massproto

import (
	"encoding/binary"
	"sort"
	"sync"
	"time"
)

const (
	ckMaxFECK      = 20
	ckFECSlots     = 64
	ckMaxNacksPerF = 48
)

type ckFECEncoder struct {
	groupID uint32
	targetK uint8
	count   uint8
	maxLen  int
	firstAt time.Time
	parity  [maccMaxShardLen]byte
}

func newCKFECEncoder(initialK uint8) *ckFECEncoder {
	return &ckFECEncoder{targetK: initialK}
}

func (e *ckFECEncoder) SetTargetK(k uint8) {
	if k > ckMaxFECK {
		k = ckMaxFECK
	}
	e.targetK = k
}

func xorInto(dst, src []byte) {
	n := len(src)
	i := 0
	for ; i+8 <= n; i += 8 {
		a := binary.LittleEndian.Uint64(dst[i : i+8])
		b := binary.LittleEndian.Uint64(src[i : i+8])
		binary.LittleEndian.PutUint64(dst[i:i+8], a^b)
	}
	for ; i < n; i++ {
		dst[i] ^= src[i]
	}
}

func (e *ckFECEncoder) AddShard(shard []byte, now time.Time) (gid uint32, idx uint8, k uint8, parityOut []byte) {
	if e.targetK < 2 || len(shard) > maccMaxShardLen {
		return 0, 0, 0, nil
	}
	if e.count == 0 {
		e.groupID++
		if e.groupID == 0 {
			e.groupID = 1
		}
		e.maxLen = 0
		e.firstAt = now
	}
	if len(shard) > e.maxLen {
		clear(e.parity[e.maxLen:len(shard)])
		e.maxLen = len(shard)
	}
	xorInto(e.parity[:len(shard)], shard)
	gid = e.groupID
	idx = e.count
	e.count++
	k = e.targetK

	if e.count >= e.targetK {
		parityOut = e.parity[:e.maxLen]
		k = e.count
		e.count = 0
		e.maxLen = 0
	}
	return gid, idx, k, parityOut
}

func (e *ckFECEncoder) FlushStale(now time.Time) (gid uint32, actualK uint8, parityOut []byte) {
	if e.count < 2 || now.Sub(e.firstAt) < 4*time.Millisecond {
		return 0, 0, nil
	}
	gid = e.groupID
	actualK = e.count
	parityOut = e.parity[:e.maxLen]
	e.count = 0
	e.maxLen = 0
	return gid, actualK, parityOut
}

func (e *ckFECEncoder) FlushTail(now time.Time) []byte {
	if e.count != 1 || now.Sub(e.firstAt) < 8*time.Millisecond {
		return nil
	}
	shard := e.parity[:e.maxLen]
	e.count = 0
	e.maxLen = 0
	if len(shard) < maccShardHdrLen || shard[4] != maccPktTCPData {
		return nil
	}
	return shard
}

type ckFECGroup struct {
	groupID   uint32
	k         int
	hasParity bool
	recovered bool
	present   uint32
	parity    []byte
	shards    [ckMaxFECK][]byte
}

func (g *ckFECGroup) reset(gid uint32, k int) {
	g.groupID = gid
	g.k = k
	g.hasParity = false
	g.recovered = false
	g.present = 0
	g.parity = g.parity[:0]
}

type ckFECDecoder struct {
	groups [ckFECSlots]ckFECGroup
}

func (d *ckFECDecoder) OnData(gid uint32, idx, k uint8, shard []byte) ([]byte, bool) {
	if gid == 0 || k < 2 || int(idx) >= ckMaxFECK || len(shard) < maccShardHdrLen {
		return nil, false
	}
	g := &d.groups[gid&(ckFECSlots-1)]
	if g.groupID != gid {
		g.reset(gid, int(k))
	}
	bit := uint32(1) << idx
	if (g.present & bit) == 0 {
		if cap(g.shards[idx]) < len(shard) {
			g.shards[idx] = make([]byte, len(shard))
		} else {
			g.shards[idx] = g.shards[idx][:len(shard)]
		}
		copy(g.shards[idx], shard)
		g.present |= bit
	}
	return d.tryRecover(g)
}

func (d *ckFECDecoder) OnParity(gid uint32, actualK uint8, parity []byte) ([]byte, bool) {
	if gid == 0 || actualK < 2 || int(actualK) > ckMaxFECK || len(parity) < maccShardHdrLen {
		return nil, false
	}
	g := &d.groups[gid&(ckFECSlots-1)]
	if g.groupID != gid {
		g.reset(gid, int(actualK))
	}
	g.k = int(actualK)
	g.hasParity = true
	if cap(g.parity) < len(parity) {
		g.parity = make([]byte, len(parity))
	} else {
		g.parity = g.parity[:len(parity)]
	}
	copy(g.parity, parity)
	return d.tryRecover(g)
}

func (d *ckFECDecoder) tryRecover(g *ckFECGroup) ([]byte, bool) {
	if g.recovered || !g.hasParity || g.k < 2 || g.k > ckMaxFECK {
		return nil, false
	}
	missingIdx := -1
	missingCnt := 0
	for i := 0; i < g.k; i++ {
		if (g.present & (1 << uint(i))) == 0 {
			missingIdx = i
			missingCnt++
			if missingCnt > 1 {
				return nil, false
			}
		}
	}
	if missingCnt != 1 {
		return nil, false
	}
	out := make([]byte, len(g.parity))
	copy(out, g.parity)
	for i := 0; i < g.k; i++ {
		if i == missingIdx {
			continue
		}
		s := g.shards[i]
		if len(s) > len(out) {
			return nil, false
		}
		xorInto(out[:len(s)], s)
	}
	g.recovered = true
	if len(out) < maccShardHdrLen {
		return nil, false
	}
	dataLen := int(binary.BigEndian.Uint16(out[17:19]))
	if maccShardHdrLen+dataLen > len(out) {
		return nil, false
	}
	return out[:maccShardHdrLen+dataLen], true
}

type maccFeedback struct {
	CumAck         uint32
	HighestSeq     uint32
	DeliveredBytes uint32
	IntervalUs     uint32
	LossPermille   uint16
	Nacks          []uint32
}

func encodeFeedback(fb maccFeedback) []byte {
	n := len(fb.Nacks)
	if n > ckMaxNacksPerF {
		n = ckMaxNacksPerF
	}
	buf := make([]byte, 20+4*n)
	binary.BigEndian.PutUint32(buf[0:4], fb.CumAck)
	binary.BigEndian.PutUint32(buf[4:8], fb.HighestSeq)
	binary.BigEndian.PutUint32(buf[8:12], fb.DeliveredBytes)
	binary.BigEndian.PutUint32(buf[12:16], fb.IntervalUs)
	binary.BigEndian.PutUint16(buf[16:18], fb.LossPermille)
	binary.BigEndian.PutUint16(buf[18:20], uint16(n))
	for i := 0; i < n; i++ {
		binary.BigEndian.PutUint32(buf[20+4*i:24+4*i], fb.Nacks[i])
	}
	return buf
}

func decodeFeedback(b []byte) (maccFeedback, bool) {
	if len(b) < 20 {
		return maccFeedback{}, false
	}
	n := int(binary.BigEndian.Uint16(b[18:20]))
	if n > ckMaxNacksPerF || len(b) < 20+4*n {
		return maccFeedback{}, false
	}
	fb := maccFeedback{
		CumAck:         binary.BigEndian.Uint32(b[0:4]),
		HighestSeq:     binary.BigEndian.Uint32(b[4:8]),
		DeliveredBytes: binary.BigEndian.Uint32(b[8:12]),
		IntervalUs:     binary.BigEndian.Uint32(b[12:16]),
		LossPermille:   binary.BigEndian.Uint16(b[16:18]),
	}
	if n > 0 {
		fb.Nacks = make([]uint32, n)
		for i := 0; i < n; i++ {
			fb.Nacks[i] = binary.BigEndian.Uint32(b[20+4*i : 24+4*i])
		}
	}
	return fb, true
}

type ckReplayWindow struct {
	inited  bool
	highest uint32
	bits    [4]uint64
}

func (w *ckReplayWindow) CheckAndMark(seq uint32) bool {
	if seq == 0 {
		return false
	}
	if !w.inited {
		w.inited = true
		w.highest = seq
		w.bits = [4]uint64{1, 0, 0, 0}
		return true
	}
	if seq > w.highest {
		shift := seq - w.highest
		if shift >= 256 {
			w.bits = [4]uint64{1, 0, 0, 0}
		} else {
			wordShift := shift / 64
			bitShift := shift % 64
			var next [4]uint64
			for i := int(wordShift); i < 4; i++ {
				src := i - int(wordShift)
				next[i] |= w.bits[src] << bitShift
				if bitShift != 0 && src > 0 {
					next[i] |= w.bits[src-1] >> (64 - bitShift)
				}
			}
			next[0] |= 1
			w.bits = next
		}
		w.highest = seq
		return true
	}
	age := w.highest - seq
	if age >= 256 {
		return false
	}
	word := age / 64
	mask := uint64(1) << (age % 64)
	if (w.bits[word] & mask) != 0 {
		return false
	}
	w.bits[word] |= mask
	return true
}

type missingSeqInfo struct {
	firstSeen  time.Time
	lastNacked time.Time
	nackCount  int
}

type ckRxTracker struct {
	mu             sync.Mutex
	wireInited     bool
	highestWire    uint32
	relInited      bool
	highestRel     uint32
	lastSentCumAck uint32
	missing        map[uint32]*missingSeqInfo
	deliveredBytes uint32
	lastFbAt       time.Time
	lastPktAt      time.Time
	winStart       time.Time
	winRx          uint32
	winGaps        uint32
	lastLossPerm   uint16
	pktsSinceFb    int
}

func newCKRxTracker() *ckRxTracker {
	now := time.Now()
	return &ckRxTracker{
		missing:  make(map[uint32]*missingSeqInfo),
		lastFbAt: now,
		winStart: now,
	}
}

func (t *ckRxTracker) OnWireSeq(wireSeq uint32, wireBytes int, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.wireInited {
		t.wireInited = true
		t.highestWire = wireSeq
		t.lastFbAt = now
		t.lastPktAt = now
		t.winStart = now
	} else {
		if t.deliveredBytes == 0 && !t.lastPktAt.IsZero() && now.Sub(t.lastPktAt) > 60*time.Millisecond {
			t.lastFbAt = now
		}
		t.lastPktAt = now
	}
	if wireSeq > t.highestWire {
		gap := wireSeq - t.highestWire - 1
		if gap > 0 && gap <= 4096 {
			t.winGaps += gap
		}
		t.highestWire = wireSeq
	} else if wireSeq < t.highestWire {
		if t.winGaps > 0 {
			t.winGaps--
		}
	}

	t.winRx++
	t.deliveredBytes += uint32(wireBytes)
	t.pktsSinceFb++

	if now.Sub(t.winStart) >= 350*time.Millisecond && t.winRx >= 20 {
		tot := t.winRx + t.winGaps
		if tot > 0 {
			t.lastLossPerm = uint16((uint64(t.winGaps) * 1000) / uint64(tot))
		}
		t.winRx = 0
		t.winGaps = 0
		t.winStart = now
	}
	return t.pktsSinceFb >= 28
}

func (t *ckRxTracker) OnRelSeq(relSeq uint32, now time.Time) {
	if relSeq == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.relInited {
		t.relInited = true
		if relSeq > 1 && relSeq <= 2048 {
			for s := uint32(1); s < relSeq; s++ {
				t.missing[s] = &missingSeqInfo{firstSeen: now}
			}
		}
		t.highestRel = relSeq
		return
	}
	if relSeq > t.highestRel {
		gap := relSeq - t.highestRel - 1
		if gap > 0 && gap <= 8192 {
			for s := t.highestRel + 1; s < relSeq; s++ {
				t.missing[s] = &missingSeqInfo{firstSeen: now}
			}
		}
		t.highestRel = relSeq
	} else if relSeq < t.highestRel {
		delete(t.missing, relSeq)
	}
}

func (t *ckRxTracker) BuildFeedback(now time.Time) (maccFeedback, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.wireInited && !t.relInited {
		return maccFeedback{}, false
	}

	var nacks []uint32
	var minMiss uint32
	hasMiss := false

	for s, info := range t.missing {
		if now.Sub(info.firstSeen) > 5*time.Second {
			delete(t.missing, s)
			continue
		}
		if !hasMiss || s < minMiss {
			minMiss = s
			hasMiss = true
		}
		if now.Sub(info.firstSeen) >= 6*time.Millisecond {
			if info.nackCount == 0 || (info.nackCount < 4 && now.Sub(info.lastNacked) >= 95*time.Millisecond) {
				nacks = append(nacks, s)
			}
		}
	}

	cumAck := t.highestRel
	if hasMiss && minMiss > 0 {
		cumAck = minMiss - 1
	}

	if t.deliveredBytes == 0 && len(nacks) == 0 && cumAck == t.lastSentCumAck {
		return maccFeedback{}, false
	}

	sort.Slice(nacks, func(i, j int) bool { return nacks[i] < nacks[j] })
	if len(nacks) > ckMaxNacksPerF {
		nacks = nacks[:ckMaxNacksPerF]
	}
	for _, s := range nacks {
		if info, ok := t.missing[s]; ok {
			info.lastNacked = now
			info.nackCount++
		}
	}

	dtUs := uint32(now.Sub(t.lastFbAt).Microseconds())
	if dtUs < 1000 {
		dtUs = 1000
	}

	lossPerm := t.lastLossPerm
	if t.winRx >= 20 {
		tot := t.winRx + t.winGaps
		if tot > 0 {
			cur := uint16((uint64(t.winGaps) * 1000) / uint64(tot))
			if cur > lossPerm {
				lossPerm = cur
			}
		}
	}

	fb := maccFeedback{
		CumAck:         cumAck,
		HighestSeq:     t.highestRel,
		DeliveredBytes: t.deliveredBytes,
		IntervalUs:     dtUs,
		LossPermille:   lossPerm,
		Nacks:          nacks,
	}
	t.lastSentCumAck = cumAck
	t.deliveredBytes = 0
	t.pktsSinceFb = 0
	t.lastFbAt = now
	return fb, true
}
