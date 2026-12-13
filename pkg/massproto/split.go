package massproto

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kexe-client/pkg/vesus"
)

const (
	Version        = "2.5.0-MACC"
	RoleUplink     = byte(0x01)
	RoleDownlink   = byte(0x02)
	RoleDuplex     = byte(0x03)
	RoleAsymmetric = byte(0x04)

	cmdOpen        = byte(0x01)
	cmdData        = byte(0x02)
	cmdClose       = byte(0x03)
	cmdWindow      = byte(0x04)
	cmdPing        = byte(0x05)
	cmdPong        = byte(0x06)
	cmdAckFeedback = byte(0x07)
	cmdMaccReady   = byte(0x08)
	cmdDataOff     = byte(0x09)
	cmdFin         = byte(0x0A)

	initialWindow     = 1536 * 1024
	initialWindowAsym = 3 * 1024 * 1024
	maxStreamReadBuf  = 2 * 1024 * 1024
	maxStreamReadAsym = 3 * 1024 * 1024
	windowAckStep     = 256 * 1024
	maxChunkSize      = 16384
	maxStreamsPerSess = 384
)

var framePool = sync.Pool{
	New: func() any {
		b := make([]byte, 9+maxChunkSize+12)
		return &b
	},
}

func WritePairHeader(w io.Writer, role byte, pairID [16]byte) error {
	var hdr [17]byte
	hdr[0] = role
	copy(hdr[1:], pairID[:])
	_, err := w.Write(hdr[:])
	return err
}

func ReadPairHeader(r io.Reader) (byte, [16]byte, error) {
	var hdr [17]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, [16]byte{}, err
	}
	var id [16]byte
	copy(id[:], hdr[1:])
	if hdr[0] != RoleUplink && hdr[0] != RoleDownlink && hdr[0] != RoleDuplex && hdr[0] != RoleAsymmetric {
		return 0, id, errors.New("massproto: invalid pair role")
	}
	return hdr[0], id, nil
}

type pendingHalf struct {
	role      byte
	conn      io.ReadWriteCloser
	createdAt time.Time
}

type PairMatcher struct {
	mu      sync.Mutex
	pending map[[16]byte]*pendingHalf
}

func NewPairMatcher() *PairMatcher {
	pm := &PairMatcher{pending: make(map[[16]byte]*pendingHalf)}
	go pm.gcLoop()
	return pm
}

func (pm *PairMatcher) gcLoop() {
	t := time.NewTicker(5 * time.Second)
	for range t.C {
		now := time.Now()
		pm.mu.Lock()
		for k, v := range pm.pending {
			if now.Sub(v.createdAt) > 12*time.Second {
				_ = v.conn.Close()
				delete(pm.pending, k)
			}
		}
		pm.mu.Unlock()
	}
}

func (pm *PairMatcher) Submit(role byte, pairID [16]byte, conn io.ReadWriteCloser) (io.ReadWriteCloser, io.ReadWriteCloser, bool) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	other, exists := pm.pending[pairID]
	if !exists {
		if len(pm.pending) >= 2048 {
			_ = conn.Close()
			return nil, nil, false
		}
		pm.pending[pairID] = &pendingHalf{
			role:      role,
			conn:      conn,
			createdAt: time.Now(),
		}
		return nil, nil, false
	}

	delete(pm.pending, pairID)
	if other.role == role {
		_ = other.conn.Close()
		_ = conn.Close()
		return nil, nil, false
	}
	if role == RoleUplink {
		return conn, other.conn, true
	}
	return other.conn, conn, true
}

type SplitSession struct {
	tx          io.ReadWriteCloser
	rx          io.ReadWriteCloser
	duplex      bool
	asymmetric  bool
	isServer    bool
	maccSrv     *maccServerSession
	maccCli     *maccClientSession
	txMu        sync.Mutex
	mu          sync.Mutex
	streams     map[uint32]*massStream
	nextID      atomic.Uint32
	lastTraffic atomic.Int64
	lastRx      atomic.Int64
	pingMu      sync.Mutex
	pingSeq     atomic.Uint32
	pingWaiters map[uint32]chan struct{}
	closed      atomic.Bool
	closeOnce   sync.Once
	doneCh      chan struct{}
	onOpen      func(target string, stream net.Conn)
}

func NewAsymmetricServerSession(
	rw io.ReadWriteCloser,
	hub *MACCHub,
	connID [8]byte,
	keys *vesus.MACCKeys,
	onOpen func(target string, stream net.Conn),
) *SplitSession {
	s := &SplitSession{
		tx:          rw,
		rx:          rw,
		duplex:      true,
		asymmetric:  true,
		isServer:    true,
		streams:     make(map[uint32]*massStream),
		pingWaiters: make(map[uint32]chan struct{}),
		doneCh:      make(chan struct{}),
		onOpen:      onOpen,
	}
	nowUnix := time.Now().Unix()
	s.lastTraffic.Store(nowUnix)
	s.lastRx.Store(nowUnix)
	if hub != nil && keys != nil {
		s.maccSrv = newMACCServerSession(s, hub, connID, keys)
	}
	go s.readLoop()
	return s
}

func NewAsymmetricClientSession(
	rw io.ReadWriteCloser,
	udpConn net.Conn,
	connID [8]byte,
	keys *vesus.MACCKeys,
	onOpen func(target string, stream net.Conn),
) *SplitSession {
	s := &SplitSession{
		tx:          rw,
		rx:          rw,
		duplex:      true,
		asymmetric:  true,
		isServer:    false,
		streams:     make(map[uint32]*massStream),
		pingWaiters: make(map[uint32]chan struct{}),
		doneCh:      make(chan struct{}),
		onOpen:      onOpen,
	}
	nowUnix := time.Now().Unix()
	s.lastTraffic.Store(nowUnix)
	s.lastRx.Store(nowUnix)
	if udpConn != nil && keys != nil {
		s.maccCli = newMACCClientSession(s, udpConn, connID, keys)
	}
	go s.readLoop()
	return s
}

func NewDuplexSession(rw io.ReadWriteCloser, onOpen func(target string, stream net.Conn)) *SplitSession {
	s := &SplitSession{
		tx:          rw,
		rx:          rw,
		duplex:      true,
		streams:     make(map[uint32]*massStream),
		pingWaiters: make(map[uint32]chan struct{}),
		doneCh:      make(chan struct{}),
		onOpen:      onOpen,
	}
	nowUnix := time.Now().Unix()
	s.lastTraffic.Store(nowUnix)
	s.lastRx.Store(nowUnix)
	go s.readLoop()
	return s
}

func NewSplitSession(tx, rx io.ReadWriteCloser, onOpen func(target string, stream net.Conn)) *SplitSession {
	s := &SplitSession{
		tx:          tx,
		rx:          rx,
		duplex:      false,
		streams:     make(map[uint32]*massStream),
		pingWaiters: make(map[uint32]chan struct{}),
		doneCh:      make(chan struct{}),
		onOpen:      onOpen,
	}
	nowUnix := time.Now().Unix()
	s.lastTraffic.Store(nowUnix)
	s.lastRx.Store(nowUnix)
	go func() {
		_, _ = io.Copy(io.Discard, tx)
		_ = s.Close()
	}()
	go s.readLoop()
	return s
}

func (s *SplitSession) Wait() {
	<-s.doneCh
}

func (s *SplitSession) IsClosed() bool {
	return s.closed.Load()
}

func (s *SplitSession) IsDuplex() bool {
	return s.duplex
}

func (s *SplitSession) IsMACCActive() bool {
	if s.maccCli != nil {
		return s.maccCli.udpReady.Load()
	}
	if s.maccSrv != nil {
		return s.maccSrv.IsUDPActive()
	}
	return false
}

func (s *SplitSession) MACCStats() (udpRxBytes, fecRecovered, nacksSent uint64) {
	if s.maccCli != nil {
		return s.maccCli.udpRxBytes.Load(), s.maccCli.fecRecovered.Load(), cLoadOrZero(&s.maccCli.nacksSent)
	}
	return 0, 0, 0
}

func cLoadOrZero(v *atomic.Uint64) uint64 {
	if v == nil {
		return 0
	}
	return v.Load()
}

func (s *SplitSession) ActiveStreams() int {
	s.mu.Lock()
	n := len(s.streams)
	s.mu.Unlock()
	return n
}

func (s *SplitSession) LastTraffic() time.Time {
	return time.Unix(s.lastTraffic.Load(), 0)
}

func (s *SplitSession) LastRx() time.Time {
	return time.Unix(s.lastRx.Load(), 0)
}

func (s *SplitSession) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if s.maccSrv != nil {
			s.maccSrv.Close()
		}
		if s.maccCli != nil {
			s.maccCli.Close()
		}
		_ = s.tx.Close()
		if !s.duplex && s.rx != nil {
			_ = s.rx.Close()
		}
		s.mu.Lock()
		for id, st := range s.streams {
			st.forceClose()
			delete(s.streams, id)
		}
		s.mu.Unlock()
		close(s.doneCh)
	})
	return nil
}

func (s *SplitSession) Ping(timeout time.Duration) (time.Duration, error) {
	if s.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	id := s.pingSeq.Add(1)
	ch := make(chan struct{})

	s.pingMu.Lock()
	s.pingWaiters[id] = ch
	s.pingMu.Unlock()

	start := time.Now()
	if err := s.writeFrame(cmdPing, id, nil); err != nil {
		s.pingMu.Lock()
		delete(s.pingWaiters, id)
		s.pingMu.Unlock()
		return 0, err
	}

	select {
	case <-ch:
		return time.Since(start), nil
	case <-s.doneCh:
		return 0, io.ErrClosedPipe
	case <-time.After(timeout):
		s.pingMu.Lock()
		delete(s.pingWaiters, id)
		s.pingMu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
}

func (s *SplitSession) writeFrame(cmd byte, sid uint32, payload []byte) error {
	if s.closed.Load() {
		return io.ErrClosedPipe
	}
	var hdr [9]byte
	hdr[0] = cmd
	binary.BigEndian.PutUint32(hdr[1:5], sid)
	binary.BigEndian.PutUint32(hdr[5:9], uint32(len(payload)))

	s.txMu.Lock()
	defer s.txMu.Unlock()

	if len(payload) == 0 {
		_, err := s.tx.Write(hdr[:])
		if err != nil {
			go s.Close()
		}
		return err
	}

	need := 9 + len(payload)
	var pkt []byte
	var pooled *[]byte
	if need <= 9+maxChunkSize+12 {
		pooled = framePool.Get().(*[]byte)
		pkt = (*pooled)[:need]
	} else {
		pkt = make([]byte, need)
	}
	copy(pkt[:9], hdr[:])
	copy(pkt[9:], payload)
	_, err := s.tx.Write(pkt)
	if pooled != nil {
		framePool.Put(pooled)
	}
	if err != nil {
		go s.Close()
	}
	return err
}

func (s *SplitSession) writeDataOff(sid uint32, relSeq uint32, off uint64, data []byte) error {
	if s.closed.Load() {
		return io.ErrClosedPipe
	}
	plen := 12 + len(data)
	need := 9 + plen

	s.txMu.Lock()
	defer s.txMu.Unlock()

	var pkt []byte
	var pooled *[]byte
	if need <= 9+maxChunkSize+12 {
		pooled = framePool.Get().(*[]byte)
		pkt = (*pooled)[:need]
	} else {
		pkt = make([]byte, need)
	}
	pkt[0] = cmdDataOff
	binary.BigEndian.PutUint32(pkt[1:5], sid)
	binary.BigEndian.PutUint32(pkt[5:9], uint32(plen))
	binary.BigEndian.PutUint32(pkt[9:13], relSeq)
	binary.BigEndian.PutUint64(pkt[13:21], off)
	copy(pkt[21:], data)

	_, err := s.tx.Write(pkt)
	if pooled != nil {
		framePool.Put(pooled)
	}
	if err != nil {
		go s.Close()
	}
	return err
}

func (s *SplitSession) Open(target string) (net.Conn, error) {
	if s.closed.Load() {
		return nil, io.ErrClosedPipe
	}
	sid := s.nextID.Add(1)
	st := newMassStream(s, sid, strings.HasPrefix(target, "udp://"))

	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		return nil, io.ErrClosedPipe
	}
	s.streams[sid] = st
	s.mu.Unlock()
	nowUnix := time.Now().Unix()
	s.lastTraffic.Store(nowUnix)
	s.lastRx.Store(nowUnix)

	if err := s.writeFrame(cmdOpen, sid, []byte(target)); err != nil {
		s.removeStream(sid)
		return nil, err
	}
	return st, nil
}

func (s *SplitSession) removeStream(sid uint32) {
	s.mu.Lock()
	delete(s.streams, sid)
	s.mu.Unlock()
}

func (s *SplitSession) dispatchMACCShard(shard []byte) {
	_, shardType, sid, off, data, ok := cmParseDataShard(shard)
	if !ok {
		return
	}
	s.mu.Lock()
	st := s.streams[sid]
	s.mu.Unlock()
	if st == nil {
		return
	}
	if shardType == maccPktDatagram || st.isDatagram {
		st.pushData(data)
		return
	}
	st.pushOrdered(off, data)
}

func (s *SplitSession) readLoop() {
	defer s.Close()
	var hdr [9]byte
	for {
		if _, err := io.ReadFull(s.rx, hdr[:]); err != nil {
			return
		}
		cmd := hdr[0]
		sid := binary.BigEndian.Uint32(hdr[1:5])
		plen := binary.BigEndian.Uint32(hdr[5:9])
		if plen > 65536 {
			return
		}
		var payload []byte
		if plen > 0 {
			payload = make([]byte, plen)
			if _, err := io.ReadFull(s.rx, payload); err != nil {
				return
			}
		}
		s.lastRx.Store(time.Now().Unix())

		switch cmd {
		case cmdOpen:
			nowUnix := time.Now().Unix()
			s.lastTraffic.Store(nowUnix)
			s.lastRx.Store(nowUnix)
			target := string(payload)
			s.mu.Lock()
			if len(s.streams) >= maxStreamsPerSess {
				s.mu.Unlock()
				go s.writeFrame(cmdClose, sid, nil)
				continue
			}
			st := newMassStream(s, sid, strings.HasPrefix(target, "udp://"))
			s.streams[sid] = st
			s.mu.Unlock()
			if s.onOpen != nil {
				go s.onOpen(target, st)
			} else {
				_ = st.Close()
			}
		case cmdData:
			nowUnix := time.Now().Unix()
			s.lastTraffic.Store(nowUnix)
			s.lastRx.Store(nowUnix)
			s.mu.Lock()
			st := s.streams[sid]
			s.mu.Unlock()
			if st != nil {
				st.pushData(payload)
			}
		case cmdDataOff:
			if len(payload) >= 12 {
				nowUnix := time.Now().Unix()
				s.lastTraffic.Store(nowUnix)
				s.lastRx.Store(nowUnix)
				relSeq := binary.BigEndian.Uint32(payload[0:4])
				off := binary.BigEndian.Uint64(payload[4:12])
				data := payload[12:]
				if relSeq > 0 && s.maccCli != nil {
					s.maccCli.OnTCPFallbackRelSeq(relSeq)
				}
				s.mu.Lock()
				st := s.streams[sid]
				s.mu.Unlock()
				if st != nil {
					if st.isDatagram {
						st.pushData(data)
					} else {
						st.pushOrdered(off, data)
					}
				}
			}
		case cmdFin:
			if len(payload) == 8 {
				finOff := binary.BigEndian.Uint64(payload[0:8])
				s.mu.Lock()
				st := s.streams[sid]
				s.mu.Unlock()
				if st != nil {
					st.pushFin(finOff)
				}
			}
		case cmdWindow:
			if len(payload) == 4 {
				add := int64(binary.BigEndian.Uint32(payload))
				s.mu.Lock()
				st := s.streams[sid]
				s.mu.Unlock()
				if st != nil {
					st.addWindow(add)
				}
			}
		case cmdClose:
			s.mu.Lock()
			st := s.streams[sid]
			delete(s.streams, sid)
			s.mu.Unlock()
			if st != nil {
				st.forceClose()
			}
		case cmdPing:
			go s.writeFrame(cmdPong, sid, nil)
		case cmdPong:
			s.pingMu.Lock()
			if ch, ok := s.pingWaiters[sid]; ok {
				delete(s.pingWaiters, sid)
				close(ch)
			}
			s.pingMu.Unlock()
		case cmdAckFeedback:
			if s.maccSrv != nil {
				if fb, ok := decodeFeedback(payload); ok {
					s.maccSrv.OnFeedback(fb)
				}
			}
		case cmdMaccReady:
			if s.maccCli != nil {
				s.maccCli.udpReady.Store(true)
			}
		}
	}
}

type massAddr struct{}

func (massAddr) Network() string { return "mass" }
func (massAddr) String() string  { return "mass" }

type massStream struct {
	sess       *SplitSession
	id         uint32
	isDatagram bool
	maxReadBuf int

	rMu       sync.Mutex
	rCond     *sync.Cond
	rbuf      []byte
	rOff      int
	rEOF      bool
	rDeadline time.Time
	rTimer    *time.Timer
	unacked   int

	nextOff   uint64
	ooo       map[uint64][]byte
	oooBytes  int
	oooMinOff uint64
	hasFin    bool
	finOff    uint64
	finTimer  *time.Timer

	wMu       sync.Mutex
	s2cOffset uint64

	winMu   sync.Mutex
	winCond *sync.Cond
	sendWin int64

	closed    bool
	closeOnce sync.Once
}

func newMassStream(sess *SplitSession, id uint32, isDatagram bool) *massStream {
	initWin := int64(initialWindow)
	maxBuf := maxStreamReadBuf
	if sess.asymmetric {
		initWin = initialWindowAsym
		maxBuf = maxStreamReadAsym
	}
	st := &massStream{
		sess:       sess,
		id:         id,
		isDatagram: isDatagram,
		maxReadBuf: maxBuf,
		oooMinOff:  ^uint64(0),
		sendWin:    initWin,
	}
	st.rCond = sync.NewCond(&st.rMu)
	st.winCond = sync.NewCond(&st.winMu)
	return st
}

func (st *massStream) appendReadBuf(data []byte) {
	if st.rOff > 0 && len(st.rbuf)+len(data) > cap(st.rbuf) {
		rem := copy(st.rbuf, st.rbuf[st.rOff:])
		st.rbuf = st.rbuf[:rem]
		st.rOff = 0
	}
	st.rbuf = append(st.rbuf, data...)
}

func (st *massStream) pushData(data []byte) {
	overflow := false
	st.rMu.Lock()
	if !st.closed && !st.rEOF {
		if (len(st.rbuf)-st.rOff)+len(data) > st.maxReadBuf {
			overflow = true
		} else {
			st.appendReadBuf(data)
			st.rCond.Signal()
		}
	}
	st.rMu.Unlock()

	if overflow {
		st.forceClose()
		st.sess.removeStream(st.id)
		go st.sess.writeFrame(cmdClose, st.id, nil)
	}
}

func (st *massStream) pushOrdered(off uint64, data []byte) {
	if len(data) == 0 {
		return
	}
	overflow := false
	doneEOF := false

	st.rMu.Lock()
	if !st.closed && !st.rEOF {
		endOff := off + uint64(len(data))
		if endOff <= st.nextOff {
			st.rMu.Unlock()
			return
		}
		if off < st.nextOff {
			data = data[st.nextOff-off:]
			off = st.nextOff
		}

		if off == st.nextOff {
			if (len(st.rbuf)-st.rOff)+len(data) > st.maxReadBuf {
				overflow = true
			} else {
				st.appendReadBuf(data)
				st.nextOff += uint64(len(data))

				for len(st.ooo) > 0 {
					if chunk, exists := st.ooo[st.nextOff]; exists {
						delete(st.ooo, st.nextOff)
						st.oooBytes -= len(chunk)
						if (len(st.rbuf)-st.rOff)+len(chunk) > st.maxReadBuf {
							overflow = true
							break
						}
						st.appendReadBuf(chunk)
						st.nextOff += uint64(len(chunk))
						continue
					}
					if st.oooMinOff > st.nextOff {
						break
					}
					var overlapKey uint64
					var overlapChunk []byte
					minKey := ^uint64(0)
					for k, v := range st.ooo {
						if k <= st.nextOff {
							if k+uint64(len(v)) <= st.nextOff {
								delete(st.ooo, k)
								st.oooBytes -= len(v)
								continue
							}
							if overlapChunk == nil {
								overlapKey = k
								overlapChunk = v
							}
							continue
						}
						if k < minKey {
							minKey = k
						}
					}
					if overlapChunk == nil {
						st.oooMinOff = minKey
						break
					}
					delete(st.ooo, overlapKey)
					st.oooBytes -= len(overlapChunk)
					slice := overlapChunk[st.nextOff-overlapKey:]
					if (len(st.rbuf)-st.rOff)+len(slice) > st.maxReadBuf {
						overflow = true
						break
					}
					st.appendReadBuf(slice)
					st.nextOff += uint64(len(slice))
				}
				if len(st.ooo) == 0 {
					st.oooMinOff = ^uint64(0)
				}

				if !overflow && st.hasFin && st.nextOff >= st.finOff {
					st.rEOF = true
					doneEOF = true
					if st.finTimer != nil {
						st.finTimer.Stop()
						st.finTimer = nil
					}
					st.rCond.Broadcast()
				} else {
					st.rCond.Signal()
				}
			}
		} else {
			if st.ooo == nil {
				st.ooo = make(map[uint64][]byte, 32)
			}
			if existing, ok := st.ooo[off]; !ok || len(data) > len(existing) {
				delta := len(data) - len(existing)
				if (len(st.rbuf)-st.rOff)+st.oooBytes+delta > st.maxReadBuf {
					overflow = true
				} else {
					cp := make([]byte, len(data))
					copy(cp, data)
					st.ooo[off] = cp
					st.oooBytes += delta
					if off < st.oooMinOff {
						st.oooMinOff = off
					}
				}
			}
		}
	}
	st.rMu.Unlock()

	if doneEOF {
		st.sess.removeStream(st.id)
	}
	if overflow {
		st.forceClose()
		st.sess.removeStream(st.id)
		go st.sess.writeFrame(cmdClose, st.id, nil)
	}
}

func (st *massStream) pushFin(finOff uint64) {
	doneNow := false
	st.rMu.Lock()
	if !st.closed && !st.rEOF {
		st.hasFin = true
		st.finOff = finOff
		if st.nextOff >= finOff {
			st.rEOF = true
			doneNow = true
			st.rCond.Broadcast()
		} else if st.finTimer == nil {
			st.finTimer = time.AfterFunc(6*time.Second, func() {
				st.rMu.Lock()
				st.rEOF = true
				st.ooo = nil
				st.oooBytes = 0
				st.oooMinOff = ^uint64(0)
				st.rCond.Broadcast()
				st.rMu.Unlock()
				st.sess.removeStream(st.id)
			})
		}
	}
	st.rMu.Unlock()
	if doneNow {
		st.sess.removeStream(st.id)
	}
}

func (st *massStream) addWindow(delta int64) {
	st.winMu.Lock()
	st.sendWin += delta
	st.winCond.Broadcast()
	st.winMu.Unlock()
}

func (st *massStream) forceClose() {
	st.rMu.Lock()
	st.closed = true
	st.rEOF = true
	st.rbuf = nil
	st.rOff = 0
	st.ooo = nil
	st.oooBytes = 0
	st.oooMinOff = ^uint64(0)
	if st.rTimer != nil {
		st.rTimer.Stop()
		st.rTimer = nil
	}
	if st.finTimer != nil {
		st.finTimer.Stop()
		st.finTimer = nil
	}
	st.rCond.Broadcast()
	st.rMu.Unlock()

	st.winMu.Lock()
	st.winCond.Broadcast()
	st.winMu.Unlock()
}

func (st *massStream) Read(p []byte) (int, error) {
	st.rMu.Lock()
	for len(st.rbuf)-st.rOff == 0 && !st.rEOF && !st.closed {
		if !st.rDeadline.IsZero() && !time.Now().Before(st.rDeadline) {
			st.rMu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		st.rCond.Wait()
	}
	if len(st.rbuf)-st.rOff == 0 {
		st.rMu.Unlock()
		return 0, io.EOF
	}
	n := copy(p, st.rbuf[st.rOff:])
	st.rOff += n
	if st.rOff == len(st.rbuf) {
		st.rOff = 0
		if cap(st.rbuf) > 65536 {
			st.rbuf = nil
		} else {
			st.rbuf = st.rbuf[:0]
		}
	} else if st.rOff >= 65536 && st.rOff >= len(st.rbuf)/2 {
		rem := copy(st.rbuf, st.rbuf[st.rOff:])
		st.rbuf = st.rbuf[:rem]
		st.rOff = 0
	}
	st.unacked += n
	sendAck := 0
	if st.unacked >= windowAckStep {
		sendAck = st.unacked
		st.unacked = 0
	}
	st.rMu.Unlock()

	if sendAck > 0 {
		go func(ack uint32) {
			var wb [4]byte
			binary.BigEndian.PutUint32(wb[:], ack)
			_ = st.sess.writeFrame(cmdWindow, st.id, wb[:])
		}(uint32(sendAck))
	}
	return n, nil
}

func (st *massStream) Write(p []byte) (int, error) {
	if st.sess.asymmetric && st.sess.isServer {
		return st.writeAsymmetricDownlink(p)
	}

	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunkSize {
			chunk = p[:maxChunkSize]
		}

		st.winMu.Lock()
		for st.sendWin <= 0 && !st.sess.IsClosed() {
			st.rMu.Lock()
			isClosed := st.closed
			st.rMu.Unlock()
			if isClosed {
				st.winMu.Unlock()
				return total, io.ErrClosedPipe
			}
			st.winCond.Wait()
		}
		if st.sess.IsClosed() {
			st.winMu.Unlock()
			return total, io.ErrClosedPipe
		}
		if int64(len(chunk)) > st.sendWin && st.sendWin > 0 {
			chunk = chunk[:st.sendWin]
		}
		st.sendWin -= int64(len(chunk))
		st.winMu.Unlock()

		st.sess.lastTraffic.Store(time.Now().Unix())
		if err := st.sess.writeFrame(cmdData, st.id, chunk); err != nil {
			return total, err
		}
		p = p[len(chunk):]
		total += len(chunk)
	}
	return total, nil
}

func (st *massStream) writeAsymmetricDownlink(p []byte) (int, error) {
	if st.isDatagram {
		st.sess.lastTraffic.Store(time.Now().Unix())
		if err := st.sess.writeFrame(cmdData, st.id, p); err != nil {
			return 0, err
		}
		return len(p), nil
	}

	total := 0
	for len(p) > 0 {
		udpLive := st.sess.maccSrv != nil && st.sess.maccSrv.IsUDPActive()
		maxSz := maxChunkSize
		if udpLive {
			maxSz = maccMaxDataChunk
		}
		chunk := p
		if len(chunk) > maxSz {
			chunk = p[:maxSz]
		}

		st.winMu.Lock()
		for st.sendWin <= 0 && !st.sess.IsClosed() {
			st.rMu.Lock()
			isClosed := st.closed
			st.rMu.Unlock()
			if isClosed {
				st.winMu.Unlock()
				return total, io.ErrClosedPipe
			}
			st.winCond.Wait()
		}
		if st.sess.IsClosed() {
			st.winMu.Unlock()
			return total, io.ErrClosedPipe
		}
		if int64(len(chunk)) > st.sendWin && st.sendWin > 0 {
			chunk = chunk[:st.sendWin]
		}
		st.sendWin -= int64(len(chunk))
		st.winMu.Unlock()

		st.wMu.Lock()
		off := st.s2cOffset
		st.s2cOffset += uint64(len(chunk))
		st.wMu.Unlock()

		st.sess.lastTraffic.Store(time.Now().Unix())
		express := off < 32768 || len(chunk) <= 1024
		if st.sess.maccSrv != nil && st.sess.maccSrv.EnqueueData(st.id, off, chunk, express) {
			p = p[len(chunk):]
			total += len(chunk)
			continue
		}
		if err := st.sess.writeDataOff(st.id, 0, off, chunk); err != nil {
			return total, err
		}
		p = p[len(chunk):]
		total += len(chunk)
	}
	return total, nil
}

func (st *massStream) Close() error {
	st.closeOnce.Do(func() {
		if st.sess.asymmetric && st.sess.isServer && !st.isDatagram {
			st.wMu.Lock()
			finOff := st.s2cOffset
			st.wMu.Unlock()
			st.forceClose()
			st.sess.removeStream(st.id)
			var fb [8]byte
			binary.BigEndian.PutUint64(fb[:], finOff)
			_ = st.sess.writeFrame(cmdFin, st.id, fb[:])
			return
		}
		st.forceClose()
		st.sess.removeStream(st.id)
		_ = st.sess.writeFrame(cmdClose, st.id, nil)
	})
	return nil
}

func (st *massStream) LocalAddr() net.Addr  { return massAddr{} }
func (st *massStream) RemoteAddr() net.Addr { return massAddr{} }

func (st *massStream) SetReadDeadline(t time.Time) error {
	st.rMu.Lock()
	st.rDeadline = t
	if st.rTimer != nil {
		st.rTimer.Stop()
		st.rTimer = nil
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			st.rCond.Broadcast()
		} else {
			st.rTimer = time.AfterFunc(d, func() {
				st.rMu.Lock()
				st.rCond.Broadcast()
				st.rMu.Unlock()
			})
		}
	}
	st.rMu.Unlock()
	return nil
}

func (st *massStream) SetWriteDeadline(t time.Time) error { return nil }
func (st *massStream) SetDeadline(t time.Time) error      { return st.SetReadDeadline(t) }
