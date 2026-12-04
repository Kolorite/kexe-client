package massproto

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	Version       = "1.1.0"
	RoleUplink    = byte(0x01)
	RoleDownlink  = byte(0x02)
	cmdOpen       = byte(0x01)
	cmdData       = byte(0x02)
	cmdClose      = byte(0x03)
	cmdWindow     = byte(0x04)
	cmdPing       = byte(0x05)
	cmdPong       = byte(0x06)
	initialWindow = 1536 * 1024
	windowAckStep = 256 * 1024
	maxChunkSize  = 16384
)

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
	if hdr[0] != RoleUplink && hdr[0] != RoleDownlink {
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
	txMu        sync.Mutex
	mu          sync.Mutex
	streams     map[uint32]*massStream
	nextID      atomic.Uint32
	pingMu      sync.Mutex
	pingSeq     atomic.Uint32
	pingWaiters map[uint32]chan struct{}
	closed      atomic.Bool
	closeOnce   sync.Once
	doneCh      chan struct{}
	onOpen      func(target string, stream net.Conn)
}

func NewSplitSession(tx, rx io.ReadWriteCloser, onOpen func(target string, stream net.Conn)) *SplitSession {
	s := &SplitSession{
		tx:          tx,
		rx:          rx,
		streams:     make(map[uint32]*massStream),
		pingWaiters: make(map[uint32]chan struct{}),
		doneCh:      make(chan struct{}),
		onOpen:      onOpen,
	}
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

func (s *SplitSession) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		_ = s.tx.Close()
		_ = s.rx.Close()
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

// Ping measures RTT over an active split session.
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
	pkt := make([]byte, 9+len(payload))
	copy(pkt[:9], hdr[:])
	copy(pkt[9:], payload)
	_, err := s.tx.Write(pkt)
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
	st := newMassStream(s, sid)

	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		return nil, io.ErrClosedPipe
	}
	s.streams[sid] = st
	s.mu.Unlock()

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

		switch cmd {
		case cmdOpen:
			target := string(payload)
			st := newMassStream(s, sid)
			s.mu.Lock()
			s.streams[sid] = st
			s.mu.Unlock()
			if s.onOpen != nil {
				go s.onOpen(target, st)
			} else {
				_ = st.Close()
			}
		case cmdData:
			s.mu.Lock()
			st := s.streams[sid]
			s.mu.Unlock()
			if st != nil {
				st.pushData(payload)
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
		}
	}
}

type massAddr struct{}

func (massAddr) Network() string { return "mass-split" }
func (massAddr) String() string  { return "mass-split" }

type massStream struct {
	sess *SplitSession
	id   uint32

	rMu       sync.Mutex
	rCond     *sync.Cond
	rbuf      []byte
	rEOF      bool
	rDeadline time.Time
	rTimer    *time.Timer
	unacked   int

	winMu   sync.Mutex
	winCond *sync.Cond
	sendWin int64

	closed    bool
	closeOnce sync.Once
}

func newMassStream(sess *SplitSession, id uint32) *massStream {
	st := &massStream{
		sess:    sess,
		id:      id,
		sendWin: initialWindow,
	}
	st.rCond = sync.NewCond(&st.rMu)
	st.winCond = sync.NewCond(&st.winMu)
	return st
}

func (st *massStream) pushData(data []byte) {
	st.rMu.Lock()
	if !st.closed && !st.rEOF {
		st.rbuf = append(st.rbuf, data...)
		st.rCond.Signal()
	}
	st.rMu.Unlock()
}

func (st *massStream) addWindow(delta int64) {
	st.winMu.Lock()
	st.sendWin += delta
	st.winCond.Broadcast()
	st.winMu.Unlock()
}

func (st *massStream) markEOF() {
	st.rMu.Lock()
	st.rEOF = true
	st.rCond.Broadcast()
	st.rMu.Unlock()
}

func (st *massStream) forceClose() {
	st.rMu.Lock()
	st.closed = true
	st.rEOF = true
	if st.rTimer != nil {
		st.rTimer.Stop()
		st.rTimer = nil
	}
	st.rCond.Broadcast()
	st.rMu.Unlock()

	st.winMu.Lock()
	st.winCond.Broadcast()
	st.winMu.Unlock()
}

func (st *massStream) Read(p []byte) (int, error) {
	st.rMu.Lock()
	for len(st.rbuf) == 0 && !st.rEOF && !st.closed {
		if !st.rDeadline.IsZero() && !time.Now().Before(st.rDeadline) {
			st.rMu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		st.rCond.Wait()
	}
	if len(st.rbuf) == 0 {
		st.rMu.Unlock()
		return 0, io.EOF
	}
	n := copy(p, st.rbuf)
	if n == len(st.rbuf) {
		st.rbuf = st.rbuf[:0]
	} else {
		st.rbuf = append(st.rbuf[:0], st.rbuf[n:]...)
	}
	st.unacked += n
	sendAck := 0
	if st.unacked >= windowAckStep {
		sendAck = st.unacked
		st.unacked = 0
	}
	st.rMu.Unlock()

	if sendAck > 0 {
		var wb [4]byte
		binary.BigEndian.PutUint32(wb[:], uint32(sendAck))
		_ = st.sess.writeFrame(cmdWindow, st.id, wb[:])
	}
	return n, nil
}

func (st *massStream) Write(p []byte) (int, error) {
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

		if err := st.sess.writeFrame(cmdData, st.id, chunk); err != nil {
			return total, err
		}
		p = p[len(chunk):]
		total += len(chunk)
	}
	return total, nil
}

func (st *massStream) Close() error {
	st.closeOnce.Do(func() {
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
