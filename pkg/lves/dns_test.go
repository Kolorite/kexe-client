package lves

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

func TestHandleRawDNSBlocksAAAAAndHTTPS(t *testing.T) {
	r := NewResolver(nil)
	for _, qt := range []uint16{dnsTypeAAAA, dnsTypeHTTPS} {
		q := buildSimpleQuery("example.com", qt)
		resp := r.HandleRawDNS(q)
		if len(resp) < 12 {
			t.Fatalf("expected valid empty reply for qType=%d", qt)
		}
		rcode := resp[3] & 0x0F
		anCount := binary.BigEndian.Uint16(resp[6:8])
		if rcode != 0 || anCount != 0 {
			t.Fatalf("expected NOERROR empty reply for qType=%d, got rcode=%d an=%d", qt, rcode, anCount)
		}
	}
}

func TestHandleRawDNSForwardsSRVAndTXTThroughTunnel(t *testing.T) {
	r := NewResolver(nil)
	var tunnelHits atomic.Int32

	r.SetSplitHooks(
		func(host string) bool { return false },
		func(target string) (net.Conn, error) {
			tunnelHits.Add(1)
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				var lb [2]byte
				if _, err := io.ReadFull(c2, lb[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lb[:]))
				req := make([]byte, n)
				if _, err := io.ReadFull(c2, req); err != nil {
					return
				}
				rep := append([]byte(nil), req...)
				rep[2] = 0x81
				rep[3] = 0x80
				out := make([]byte, 2+len(rep))
				binary.BigEndian.PutUint16(out[:2], uint16(len(rep)))
				copy(out[2:], rep)
				_, _ = c2.Write(out)
			}()
			return c1, nil
		},
	)

	for _, qt := range []uint16{16, 33} {
		q := buildSimpleQuery("_minecraft._tcp.example.org", qt)
		resp := r.HandleRawDNS(q)
		if len(resp) < 12 || (resp[3]&0x0F) != 0 {
			t.Fatalf("expected tunnel DNS response for qType=%d", qt)
		}
	}
	if tunnelHits.Load() != 2 {
		t.Fatalf("expected 2 tunnel DNS queries for TXT/SRV, got %d", tunnelHits.Load())
	}
}

func TestHandleRawDNSNoDirectDoHLeakWhileVPNActive(t *testing.T) {
	var dohHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dohHits.Add(1)
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = w.Write([]byte(`{"Answer":[{"type":1,"data":"93.184.216.34"}]}`))
	}))
	defer srv.Close()

	r := NewResolver([]string{srv.URL})
	r.SetSplitHooks(
		func(host string) bool { return false },
		func(target string) (net.Conn, error) {
			return nil, errors.New("tunnel timeout")
		},
	)

	q := buildSimpleAQuery("gemini.google.com")
	resp := r.HandleRawDNS(q)
	if dohHits.Load() != 0 {
		t.Fatalf("DNS LEAK: direct DoH was queried %d times while VPN was active", dohHits.Load())
	}
	if len(resp) < 12 || (resp[3]&0x0F) != 2 {
		t.Fatalf("expected SERVFAIL (rcode=2) when tunnel DNS fails, got rcode=%d", resp[3]&0x0F)
	}
}

func TestHandleRawDNSMultiplexesConcurrentQueries(t *testing.T) {
	r := NewResolver(nil)
	var dials atomic.Int32

	r.SetSplitHooks(
		func(host string) bool { return false },
		func(target string) (net.Conn, error) {
			dials.Add(1)
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				for {
					var lb [2]byte
					if _, err := io.ReadFull(c2, lb[:]); err != nil {
						return
					}
					n := int(binary.BigEndian.Uint16(lb[:]))
					req := make([]byte, n)
					if _, err := io.ReadFull(c2, req); err != nil {
						return
					}
					rep := append([]byte(nil), req...)
					rep[2] = 0x81
					rep[3] = 0x80
					out := make([]byte, 2+len(rep))
					binary.BigEndian.PutUint16(out[:2], uint16(len(rep)))
					copy(out[2:], rep)
					if _, err := c2.Write(out); err != nil {
						return
					}
				}
			}()
			return c1, nil
		},
	)
	defer r.CloseTunnel()

	const total = 10
	var wg sync.WaitGroup
	errs := make(chan string, total)
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			q := buildSimpleQuery("mux"+string(rune('a'+idx))+".example.org", 16)
			resp := r.HandleRawDNS(q)
			if len(resp) < 12 || resp[0] != q[0] || resp[1] != q[1] {
				errs <- "bad DNS response or TX ID mismatch"
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("expected 1 multiplexed DNS tunnel stream for %d queries, got %d dials", total, got)
	}
}
