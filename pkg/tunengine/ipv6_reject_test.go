package tunengine

import (
	"encoding/binary"
	"testing"
)

func TestBuildIPv6RejectTCP(t *testing.T) {
	syn := make([]byte, 60)
	syn[0] = 0x60
	binary.BigEndian.PutUint16(syn[4:6], 20)
	syn[6] = 6
	syn[7] = 64
	syn[8], syn[23] = 0xfd, 0x02
	syn[24], syn[39] = 0x20, 0x0a
	binary.BigEndian.PutUint16(syn[40:42], 54321)
	binary.BigEndian.PutUint16(syn[42:44], 443)
	binary.BigEndian.PutUint32(syn[44:48], 100)
	syn[52] = 0x50
	syn[53] = 0x02 // SYN

	rej := buildIPv6Reject(syn)
	if len(rej) != 60 {
		t.Fatalf("expected 60-byte TCPv6 RST, got %d", len(rej))
	}
	if rej[6] != 6 || rej[53] != 0x14 {
		t.Fatalf("expected TCP RST+ACK, got nextHdr=%d flags=0x%x", rej[6], rej[53])
	}
	if binary.BigEndian.Uint32(rej[48:52]) != 101 {
		t.Fatalf("expected ack=101, got %d", binary.BigEndian.Uint32(rej[48:52]))
	}
	if ipv6UpperChecksum(rej[8:24], rej[24:40], 6, rej[40:60]) != 0 {
		t.Fatalf("invalid TCPv6 checksum")
	}
}

func TestBuildIPv6RejectUDP(t *testing.T) {
	udp := make([]byte, 56)
	udp[0] = 0x60
	binary.BigEndian.PutUint16(udp[4:6], 16)
	udp[6] = 17
	udp[7] = 64
	udp[8], udp[23] = 0xfd, 0x02
	udp[24], udp[39] = 0x26, 0x06

	rej := buildIPv6Reject(udp)
	if len(rej) != 40+8+56 {
		t.Fatalf("unexpected ICMPv6 len %d", len(rej))
	}
	if rej[6] != 58 || rej[40] != 1 || rej[41] != 1 {
		t.Fatalf("expected ICMPv6 Type 1 Code 1")
	}
	if ipv6UpperChecksum(rej[8:24], rej[24:40], 58, rej[40:]) != 0 {
		t.Fatalf("invalid ICMPv6 checksum")
	}
}
