package tunengine

import (
	"encoding/binary"
	"testing"
)

func makeFakeIPv4UDP(dstPort uint16) []byte {
	pkt := make([]byte, 36)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 36)
	pkt[8] = 64
	pkt[9] = 17 // UDP
	copy(pkt[12:16], []byte{10, 88, 0, 2})
	copy(pkt[16:20], []byte{142, 250, 185, 78})
	binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[:20]))
	binary.BigEndian.PutUint16(pkt[20:22], 54321)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], 16)
	return pkt
}

func TestBuildIPv4QUICReject(t *testing.T) {
	quicPkt := makeFakeIPv4UDP(443)
	rej := buildIPv4QUICReject(quicPkt)
	if len(rej) != 56 {
		t.Fatalf("expected 56-byte ICMPv4 Port Unreachable, got %d", len(rej))
	}
	if rej[9] != 1 || rej[20] != 3 || rej[21] != 3 {
		t.Fatalf("unexpected ICMPv4 fields: proto=%d type=%d code=%d", rej[9], rej[20], rej[21])
	}
	if ipv4Checksum(rej[:20]) != 0 {
		t.Fatal("invalid IPv4 header checksum")
	}
	if ipv4Checksum(rej[20:]) != 0 {
		t.Fatal("invalid ICMPv4 checksum")
	}

	// Non-443 UDP (e.g. DNS 53 or Discord 50000) must NOT be rejected.
	if buildIPv4QUICReject(makeFakeIPv4UDP(53)) != nil {
		t.Fatal("UDP:53 must not be QUIC-rejected")
	}
	if buildIPv4QUICReject(makeFakeIPv4UDP(50000)) != nil {
		t.Fatal("UDP:50000 must not be QUIC-rejected")
	}
}
