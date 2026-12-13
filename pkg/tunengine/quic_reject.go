package tunengine

import "encoding/binary"

func ipv4Checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// buildIPv4QUICReject returns an instant ICMPv4 Port Unreachable reply for UDP:443 (QUIC),
// forcing browsers/apps to fall back to TCP:443 in <1ms instead of hanging on QUIC timeout.
func buildIPv4QUICReject(pkt []byte) []byte {
	if len(pkt) < 28 || (pkt[0]>>4) != 4 {
		return nil
	}
	if pkt[9] != 17 { // UDP only
		return nil
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return nil
	}
	// Ignore non-zero fragment offset packets.
	if binary.BigEndian.Uint16(pkt[6:8])&0x1FFF != 0 {
		return nil
	}
	dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	if dstPort != 443 {
		return nil
	}

	src := pkt[12:16]
	dst := pkt[16:20]
	// Never reply to unspecified, multicast, or broadcast addresses.
	if (src[0] == 0 && src[1] == 0 && src[2] == 0 && src[3] == 0) ||
		dst[0] >= 224 || (dst[0] == 255 && dst[1] == 255 && dst[2] == 255 && dst[3] == 255) {
		return nil
	}

	quoteLen := ihl + 8
	if quoteLen > len(pkt) {
		quoteLen = len(pkt)
	}
	totalLen := 20 + 8 + quoteLen
	out := make([]byte, totalLen)

	// IPv4 header
	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:4], uint16(totalLen))
	out[8] = 64 // TTL
	out[9] = 1  // ICMP
	copy(out[12:16], dst)
	copy(out[16:20], src)
	binary.BigEndian.PutUint16(out[10:12], ipv4Checksum(out[:20]))

	// ICMPv4 Type 3 (Destination Unreachable), Code 3 (Port Unreachable)
	out[20] = 3
	out[21] = 3
	copy(out[28:], pkt[:quoteLen])
	binary.BigEndian.PutUint16(out[22:24], ipv4Checksum(out[20:]))

	return out
}
