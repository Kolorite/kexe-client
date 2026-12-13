package tunengine

import "encoding/binary"

func ipv6UpperChecksum(src, dst []byte, nextHdr byte, payload []byte) uint16 {
	var sum uint32
	addBytes := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	addBytes(src)
	addBytes(dst)
	var ph [8]byte
	binary.BigEndian.PutUint32(ph[0:4], uint32(len(payload)))
	ph[7] = nextHdr
	addBytes(ph[:])
	addBytes(payload)
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// buildIPv6Reject builds an immediate TCPv6 RST or ICMPv6 Unreachable reply
// so dual-stack apps (Telegram, browsers) fall back to IPv4 in <1ms instead of timing out.
func buildIPv6Reject(pkt []byte) []byte {
	if len(pkt) < 40 || (pkt[0]>>4) != 6 {
		return nil
	}
	src := pkt[8:24]
	dst := pkt[24:40]
	// Never reply to multicast or unspecified addresses.
	if dst[0] == 0xff || src[0] == 0xff {
		return nil
	}
	allZero := true
	for _, b := range src {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return nil
	}

	nextHdr := pkt[6]
	if nextHdr == 6 && len(pkt) >= 60 {
		tcpIn := pkt[40:]
		flags := tcpIn[13]
		if flags&0x04 != 0 {
			return nil
		}
		out := make([]byte, 60)
		out[0] = 0x60
		binary.BigEndian.PutUint16(out[4:6], 20)
		out[6] = 6
		out[7] = 64
		copy(out[8:24], dst)
		copy(out[24:40], src)

		copy(out[40:42], tcpIn[2:4])
		copy(out[42:44], tcpIn[0:2])
		if flags&0x10 != 0 {
			copy(out[44:48], tcpIn[8:12])
			out[53] = 0x04 // RST
		} else {
			ack := binary.BigEndian.Uint32(tcpIn[4:8])
			if flags&0x02 != 0 {
				ack++
			}
			if flags&0x01 != 0 {
				ack++
			}
			binary.BigEndian.PutUint32(out[48:52], ack)
			out[53] = 0x14 // RST | ACK
		}
		out[52] = 0x50 // 20-byte TCP header
		cs := ipv6UpperChecksum(out[8:24], out[24:40], 6, out[40:60])
		binary.BigEndian.PutUint16(out[56:58], cs)
		return out
	}

	// Never send ICMPv6 errors in response to ICMPv6 packets.
	if nextHdr == 58 {
		return nil
	}

	quoteLen := len(pkt)
	if quoteLen > 1232 {
		quoteLen = 1232
	}
	icmpLen := 8 + quoteLen
	out := make([]byte, 40+icmpLen)
	out[0] = 0x60
	binary.BigEndian.PutUint16(out[4:6], uint16(icmpLen))
	out[6] = 58
	out[7] = 64
	copy(out[8:24], dst)
	copy(out[24:40], src)

	out[40] = 1 // Destination Unreachable
	out[41] = 1 // Administratively Prohibited
	copy(out[48:], pkt[:quoteLen])
	cs := ipv6UpperChecksum(out[8:24], out[24:40], 58, out[40:])
	binary.BigEndian.PutUint16(out[42:44], cs)
	return out
}
