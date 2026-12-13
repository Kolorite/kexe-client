package massproto

import (
	"encoding/binary"
	randv2 "math/rand/v2"

	"kexe-client/pkg/vesus"
)

const (
	maccOuterHdrLen  = 13   // 1B QUIC-like flags + 8B ConnID + 4B maskedSeq
	maccInnerHdrLen  = 7    // 1B pktType + 4B fecGroupID + 1B fecIdx + 1B fecK
	maccShardHdrLen  = 19   // 4B origSeq + 1B shardType + 4B sid + 8B streamOff + 2B dataLen
	maccMaxDataChunk = 1220 // Total IPv4+UDP+CM+AEAD = 1303B (zero fragmentation on PPPoE/LTE)
	maccMaxShardLen  = maccShardHdrLen + maccMaxDataChunk
	maccMaxInnerLen  = maccInnerHdrLen + maccMaxShardLen
	maccMaxOuterLen  = maccOuterHdrLen + maccMaxInnerLen + 16

	maccPktTCPData  = byte(0x01)
	maccPktDatagram = byte(0x02)
	maccPktFEC      = byte(0x03)
)

// cmSealS2C seals a Server->Client inner payload inside a QUIC 1-RTT-like CM UDP datagram
// with per-packet tag-derived header protection (zero static header patterns).
func cmSealS2C(dst []byte, keys *vesus.MACCKeys, connID [8]byte, seq uint32, inner []byte) []byte {
	flags := byte(0x40 | (randv2.Uint32() & 0x1F))
	out := dst[:maccOuterHdrLen]
	out[0] = flags
	copy(out[1:9], connID[:])
	nonce := vesus.MakeMACCSeqNonce(keys.S2CIV, uint64(seq))
	out = keys.S2CAEAD.Seal(out, nonce[:], inner, out[:9])
	tag := out[len(out)-16:]
	masked := seq ^ vesus.MaskSeqFromTag(keys.HdrMaskKey, flags, connID, tag)
	binary.BigEndian.PutUint32(out[9:13], masked)
	return out
}

// cmOpenS2C authenticates and decrypts a Server->Client CM UDP datagram.
func cmOpenS2C(dst []byte, keys *vesus.MACCKeys, pkt []byte) (connID [8]byte, seq uint32, plain []byte, ok bool) {
	if len(pkt) < maccOuterHdrLen+16 || (pkt[0]&0xC0) != 0x40 {
		return connID, 0, nil, false
	}
	copy(connID[:], pkt[1:9])
	tag := pkt[len(pkt)-16:]
	masked := binary.BigEndian.Uint32(pkt[9:13])
	seq = masked ^ vesus.MaskSeqFromTag(keys.HdrMaskKey, pkt[0], connID, tag)
	nonce := vesus.MakeMACCSeqNonce(keys.S2CIV, uint64(seq))
	plain, err := keys.S2CAEAD.Open(dst[:0], nonce[:], pkt[maccOuterHdrLen:], pkt[:9])
	if err != nil {
		return connID, 0, nil, false
	}
	return connID, seq, plain, true
}

// cmSealBeacon seals a compact Client->Server NAT punch / anti-CGNAT beacon.
func cmSealBeacon(dst []byte, keys *vesus.MACCKeys, connID [8]byte, beaconSeq uint32, nowNs int64) []byte {
	flags := byte(0x40 | (randv2.Uint32() & 0x1F))
	out := dst[:maccOuterHdrLen]
	out[0] = flags
	copy(out[1:9], connID[:])

	padLen := 16 + randv2.IntN(32)
	var plain [64]byte
	binary.BigEndian.PutUint64(plain[0:8], uint64(nowNs))
	for i := 8; i < 8+padLen; i += 8 {
		binary.LittleEndian.PutUint64(plain[i:i+8], randv2.Uint64())
	}
	nonce := vesus.MakeMACCSeqNonce(keys.C2SIV, uint64(beaconSeq))
	out = keys.C2SAEAD.Seal(out, nonce[:], plain[:8+padLen], out[:9])
	tag := out[len(out)-16:]
	masked := beaconSeq ^ vesus.MaskSeqFromTag(keys.HdrMaskKey, flags, connID, tag)
	binary.BigEndian.PutUint32(out[9:13], masked)
	return out
}

// cmOpenBeacon verifies a Client->Server CM NAT beacon.
func cmOpenBeacon(dst []byte, keys *vesus.MACCKeys, pkt []byte) (beaconSeq uint32, ok bool) {
	if len(pkt) < maccOuterHdrLen+8+16 || (pkt[0]&0xC0) != 0x40 {
		return 0, false
	}
	var connID [8]byte
	copy(connID[:], pkt[1:9])
	tag := pkt[len(pkt)-16:]
	masked := binary.BigEndian.Uint32(pkt[9:13])
	beaconSeq = masked ^ vesus.MaskSeqFromTag(keys.HdrMaskKey, pkt[0], connID, tag)
	nonce := vesus.MakeMACCSeqNonce(keys.C2SIV, uint64(beaconSeq))
	_, err := keys.C2SAEAD.Open(dst[:0], nonce[:], pkt[maccOuterHdrLen:], pkt[:9])
	if err != nil {
		return 0, false
	}
	return beaconSeq, true
}

// cmBuildDataShard formats the FEC-protected shard region for TCP data or UDP datagrams.
func cmBuildDataShard(dst []byte, origSeq uint32, shardType byte, sid uint32, streamOff uint64, data []byte) []byte {
	out := dst[:maccShardHdrLen+len(data)]
	binary.BigEndian.PutUint32(out[0:4], origSeq)
	out[4] = shardType
	binary.BigEndian.PutUint32(out[5:9], sid)
	binary.BigEndian.PutUint64(out[9:17], streamOff)
	binary.BigEndian.PutUint16(out[17:19], uint16(len(data)))
	copy(out[19:], data)
	return out
}

// cmParseDataShard parses an inner data shard (either raw UDP or XOR-FEC recovered).
func cmParseDataShard(shard []byte) (origSeq uint32, shardType byte, sid uint32, streamOff uint64, data []byte, ok bool) {
	if len(shard) < maccShardHdrLen {
		return 0, 0, 0, 0, nil, false
	}
	origSeq = binary.BigEndian.Uint32(shard[0:4])
	shardType = shard[4]
	sid = binary.BigEndian.Uint32(shard[5:9])
	streamOff = binary.BigEndian.Uint64(shard[9:17])
	dataLen := int(binary.BigEndian.Uint16(shard[17:19]))
	if maccShardHdrLen+dataLen > len(shard) {
		return 0, 0, 0, 0, nil, false
	}
	return origSeq, shardType, sid, streamOff, shard[19 : 19+dataLen], true
}
