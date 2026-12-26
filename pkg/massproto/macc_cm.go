package massproto

import (
	"encoding/binary"
	randv2 "math/rand/v2"

	"kexe-client/pkg/vesus"
)

const (
	maccS2COuterHdrLen = 4
	maccC2SOuterHdrLen = 12
	maccInnerHdrLen    = 7
	maccShardHdrLen    = 19
	maccMaxDataChunk   = 1200
	maccMaxS2CBulkPad  = 48
	maccMaxShardLen    = maccShardHdrLen + maccMaxDataChunk
	maccMaxInnerLen    = maccInnerHdrLen + maccMaxShardLen
	maccMaxPlainLen    = 2 + maccMaxInnerLen + 160
	maccMaxOuterLen    = maccS2COuterHdrLen + maccMaxPlainLen + 16

	maccPktTCPData  = byte(0x01)
	maccPktDatagram = byte(0x02)
	maccPktFEC      = byte(0x03)

	maccC2SBeacon   = byte(0x01)
	maccC2SFeedback = byte(0x02)

	maccTokenStep = uint32(64)
)

func fillFastRandom(dst []byte) {
	i := 0
	for ; i+8 <= len(dst); i += 8 {
		binary.LittleEndian.PutUint64(dst[i:i+8], randv2.Uint64())
	}
	if i < len(dst) {
		var tail [8]byte
		binary.LittleEndian.PutUint64(tail[:], randv2.Uint64())
		copy(dst[i:], tail[:])
	}
}

func cmSealS2C(dst []byte, keys *vesus.MACCKeys, connID [8]byte, seq uint32, inner []byte) []byte {
	var padLen int
	if len(inner) < 900 {
		padLen = 16 + randv2.IntN(128)
	} else {
		padLen = randv2.IntN(maccMaxS2CBulkPad + 1)
	}
	plainLen := 2 + len(inner) + padLen
	if plainLen > maccMaxPlainLen {
		padLen = maccMaxPlainLen - 2 - len(inner)
		if padLen < 0 {
			padLen = 0
		}
		plainLen = 2 + len(inner) + padLen
	}

	var plainBuf [maccMaxPlainLen]byte
	binary.BigEndian.PutUint16(plainBuf[0:2], uint16(len(inner)))
	copy(plainBuf[2:2+len(inner)], inner)
	if padLen > 0 {
		fillFastRandom(plainBuf[2+len(inner) : plainLen])
	}

	out := dst[:maccS2COuterHdrLen]
	nonce := vesus.MakeMACCSeqNonce(keys.S2CIV, uint64(seq))
	out = keys.S2CAEAD.Seal(out, nonce[:], plainBuf[:plainLen], connID[:])
	tag := out[len(out)-16:]
	masked := seq ^ vesus.MaskSeqFromTag(keys.HdrMaskKey, 0x01, connID, tag)
	binary.BigEndian.PutUint32(out[0:4], masked)
	return out
}

func cmOpenS2C(dst []byte, keys *vesus.MACCKeys, connID [8]byte, pkt []byte) (seq uint32, inner []byte, ok bool) {
	if len(pkt) < maccS2COuterHdrLen+2+16 {
		return 0, nil, false
	}
	tag := pkt[len(pkt)-16:]
	masked := binary.BigEndian.Uint32(pkt[0:4])
	seq = masked ^ vesus.MaskSeqFromTag(keys.HdrMaskKey, 0x01, connID, tag)
	nonce := vesus.MakeMACCSeqNonce(keys.S2CIV, uint64(seq))
	plain, err := keys.S2CAEAD.Open(dst[:0], nonce[:], pkt[maccS2COuterHdrLen:], connID[:])
	if err != nil || len(plain) < 2 {
		return 0, nil, false
	}
	innerLen := int(binary.BigEndian.Uint16(plain[0:2]))
	if 2+innerLen > len(plain) {
		return 0, nil, false
	}
	return seq, plain[2 : 2+innerLen], true
}

func cmSealC2S(dst []byte, keys *vesus.MACCKeys, seq uint32, c2sType byte, payload []byte, minPad, maxPad int) []byte {
	epoch := seq / maccTokenStep
	tok := vesus.DeriveMACCToken(keys.TokenKey, epoch)

	padLen := minPad
	if maxPad > minPad {
		padLen += randv2.IntN(maxPad - minPad + 1)
	}
	plainLen := 3 + len(payload) + padLen
	if plainLen > 512 {
		padLen = 512 - 3 - len(payload)
		if padLen < 0 {
			padLen = 0
		}
		plainLen = 3 + len(payload) + padLen
	}

	var plainBuf [512]byte
	plainBuf[0] = c2sType
	binary.BigEndian.PutUint16(plainBuf[1:3], uint16(len(payload)))
	copy(plainBuf[3:3+len(payload)], payload)
	if padLen > 0 {
		fillFastRandom(plainBuf[3+len(payload) : plainLen])
	}

	out := dst[:maccC2SOuterHdrLen]
	copy(out[0:8], tok[:])
	nonce := vesus.MakeMACCSeqNonce(keys.C2SIV, uint64(seq))
	out = keys.C2SAEAD.Seal(out, nonce[:], plainBuf[:plainLen], tok[:])
	tag := out[len(out)-16:]
	masked := seq ^ vesus.MaskSeqFromTag(keys.HdrMaskKey, 0x02, tok, tag)
	binary.BigEndian.PutUint32(out[8:12], masked)
	return out
}

func cmOpenC2S(dst []byte, keys *vesus.MACCKeys, pkt []byte) (seq uint32, c2sType byte, payload []byte, ok bool) {
	if len(pkt) < maccC2SOuterHdrLen+3+16 {
		return 0, 0, nil, false
	}
	var tok [8]byte
	copy(tok[:], pkt[0:8])
	tag := pkt[len(pkt)-16:]
	masked := binary.BigEndian.Uint32(pkt[8:12])
	seq = masked ^ vesus.MaskSeqFromTag(keys.HdrMaskKey, 0x02, tok, tag)
	if tok != vesus.DeriveMACCToken(keys.TokenKey, seq/maccTokenStep) {
		return 0, 0, nil, false
	}
	nonce := vesus.MakeMACCSeqNonce(keys.C2SIV, uint64(seq))
	plain, err := keys.C2SAEAD.Open(dst[:0], nonce[:], pkt[maccC2SOuterHdrLen:], tok[:])
	if err != nil || len(plain) < 3 {
		return 0, 0, nil, false
	}
	c2sType = plain[0]
	plen := int(binary.BigEndian.Uint16(plain[1:3]))
	if 3+plen > len(plain) {
		return 0, 0, nil, false
	}
	return seq, c2sType, plain[3 : 3+plen], true
}

func cmSealBeaconRange(dst []byte, keys *vesus.MACCKeys, seq uint32, nowNs int64, minPad, maxPad int) []byte {
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(nowNs))
	return cmSealC2S(dst, keys, seq, maccC2SBeacon, ts[:], minPad, maxPad)
}

func cmSealFeedback(dst []byte, keys *vesus.MACCKeys, seq uint32, fbPayload []byte) []byte {
	return cmSealC2S(dst, keys, seq, maccC2SFeedback, fbPayload, 12, 64)
}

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
