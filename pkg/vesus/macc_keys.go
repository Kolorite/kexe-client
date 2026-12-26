package vesus

import (
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
)

type MACCKeys struct {
	S2CAEAD    cipher.AEAD
	C2SAEAD    cipher.AEAD
	S2CIV      [12]byte
	C2SIV      [12]byte
	HdrMaskKey [16]byte
	TokenKey   [32]byte
	CipherID   byte
}

func DeriveMACCKeys(secret string, sessionSeed []byte, cipherID byte) (*MACCKeys, error) {
	s2cKey := deriveKey(secret, sessionSeed, "MACC-S2C-KEY-v2.6")
	c2sKey := deriveKey(secret, sessionSeed, "MACC-C2S-KEY-v2.6")
	s2cIVHash := deriveKey(secret, sessionSeed, "MACC-S2C-IV-v2.6")
	c2sIVHash := deriveKey(secret, sessionSeed, "MACC-C2S-IV-v2.6")
	maskHash := deriveKey(secret, sessionSeed, "MACC-HDR-MASK-v2.6")
	tokKey := deriveKey(secret, sessionSeed, "MACC-TOK-KEY-v2.6")

	s2cAEAD, err := makeAEAD(cipherID, s2cKey)
	if err != nil {
		return nil, err
	}
	c2sAEAD, err := makeAEAD(cipherID, c2sKey)
	if err != nil {
		return nil, err
	}

	k := &MACCKeys{
		S2CAEAD:  s2cAEAD,
		C2SAEAD:  c2sAEAD,
		TokenKey: tokKey,
		CipherID: cipherID,
	}
	copy(k.S2CIV[:], s2cIVHash[:12])
	copy(k.C2SIV[:], c2sIVHash[:12])
	copy(k.HdrMaskKey[:], maskHash[:16])
	return k, nil
}

func MakeMACCSeqNonce(base [12]byte, seq uint64) [12]byte {
	return makeCounterNonce(base, seq)
}

func DeriveMACCToken(tokenKey [32]byte, epoch uint32) [8]byte {
	var in [36]byte
	copy(in[:32], tokenKey[:])
	binary.BigEndian.PutUint32(in[32:36], epoch)
	sum := sha256.Sum256(in[:])
	var tok [8]byte
	copy(tok[:], sum[:8])
	return tok
}

func MaskSeqFromTag(maskKey [16]byte, dir byte, ctxID [8]byte, tag []byte) uint32 {
	k0 := binary.BigEndian.Uint64(maskKey[0:8])
	k1 := binary.BigEndian.Uint64(maskKey[8:16])
	t0 := binary.BigEndian.Uint64(tag[0:8])
	t1 := binary.BigEndian.Uint64(tag[8:16])
	c := binary.BigEndian.Uint64(ctxID[:])
	x := (t0 ^ k0 ^ c) + (uint64(dir) * 0x9e3779b97f4a7c15)
	x ^= x >> 30
	x *= (0xbf58476d1ce4e5b9 ^ k1 ^ t1) | 1
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return uint32(x)
}
