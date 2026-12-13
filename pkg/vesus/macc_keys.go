package vesus

import (
	"crypto/cipher"
	"encoding/binary"
)

// MACCKeys holds per-session AEAD ciphers, IV bases, and header-mask key for MASS 2.5 Asymmetric UDP.
type MACCKeys struct {
	S2CAEAD    cipher.AEAD
	C2SAEAD    cipher.AEAD
	S2CIV      [12]byte
	C2SIV      [12]byte
	HdrMaskKey [16]byte
	CipherID   byte
}

// DeriveMACCKeys derives domain-separated AEAD keys for MACC UDP transport from the X25519 PFS session seed.
func DeriveMACCKeys(secret string, sessionSeed []byte, cipherID byte) (*MACCKeys, error) {
	s2cKey := deriveKey(secret, sessionSeed, "MACC-S2C-KEY-v2.5")
	c2sKey := deriveKey(secret, sessionSeed, "MACC-C2S-KEY-v2.5")
	s2cIVHash := deriveKey(secret, sessionSeed, "MACC-S2C-IV-v2.5")
	c2sIVHash := deriveKey(secret, sessionSeed, "MACC-C2S-IV-v2.5")
	maskHash := deriveKey(secret, sessionSeed, "MACC-HDR-MASK-v2.5")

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
		CipherID: cipherID,
	}
	copy(k.S2CIV[:], s2cIVHash[:12])
	copy(k.C2SIV[:], c2sIVHash[:12])
	copy(k.HdrMaskKey[:], maskHash[:16])
	return k, nil
}

// MakeMACCSeqNonce builds a TLS 1.3-style implicit counter nonce for a MACC UDP packet.
func MakeMACCSeqNonce(base [12]byte, seq uint64) [12]byte {
	return makeCounterNonce(base, seq)
}

// MaskSeqFromTag derives a unique per-packet 32-bit header mask from the 16-byte AEAD tag (QUIC-style header protection).
func MaskSeqFromTag(maskKey [16]byte, flags byte, connID [8]byte, tag []byte) uint32 {
	k0 := binary.BigEndian.Uint64(maskKey[0:8])
	k1 := binary.BigEndian.Uint64(maskKey[8:16])
	t0 := binary.BigEndian.Uint64(tag[0:8])
	t1 := binary.BigEndian.Uint64(tag[8:16])
	c := binary.BigEndian.Uint64(connID[:])
	x := (t0 ^ k0 ^ c) + (uint64(flags) * 0x9e3779b97f4a7c15)
	x ^= x >> 30
	x *= (0xbf58476d1ce4e5b9 ^ k1 ^ t1) | 1
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return uint32(x)
}
