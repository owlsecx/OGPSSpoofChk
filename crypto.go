package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"strings"
)

func popcount(v uint64) int { return bits.OnesCount64(v) }

// ============================ CRYPTO HELPERS (stdlib) ============================

func md5hex(b []byte) string { h := md5.Sum(b); return hex.EncodeToString(h[:]) }

func sha1hex(b []byte) string { h := sha1.Sum(b); return hex.EncodeToString(h[:]) }

func sha256hex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func hmacSHA1(key, msg []byte) []byte {
	m := hmac.New(sha1.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

func hmacSHA256(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

// pbkdf2SHA1 is a stdlib implementation (used for WPA PMK derivation, etc.).
func pbkdf2SHA1(password, salt []byte, iter, keyLen int) []byte {
	hLen := sha1.Size
	numBlocks := (keyLen + hLen - 1) / hLen
	var dk []byte
	for block := 1; block <= numBlocks; block++ {
		var blk [4]byte
		binary.BigEndian.PutUint32(blk[:], uint32(block))
		u := hmacSHA1(password, append(append([]byte{}, salt...), blk[:]...))
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			u = hmacSHA1(password, u)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

// aesCMAC implements RFC 4493 (used for LoRaWAN MIC, etc.).
func aesCMAC(key, msg []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	bs := block.BlockSize()
	zero := make([]byte, bs)
	l := make([]byte, bs)
	block.Encrypt(l, zero)
	k1 := leftShiftXor(l)
	k2 := leftShiftXor(k1)

	var lastBlock []byte
	n := (len(msg) + bs - 1) / bs
	complete := false
	if n == 0 {
		n = 1
	} else {
		complete = len(msg)%bs == 0
	}
	if complete {
		lastBlock = xorBytes(msg[(n-1)*bs:], k1)
	} else {
		rem := msg[(n-1)*bs:]
		padded := make([]byte, bs)
		copy(padded, rem)
		padded[len(rem)] = 0x80
		lastBlock = xorBytes(padded, k2)
	}
	x := make([]byte, bs)
	for i := 0; i < n-1; i++ {
		y := xorBytes(x, msg[i*bs:(i+1)*bs])
		block.Encrypt(x, y)
	}
	y := xorBytes(x, lastBlock)
	out := make([]byte, bs)
	block.Encrypt(out, y)
	return out
}

func leftShiftXor(b []byte) []byte {
	out := make([]byte, len(b))
	carry := byte(0)
	for i := len(b) - 1; i >= 0; i-- {
		out[i] = (b[i] << 1) | carry
		carry = (b[i] >> 7) & 1
	}
	if b[0]&0x80 != 0 {
		out[len(out)-1] ^= 0x87
	}
	return out
}

func xorBytes(a, b []byte) []byte {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = a[i] ^ b[i]
	}
	return out
}

// aesCTRDecrypt used for lab decryption helpers.
func aesCTRDecrypt(key, iv, ct []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	out := make([]byte, len(ct))
	s := cipher.NewCTR(block, iv)
	s.XORKeyStream(out, ct)
	return out
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func b64decode(s string) []byte {
	d, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	return d
}

// crc8 (poly 0x07) used by a few sensor/radio frame formats.
func crc8(b []byte) byte {
	var crc byte
	for _, x := range b {
		crc ^= x
		for i := 0; i < 8; i++ {
			if crc&0x80 != 0 {
				crc = (crc << 1) ^ 0x07
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// crc16CCITT (poly 0x1021) used by Z-Wave and others.
func crc16CCITT(b []byte) uint16 {
	crc := uint16(0x1D0F)
	for _, x := range b {
		crc ^= uint16(x) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// crc32IEEE (reflected, poly 0xEDB88320) — 802.11 FCS style.
func crc32IEEE(b []byte) uint32 {
	crc := ^uint32(0)
	for _, x := range b {
		crc ^= uint32(x)
		for i := 0; i < 8; i++ {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ 0xEDB88320
			} else {
				crc >>= 1
			}
		}
	}
	return ^crc
}

// ---- additional crypto ----

// aesCCMDecrypt performs AES-CCM* decryption+MIC verification (Zigbee/802.15.4/LoRa style).
func aesCCMEncrypt(key, nonce, plaintext, aad []byte, micLen int) ([]byte, []byte) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil
	}
	bs := 16
	// CBC-MAC with B0
	L := 15 - len(nonce)
	if L < 2 {
		L = 2
	}
	b0 := make([]byte, bs)
	flags := byte(0)
	if len(aad) > 0 {
		flags |= 0x40
	}
	flags |= byte(((micLen - 2) / 2) << 3)
	flags |= byte(L - 1)
	b0[0] = flags
	copy(b0[1:], nonce)
	putLen(b0[bs-L:], len(plaintext))
	x := make([]byte, bs)
	cbc := func(blk []byte) {
		y := xorBytes(x, blk)
		block.Encrypt(x, y)
	}
	cbc(b0)
	if len(aad) > 0 {
		var hdr []byte
		if len(aad) < 0xFF00 {
			hdr = make([]byte, 2)
			binary.BigEndian.PutUint16(hdr, uint16(len(aad)))
		} else {
			hdr = make([]byte, 6)
			hdr[0] = 0xFF
			hdr[1] = 0xFE
			binary.BigEndian.PutUint32(hdr[2:], uint32(len(aad)))
		}
		full := append(append([]byte{}, hdr...), aad...)
		for len(full)%bs != 0 {
			full = append(full, 0)
		}
		for i := 0; i < len(full); i += bs {
			cbc(full[i : i+bs])
		}
	}
	pt := append([]byte{}, plaintext...)
	for len(pt)%bs != 0 {
		pt = append(pt, 0)
	}
	for i := 0; i < len(pt); i += bs {
		cbc(pt[i : i+bs])
	}
	mic := append([]byte{}, x[:micLen]...)
	// CTR encryption
	ctr := make([]byte, bs)
	ctr[0] = byte(L - 1)
	copy(ctr[1:], nonce)
	s := cipher.NewCTR(block, ctr) // S0 used for MIC then stream
	_ = s
	// Build keystream manually (S0 for MIC, S1.. for data)
	ct := make([]byte, len(plaintext))
	a := make([]byte, bs)
	a[0] = byte(L - 1)
	copy(a[1:], nonce)
	sb := make([]byte, bs)
	// S0 for MIC
	block.Encrypt(sb, a)
	for i := range mic {
		mic[i] ^= sb[i]
	}
	ctrVal := 1
	for i := 0; i < len(plaintext); i += bs {
		putLen(a[bs-L:], ctrVal)
		block.Encrypt(sb, a)
		for j := 0; j < bs && i+j < len(plaintext); j++ {
			ct[i+j] = plaintext[i+j] ^ sb[j]
		}
		ctrVal++
	}
	return ct, mic
}

func putLen(dst []byte, v int) {
	for i := len(dst) - 1; i >= 0; i-- {
		dst[i] = byte(v & 0xFF)
		v >>= 8
	}
}

func sha512hex(b []byte) string {
	h := sha512.Sum512(b)
	return hex.EncodeToString(h[:])
}
