// Package bech32 encodes bytes as BIP-173 bech32 text. It only encodes: the
// one caller is the party envelope, which hands X25519 keys to age in the text
// form age parses (age has no constructor from raw bytes). The BIP's 90
// character limit is not applied; it is a rule for addresses, and age does not
// use it.
package bech32

import (
	"errors"
	"strings"
)

const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

var gen = [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}

// ErrHRP: the human-readable part is empty, or holds a byte outside 33..126 or
// an upper case letter.
var ErrHRP = errors.New("bech32: invalid human-readable part")

func step(chk uint32, v byte) uint32 {
	top := chk >> 25
	chk = (chk&0x1ffffff)<<5 ^ uint32(v)
	for i, g := range gen {
		if top>>i&1 == 1 {
			chk ^= g
		}
	}
	return chk
}

// Encode returns the lower case bech32 text of hrp and data. The working copy
// of data is cleared before it returns; the returned string cannot be.
func Encode(hrp string, data []byte) (string, error) {
	if hrp == "" || hrp != strings.ToLower(hrp) {
		return "", ErrHRP
	}
	for i := 0; i < len(hrp); i++ {
		if hrp[i] < 33 || hrp[i] > 126 {
			return "", ErrHRP
		}
	}

	// Regroup the 8-bit bytes into 5-bit words, padding the last with zeros.
	words := make([]byte, 0, (len(data)*8+4)/5+6)
	var acc uint32
	var bits uint
	for _, b := range data {
		acc = (acc<<8 | uint32(b)) & 0xfff
		for bits += 8; bits >= 5; bits -= 5 {
			words = append(words, byte(acc>>(bits-5))&31)
		}
	}
	if bits > 0 {
		words = append(words, byte(acc<<(5-bits))&31)
	}
	defer clear(words[:cap(words)])

	chk := uint32(1)
	for i := 0; i < len(hrp); i++ {
		chk = step(chk, hrp[i]>>5)
	}
	chk = step(chk, 0)
	for i := 0; i < len(hrp); i++ {
		chk = step(chk, hrp[i]&31)
	}
	for _, w := range words {
		chk = step(chk, w)
	}
	for range 6 {
		chk = step(chk, 0)
	}
	chk ^= 1
	for i := range 6 {
		words = append(words, byte(chk>>(5*(5-i)))&31)
	}

	var sb strings.Builder
	sb.Grow(len(hrp) + 1 + len(words))
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, w := range words {
		sb.WriteByte(charset[w])
	}
	return sb.String(), nil
}
