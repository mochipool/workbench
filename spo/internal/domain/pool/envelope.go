package pool

import (
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"

	"encoding/hex"
)

// Tiny CBOR writer and reader for the shapes in this package: unsigned
// integers, byte strings and a 2-element array.

func appendHead(b []byte, major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return append(b, m|byte(n))
	case n < 1<<8:
		return append(b, m|24, byte(n))
	case n < 1<<16:
		return append(b, m|25, byte(n>>8), byte(n))
	case n < 1<<32:
		return append(b, m|26, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	default:
		return append(b, m|27, byte(n>>56), byte(n>>48), byte(n>>40), byte(n>>32),
			byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
}

func readHead(b []byte) (major byte, n uint64, rest []byte, err error) {
	if len(b) == 0 {
		return 0, 0, nil, keyfile.ErrBadEnvelope
	}
	major, info := b[0]>>5, b[0]&0x1f
	b = b[1:]
	size := 0
	switch {
	case info < 24:
		return major, uint64(info), b, nil
	case info == 24:
		size = 1
	case info == 25:
		size = 2
	case info == 26:
		size = 4
	case info == 27:
		size = 8
	default:
		return 0, 0, nil, keyfile.ErrBadEnvelope
	}
	if len(b) < size {
		return 0, 0, nil, keyfile.ErrBadEnvelope
	}
	for _, c := range b[:size] {
		n = n<<8 | uint64(c)
	}
	return major, n, b[size:], nil
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }

func unhex(s string) ([]byte, error) { return hex.DecodeString(s) }
