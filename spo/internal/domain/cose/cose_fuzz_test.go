package cose

import (
	"bytes"
	"testing"
)

// COSE keys and messages, CIP-36 and CIP-88 metadata come from wallets, devices,
// files and peers: no panic, and a key that is returned is 32 bytes.
func FuzzParseCOSE(f *testing.F) {
	key := append([]byte{0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20}, bytes.Repeat([]byte{1}, 32)...)
	sign1 := append([]byte{0x84, 0x43, 0xa1, 0x01, 0x27, 0xa0, 0x43, 'a', 'b', 'c', 0x58, 0x40}, make([]byte, 64)...)
	f.Add(key)
	f.Add(sign1)
	f.Add([]byte{0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Add(bytes.Repeat([]byte{0x81}, 64))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<16 {
			return
		}
		if pub, err := ParseKey(b); err == nil && len(pub) != 32 {
			t.Fatalf("a key of %d bytes", len(pub))
		}
		if p, err := ParseSign1(b); err == nil && len(p.Payload)+len(p.Protected)+len(p.Signature) > len(b) {
			t.Fatal("parts larger than the message")
		}
		_, _ = VerifyCip8(b, key, nil, true)
		_, _ = VerifyCip8(sign1, b, b, false)
		_, _ = VerifyCip36(b)
		_, _ = VerifyCip88(b)
		_, _ = ParseCalidusID(string(b))
	})
}
