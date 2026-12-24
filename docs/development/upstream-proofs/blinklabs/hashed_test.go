package proof

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/gouroboros/cbor"
	"golang.org/x/crypto/blake2b"
)

func blake224(b []byte) []byte {
	h, _ := blake2b.New(28, nil)
	h.Write(b)
	return h.Sum(nil)
}

// A CIP-8 message with "hashed": true, as other signers write it: the payload
// field holds blake2b-224 of the message and the signature covers that hash.
//
//	go test -run TestVerifyHashedMessage -v .
func TestVerifyHashedMessage(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	pub := priv.Public().(ed25519.PublicKey)
	addr := append([]byte{0x61}, blake224(pub)...)
	msg := []byte("the message")
	sign := func(b []byte) ([]byte, error) { return ed25519.Sign(priv, b), nil }

	// control: bursa's own message, not hashed
	sigHex, keyHex, err := bursa.SignDataWith(addr, msg, pub, sign)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := bursa.VerifyData(sigHex, keyHex, msg)
	t.Logf("control, hashed=false, written by SignDataWith: ok = %v, err = %v", ok, err)

	// the same key and address, hashed
	enc := func(v any) []byte {
		b, err := cbor.Encode(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	protected := enc(map[any]any{int64(1): int64(-8), "address": addr})
	hash := blake224(msg)
	sig := ed25519.Sign(priv, enc([]any{"Signature1", protected, []byte{}, hash}))
	hashed := hex.EncodeToString(enc([]any{protected, map[any]any{"hashed": true}, hash, sig}))

	for _, c := range []struct {
		name     string
		expected []byte
	}{
		{"expected = the message", msg},
		{"expected = its hash", hash},
		{"expected = nil", nil},
	} {
		ok, err := bursa.VerifyData(hashed, keyHex, c.expected)
		t.Logf("hashed=true, %-24s ok = %v, err = %v", c.name+":", ok, err)
	}
}
