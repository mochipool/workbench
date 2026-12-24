package proof

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/ledger/common"
)

// A native script decodes from encodings in which an integer is written as a
// CBOR simple value or wrapped in a tag.
//
//	go test -run TestNativeScriptIntegerForms -v .
func TestNativeScriptIntegerForms(t *testing.T) {
	zeros := bytes.Repeat([]byte{0}, 28)
	cases := []struct {
		name string
		raw  []byte
	}{
		{"control: [0, h'00..00']", append([]byte{0x82, 0x00, 0x58, 0x1c}, zeros...)},
		{"type 0 as simple value 0: [simple(0), h'00..00']", append([]byte{0x82, 0xe0, 0x58, 0x1c}, zeros...)},
		{"control: [4, 5]", []byte{0x82, 0x04, 0x05}},
		{"slot 5 as simple value 5: [4, simple(5)]", []byte{0x82, 0x04, 0xe5}},
		{"slot 250 inside tag 256: [4, 256(250)]", []byte{0x82, 0x04, 0xd9, 0x01, 0x00, 0x18, 0xfa}},
	}
	for _, c := range cases {
		var s common.NativeScript
		_, err := cbor.DecodeExact(c.raw, &s)
		t.Logf("%-52s %s -> err = %v", c.name, hex.EncodeToString(c.raw[:min(len(c.raw), 8)]), err)
	}
	var u uint64
	_, err := cbor.Decode([]byte{0xe5}, &u)
	t.Logf("cbor.Decode(e5) into uint64: value %d, err = %v", u, err)
}
