package chain

import (
	"strings"
	"testing"
)

// Bech32 text typed by an operator or read from a file or a provider: no panic,
// and accepted text is the one encoding of what it decodes to.
func FuzzBech32Decode(f *testing.F) {
	f.Add(PoolID{1}.Bech32())
	f.Add("addr_test1qp8cprhse9pnnv7f4l3n6pj0afq2hjm6f7r2205dz0583efnj93j3w4g83pdhhx7sfgj9n8syn9rtxwpnjn0k95hmjfsrdt8ln")
	f.Add("A12UEL5L")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 {
			return
		}
		_, _ = ParsePoolBech32(s)
		hrp, data, err := Bech32Decode(s)
		if err != nil {
			return
		}
		again, err := Bech32Encode(hrp, data)
		if err != nil || again != strings.ToLower(s) {
			t.Fatalf("%q decodes and encodes as %q (%v)", s, again, err)
		}
	})
}
